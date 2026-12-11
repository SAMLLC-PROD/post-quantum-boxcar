"""No config VALUE and no unknown KEY NAME is ever echoed (second-family re-check of
af7ed23): not in a log line, an error, /about, /health or --check output.

Two layers:
  * The reviewer's routes, end to end in a real sidecar process: a headerless key
    body expanded into `upstream`, `listen`, `name`, `server_name`, or used as
    an unknown key name, checked across --check, startup, live connections
    (upstream_failed, upstream_tls_failed), /about and /health.
  * Property tests: a fresh random base64 secret planted in every string
    field (raw, via ${VAR}, inside an address or path shape), as every kind of
    unknown key name, in every LATTICE_SIDECAR_* variable and in broken TOML.
    In-process, the last-resort log redaction is switched OFF, so a pass means
    the allow-list itself keeps the secret out, not the scrubber. A subprocess
    pass runs the same matrix through --check, and through startup + /about +
    /health whenever the config is accepted.

Set LSC_PROPERTY_SEED to replay a failure (the seed is in every message).
"""
from __future__ import annotations

import base64
import json
import os
import random
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import SIDECAR
from lattice_sidecar import config, logs
from lattice_sidecar.admin import ABOUT_FIELDS, STATS_FIELDS, Admin
from lattice_sidecar.probe import probe

SEED = int(os.environ.get("LSC_PROPERTY_SEED") or random.SystemRandom().randrange(1 << 32))
WINDOW = 12  # no 12-character run of a secret may appear anywhere


def _secret(rng: random.Random, alnum: bool = False) -> str:
    s = base64.b64encode(rng.randbytes(48)).decode()
    if alnum:  # passes the listener-name rule, so the ACCEPTED path is exercised too
        s = s.replace("+", "A").replace("/", "b").replace("=", "c")
    return s


def _windows(secret: str) -> set[str]:
    return {secret[i:i + WINDOW] for i in range(len(secret) - WINDOW + 1)}


def _assert_absent(secret: str, text: str, what: str) -> None:
    hits = [w for w in _windows(secret) if w in text]
    assert not hits, f"[seed {SEED}] secret run {hits[0]!r} leaked via {what}:\n{text[:2000]}"


def _key_body(pki: Path) -> str:
    """The review's material: a real ML-DSA-87 private key body without its
    PEM armor (so the PEM check cannot catch it)."""
    lines = (pki / "server-mldsa87.key").read_text().splitlines()
    return "".join(ln for ln in lines if ln and not ln.startswith("-----"))


# ---------------------------------------------------------------- process utils

def _env(extra: dict) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("LATTICE_SIDECAR_")}
    env.update(extra)
    return env


def _check(cfg: Path, extra_env: dict) -> tuple[int, str]:
    r = subprocess.run([sys.executable, "-m", "lattice_sidecar", "--check", "--config", str(cfg)],
                       cwd=SIDECAR, env=_env(extra_env), capture_output=True, text=True, timeout=30)
    return r.returncode, r.stdout + r.stderr


def _admin_get(sock: str, path: str) -> str:
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    s.connect(sock)
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    buf = b""
    while chunk := s.recv(65536):
        buf += chunk
    s.close()
    return buf.decode()


class _Proc:
    """A sidecar started from CFG. Collects stdout+stderr; .ready is True once
    the `ready` event is logged, False if the process exited first."""

    def __init__(self, cfg: Path, extra_env: dict, logf: Path):
        self.logf = logf
        self.fh = open(logf, "w")
        self.p = subprocess.Popen([sys.executable, "-m", "lattice_sidecar", "--config", str(cfg)],
                                  cwd=SIDECAR, env=_env(extra_env), stdout=self.fh, stderr=subprocess.STDOUT)
        self.ready = False
        deadline = time.time() + 15
        while time.time() < deadline:
            if '"event":"ready"' in logf.read_text():
                self.ready = True
                return
            if self.p.poll() is not None:
                return
            time.sleep(0.05)
        raise AssertionError(f"sidecar neither ready nor exited: {logf.read_text()}")

    def wait_for(self, needle: str, timeout=5.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if needle in self.logf.read_text():
                return
            time.sleep(0.05)
        raise AssertionError(f"no {needle} in {self.logf.read_text()}")

    def stop(self) -> str:
        if self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(5)
            except subprocess.TimeoutExpired:
                self.p.kill()
        self.fh.close()
        return self.logf.read_text()


def _short_dir() -> Path:
    import tempfile
    return Path(tempfile.mkdtemp(prefix="lsn-"))  # AF_UNIX paths must stay short


# ------------------------------------------------- The reviewer's routes, end to end

def _inbound(pki: Path, d: Path, **over) -> str:
    f = {"name": '"in"', "listen": f'"unix:{d}/in.sock"', "upstream": f'"unix:{d}/app.sock"',
         "cert": f'"{pki}/server-mldsa87.crt"', "key": f'"{pki}/server-mldsa87.key"'}
    f.update(over)
    return (f'[admin]\nlisten = "unix:{d}/admin.sock"\n\n[[listener]]\n'
            + "".join(f"{k} = {v}\n" for k, v in f.items()))


def test_review_upstream_route(pki):
    """upstream = "unix:${LSC_BODY}": --check, listener_started, ready, /about,
    /health, and a live connection whose upstream dial fails (upstream_failed)."""
    full, d = _key_body(pki), _short_dir()
    cfg = d / "c.toml"
    cfg.write_text(_inbound(pki, d, upstream='"unix:${LSC_BODY}"'))
    rc, out = _check(cfg, {"LSC_BODY": full})  # the whole body: too long for sun_path
    assert rc == 2 and "listener[0].upstream (line 7): unix socket path longer than 107 bytes" in out, out
    _assert_absent(full, out, "--check")
    body = full[:80]  # fits sun_path, so the process starts and the dial fails
    cfg.write_text(_inbound(pki, d, upstream='"unix:/x/${LSC_BODY}"'))
    rc, out = _check(cfg, {"LSC_BODY": body})
    assert rc == 0 and '"event":"config_ok"' in out, out
    _assert_absent(body, out, "--check")
    sc = _Proc(cfg, {"LSC_BODY": body}, d / "run.log")
    assert sc.ready, sc.stop()
    about, health = _admin_get(f"{d}/admin.sock", "/about"), _admin_get(f"{d}/admin.sock", "/health")
    r = probe(f"unix:{d}/in.sock", ca=[f"{pki}/root-mldsa87.crt"], server_name="sidecar", timeout=5)
    sc.wait_for('"event":"upstream_failed"')
    log = sc.stop()
    assert not r.get("status"), r
    rec = [json.loads(x) for x in log.splitlines() if '"upstream_failed"' in x][0]
    assert rec["listener"] == 0 and rec["error"].startswith("FileNotFoundError"), rec
    assert '"upstream":{"transport":"unix"}' in log  # listener_started: transport only
    for what, text in (("startup log", log), ("/about", about), ("/health", health)):
        _assert_absent(body, text, what)
    assert '"status": "ok"' in health


def test_review_listen_route(pki):
    body, d = _key_body(pki), _short_dir()
    cfg = d / "c.toml"
    cfg.write_text(_inbound(pki, d, listen='"[${LSC_BODY}]:18443"'))
    rc, out = _check(cfg, {"LSC_BODY": body})
    assert rc == 0 and '"listen":{"transport":"tcp","port":18443}' in out, out
    _assert_absent(body, out, "--check")
    sc = _Proc(cfg, {"LSC_BODY": body}, d / "run.log")
    log = sc.stop()
    assert not sc.ready and '"event":"fatal"' in log, log  # the "host" does not resolve
    _assert_absent(body, log, "startup")


def test_review_name_route(pki):
    """64 characters of key body pass the name rule; the name is never printed."""
    body, d = _key_body(pki), _short_dir()
    name = "".join(c for c in body if c.isalnum())[:64]
    cfg = d / "c.toml"
    cfg.write_text(_inbound(pki, d, name=f'"{name}"'))
    rc, out = _check(cfg, {})
    assert rc == 0, out
    _assert_absent(name, out, "--check")
    sc = _Proc(cfg, {}, d / "run.log")
    assert sc.ready
    about = _admin_get(f"{d}/admin.sock", "/about")
    log = sc.stop()
    assert '"listener": 0' in about
    for what, text in (("startup log", log), ("/about", about)):
        _assert_absent(name, text, what)


@pytest.mark.parametrize("where", ["listener", "top", "admin"])
def test_review_unknown_key_route(pki, where):
    body, d = _key_body(pki), _short_dir()
    base = _inbound(pki, d)
    line = f'"{body}" = "x"\n'
    if where == "listener":
        text = base + line
    elif where == "top":
        text = line + base
    else:
        text = base.replace(f'listen = "unix:{d}/admin.sock"\n', f'listen = "unix:{d}/admin.sock"\n{line}')
    cfg = d / "c.toml"
    cfg.write_text(text)
    rc, out = _check(cfg, {})
    want_line = text.splitlines().index(line.rstrip("\n")) + 1
    assert rc == 2 and f"1 unknown key at line {want_line} (names not shown" in out, out
    _assert_absent(body, out, "--check")


def _outbound_text(pki: Path, d: Path) -> str:
    return _inbound(pki, d) + (
        f'\n[[listener]]\nname = "out"\nmode = "outbound"\nlisten = "unix:{d}/out.sock"\n'
        f'upstream = "unix:{d}/in.sock"\nserver_name = "${{LSC_BODY}}"\nprofile = "pqc-only"\n'
        f'trust = ["{pki}/root-mldsa87.crt"]\n')


def test_review_server_name_route_not_a_hostname(pki):
    """The whole key body is not a DNS name (it has + / = and is too long):
    refused at config time, by field and line, before any dial."""
    body, d = _key_body(pki), _short_dir()
    cfg = d / "c.toml"
    cfg.write_text(_outbound_text(pki, d))
    rc, out = _check(cfg, {"LSC_BODY": body})
    assert rc == 2 and "listener[1].server_name (line 16): must be a DNS name or IP address" in out, out
    _assert_absent(body, out, "--check")


def test_review_server_name_route_through_tls_verify_failure(pki):
    """server_name = "${LSC_BODY}" holding a DNS-valid run of key text, on an
    outbound listener whose upstream is a real ML-DSA-87 server: the hostname
    check fails. OpenSSL's verify message names the expected host; the log
    must carry only the verify code."""
    body, d = "".join(c for c in _key_body(pki) if c.isalnum())[:63], _short_dir()
    text = _inbound(pki, d) + (
        f'\n[[listener]]\nname = "out"\nmode = "outbound"\nlisten = "unix:{d}/out.sock"\n'
        f'upstream = "unix:{d}/in.sock"\nserver_name = "${{LSC_BODY}}"\nprofile = "pqc-only"\n'
        f'trust = ["{pki}/root-mldsa87.crt"]\n')
    cfg = d / "c.toml"
    cfg.write_text(text)
    sc = _Proc(cfg, {"LSC_BODY": body}, d / "run.log")
    assert sc.ready, sc.stop()
    s = socket.socket(socket.AF_UNIX)
    s.connect(f"{d}/out.sock")
    s.sendall(b"GET / HTTP/1.0\r\n\r\n")
    sc.wait_for('"event":"upstream_tls_failed"')
    s.close()
    about = _admin_get(f"{d}/admin.sock", "/about")
    log = sc.stop()
    rec = [json.loads(x) for x in log.splitlines() if '"upstream_tls_failed"' in x][0]
    assert rec["listener"] == 1 and rec["error"].startswith("SSLCertVerificationError: verify code"), rec
    for what, text in (("log", log), ("/about", about)):
        _assert_absent(body, text, what)


def test_toml_syntax_errors_print_position_only(tmp_path, pki):
    body = _key_body(pki)[:200]
    for text in (f'"{body}" = 1\n"{body}" = 2\n',           # "Cannot declare ... twice" quotes the key
                 f'[[listener]]\nx = {{"{body}" = 1, "{body}" = 2}}\n',  # duplicate inline key
                 f'key = {body}\n'):                        # invalid value
        cfg = tmp_path / "c.toml"
        cfg.write_text(text)
        rc, out = _check(cfg, {})
        assert rc == 2 and "not valid TOML (line" in out, out
        _assert_absent(body, out, "TOML error")


# ---------------------------------------------------------------- allow-lists

def test_summary_and_about_are_allow_lists(pki, tmp_path):
    p = tmp_path / "c.toml"
    p.write_text(_inbound(pki, tmp_path))
    cfg = config.load(str(p), env={})
    s = cfg.listeners[0].summary()
    assert tuple(s) == config.SUMMARY_FIELDS
    from lattice_sidecar.__main__ import initial_state
    st = initial_state(cfg)
    st["stats"][0] = {k: 0 for k in STATS_FIELDS}
    about = Admin(cfg.admin, st).about()
    assert tuple(about) == ABOUT_FIELDS
    assert all(tuple(x) == config.SUMMARY_FIELDS for x in about["listeners"])
    # extra keys smuggled into state are not served
    st["listeners"][0]["identity_path"] = str(pki)
    st["stats"][0]["extra"] = str(pki)
    assert str(pki) not in json.dumps(Admin(cfg.admin, st).about())


# ------------------------------------------------------------ property tests

def _cases(pki: Path, d: Path, S: str):
    """(label, toml_text, env) with S planted somewhere. env always maps
    LSC_S -> S so ${LSC_S} forms expand to the secret."""
    crt, key = f"{pki}/server-mldsa87.crt", f"{pki}/server-mldsa87.key"
    root, p384c, p384k = f"{pki}/root-mldsa87.crt", f"{pki}/server-p384.crt", f"{pki}/server-p384.key"
    pinfile = d / "pins-secret.txt"
    pinfile.write_text(S + "\n")
    good_in = {"name": "in", "mode": "inbound", "listen": f"unix:{d}/in.sock", "upstream": f"unix:{d}/app.sock",
               "profile": "hybrid", "cert": crt, "key": key, "classical_cert": p384c, "classical_key": p384k,
               "handshake_timeout": 10}
    good_out = {"name": "out", "mode": "outbound", "listen": f"unix:{d}/out.sock",
                "upstream": f"unix:{d}/in.sock", "server_name": "sidecar", "profile": "pqc-only",
                "trust": [root], "cert": crt, "key": key}

    def toml(lst: dict, admin=f"unix:{d}/admin.sock", pre="", in_listener="", in_admin=""):
        def v(x):
            return json.dumps(x) if not isinstance(x, list) else "[" + ", ".join(json.dumps(i) for i in x) + "]"
        return (pre + f"[admin]\nlisten = {json.dumps(admin)}\n{in_admin}\n[[listener]]\n"
                + "".join(f"{k} = {v(x)}\n" for k, x in lst.items()) + in_listener)

    shapes = {
        "name": [S, "${LSC_S}"],
        "mode": [S, "${LSC_S}"], "profile": [S, "${LSC_S}"], "hybrid": [S, "${LSC_S}"],
        "listen": [S, "${LSC_S}", f"unix:{d}/${{LSC_S}}", f"[{S}]:18443", f"{S}:18443"],
        "upstream": [S, "${LSC_S}", f"unix:/nonexistent/{S}", f"[{S}]:18080", f"{S}:18080"],
        "cert": [S, "${LSC_S}", f"/pki/{S}"], "key": [S, "${LSC_S}", f"/pki/{S}"],
        "classical_cert": [S, "${LSC_S}"], "classical_key": [S, "${LSC_S}"],
        "handshake_timeout": [S, "${LSC_S}"],
        "trust": [S, [S], [root, "${LSC_S}"]],
        "allowed_peers": [S, [S], "${LSC_S}", str(pinfile)],
    }
    for f, vals in shapes.items():
        for i, val in enumerate(vals):
            yield f"in.{f}#{i}", toml({**good_in, f: val, **({"trust": [root]} if f == "allowed_peers" else {})}), {}
    for f, vals in {"server_name": [S, "${LSC_S}"], "upstream": [f"{S}:443"], "trust": [S]}.items():
        for i, val in enumerate(vals):
            yield f"out.{f}#{i}", toml({**good_out, f: val}), {}
    q = json.dumps(S)
    yield "unknown.listener", toml(good_in, in_listener=f"{q} = 1\n"), {}
    yield "unknown.listener.value", toml(good_in, in_listener=f'{q} = {q}\n'), {}
    yield "unknown.top", toml(good_in, pre=f"{q} = 1\n"), {}
    yield "unknown.table", toml(good_in) + f"\n[{q}]\nx = 1\n", {}
    yield "unknown.admin", toml(good_in, in_admin=f"{q} = 1\n"), {}
    yield "unknown.dotted", toml(good_in, in_listener=f"cert2.{q} = 1\n"), {}
    yield "admin.listen", toml(good_in, admin=S), {}
    yield "admin.listen.var", toml(good_in, admin="${LSC_S}"), {}
    yield "admin.listen.unix", toml(good_in, admin=f"unix:{d}/{S[:20]}${{LSC_S}}"), {}
    yield "toml.dup", f"{q} = 1\n{q} = 2\n", {}
    yield "toml.bad", f"key = {S}\n", {}
    env_in = {"LATTICE_SIDECAR_LISTEN": f"unix:{d}/env.sock", "LATTICE_SIDECAR_UPSTREAM": f"unix:{d}/app.sock",
              "LATTICE_SIDECAR_CERT": crt, "LATTICE_SIDECAR_KEY": key}
    for k in ("LISTEN", "UPSTREAM", "MODE", "PROFILE", "HYBRID", "CERT", "KEY", "CLASSICAL_CERT",
              "CLASSICAL_KEY", "TRUST", "ALLOWED_PEERS", "SERVER_NAME", "NAME", "ADMIN"):
        for i, val in enumerate((S, "${LSC_S}")):
            yield f"env.{k}#{i}", None, {**env_in, f"LATTICE_SIDECAR_{k}": val}


def _secrets(rng):
    return [_secret(rng), _secret(rng, alnum=True)]


def test_property_no_secret_in_any_in_process_output(pki, tmp_path, monkeypatch, capsys):
    """Every planted secret, every output the process can produce from config:
    ConfigError text/repr, cert/key load errors, the summaries logged by
    config_ok / listener_started, and the /about body. The last-resort log
    redaction is OFF here: the allow-list alone must keep the secret out."""
    monkeypatch.setattr(logs, "add_redaction", lambda v: None)
    from lattice_sidecar import tlsctx
    from lattice_sidecar.__main__ import initial_state
    rng = random.Random(SEED)
    n_cases = n_loaded = 0
    for S in _secrets(rng):
        monkeypatch.setenv("LSC_S", S)
        for label, text, env in _cases(pki, tmp_path, S):
            n_cases += 1
            out = []
            path = None
            if text is not None:
                path = tmp_path / "c.toml"
                path.write_text(text)
            try:
                cfg = config.load(str(path) if path else None, env=env)
            except Exception as e:  # noqa: BLE001
                assert isinstance(e, config.ConfigError), f"[seed {SEED}] {label}: {type(e).__name__}"
                out += [str(e), repr(e)]
            else:
                n_loaded += 1
                for lst in cfg.listeners:
                    try:
                        (tlsctx.server_context if lst.mode == "inbound" else tlsctx.client_context)(lst)
                    except config.ConfigError as e:
                        out += [str(e), repr(e)]
                st = initial_state(cfg)
                logs.log("config_ok", listeners=st["listeners"])
                for s in st["listeners"]:
                    logs.log("listener_started", **{k: v for k, v in s.items() if k != "crypto"})
                if cfg.admin:
                    logs.log("admin_started", **cfg.admin.public())
                out.append(json.dumps(Admin(cfg.admin or config.Addr(path="/x"), st).about()))
                out.append(json.dumps(Admin(cfg.admin or config.Addr(path="/x"), st).route("/health")))
            cap = capsys.readouterr()
            _assert_absent(S, "\n".join(out) + cap.out + cap.err, label)
    assert n_cases > 100 and n_loaded >= 10, (n_cases, n_loaded)  # both paths really exercised


def test_property_no_secret_in_process_output(pki, tmp_path):
    """The same matrix through real processes, redaction ON as shipped:
    --check for every case; startup + /about + /health whenever --check
    accepts the config."""
    rng = random.Random(SEED ^ 0x5EC)
    S = _secret(rng, alnum=True)
    d = _short_dir()
    started = 0
    for label, text, env in _cases(pki, d, S):
        cfg = d / "c.toml"
        args = []
        if text is not None:
            cfg.write_text(text)
            args = ["--config", str(cfg)]
        e = {**env, "LSC_S": S}
        r = subprocess.run([sys.executable, "-m", "lattice_sidecar", "--check", *args], cwd=SIDECAR,
                           env=_env(e), capture_output=True, text=True, timeout=30)
        _assert_absent(S, r.stdout + r.stderr, f"{label} --check")
        assert r.returncode in (0, 2), f"[seed {SEED}] {label}: rc {r.returncode}\n{r.stdout}{r.stderr}"
        if r.returncode == 0 and text is not None and "unix:" in text.split("[admin]")[1].split("\n")[1]:
            for sock in d.glob("*.sock"):
                sock.unlink()
            sc = _Proc(cfg, e, d / "run.log")
            texts = []
            if sc.ready:
                started += 1
                admin = text.split('listen = "unix:')[1].split('"')[0].replace("${LSC_S}", S)
                texts += [_admin_get(admin, "/about"), _admin_get(admin, "/health")]
            texts.append(sc.stop())
            _assert_absent(S, "\n".join(texts), f"{label} startup")
    assert started >= 3, started
