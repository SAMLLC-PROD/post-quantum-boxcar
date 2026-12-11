"""ICD I-4 gate (conformance C3): no config value appears in any output.

For each run, two fresh random secrets (base64 with + / =, and a DNS-label
alphanumeric one, >= 56 chars) are planted, one case at a time, into:
  * every field of the config field registry (S1's config.FIELD_REGISTRY, or
    the v0 stub until S1 lands), in both a TOML inbound and outbound listener:
    raw, as ${VAR}, and inside the address / path / list / pin shapes of the
    field's kind
  * every env variable the registry names (env listener + LATTICE_SIDECAR_ADMIN
    + LATTICE_SIDECAR_CONFIG)
  * an unknown key NAME at every table level (top, [admin], each [[listener]],
    dotted, a new table, an array of tables, inside an inline table, and every
    other table the registry names)
  * the CONTENT of every file a path field points to (cert, key, CA, pin file),
    armored and bare
  * broken TOML (duplicate key, bad value, unterminated string, bad header)
  * --config PATH
Every case runs in a REAL process: `--check`; then, if the config is accepted,
startup + one good and one refused TLS connection (plus one plaintext request
through the outbound listener) + every admin endpoint (/health /ready /about
/version, a 404, a 405, HEAD) + SIGTERM. No 12-character run of the secret may
appear in any of it, as-is, lower-cased or JSON-escaped, and no traceback may
be printed. The last-resort redaction is OFF (LATTICE_SIDECAR_TEST=1 +
LATTICE_SIDECAR_TEST_NO_REDACT=1), so the allow-lists alone must hold.

Surfaces I-4 lists that this file does not cover here, and where they are:
  * SIGHUP reload with the secret moved to another field:
    test_no_secrets_across_reload (v1_change S5: v0 has no reload)
  * argparse usage errors: test_no_secrets_in_cli_usage_errors (v1_change S5:
    v0's argparse echoes unknown arguments)
  * --version and --help: test_no_secrets_version_help (below)
  * the REAL allowlist pin of a peer that connects and is accepted (the cases
    above plant a pin no peer has, so no handshake ever matches it):
    test_no_secrets_pinned_accept (ICR-3-S8 part 2)
The test asserts it hit every surface it claims (SURFACES).

LSC_PROPERTY_SEED replays a run. S0_LEAK_REPORT=<file> writes a JSON summary
(used for the af7ed23 proof in results/s0/).
"""
from __future__ import annotations

import json
import os
import random
import socket
import ssl
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

import registry_stub
from fixtures import secrets as planted
from fixtures.apps import HttpEcho
from fixtures.sidecar import SidecarProc, clean_env, http, run_cli
from lattice_sidecar.probe import probe

SEED = planted.seed()
WORKERS = int(os.environ.get("LSC_GATE_WORKERS", "8"))
REG_NAME, REGISTRY = registry_stub.registry()

SURFACES = ("check", "startup_log", "conn_good", "conn_refused", "conn_outbound", "/health", "/ready",
            "/about", "/version", "404", "405", "HEAD", "env", "file_content", "unknown_key", "broken_toml",
            "config_path")


def _gate_env(S: str, extra: dict | None = None) -> dict:
    return {"LSC_S": S, "LATTICE_SIDECAR_TEST": "1", "LATTICE_SIDECAR_TEST_NO_REDACT": "1", **(extra or {})}


# ------------------------------------------------------------------ configs

def _q(v) -> str:
    """A TOML value (JSON string/array/number syntax is valid TOML here)."""
    if isinstance(v, list):
        return "[" + ", ".join(_q(x) for x in v) + "]"
    return json.dumps(v)


class Base:
    """The good config the cases plant into: [admin] on a unix socket, listener 0
    inbound (hybrid, classical slot, no client auth), listener 1 outbound to
    listener 0 (pinned). Everything under its own short dir."""

    def __init__(self, pki: Path, app_sock: str):
        self.pki, self.app = pki, app_sock
        self.d = Path(tempfile.mkdtemp(prefix="lng-"))  # AF_UNIX paths must stay short
        self.admin = f"unix:{self.d}/admin.sock"

    def listeners(self) -> list[dict]:
        p, d = self.pki, self.d
        return [
            {"name": "in", "mode": "inbound", "listen": f"unix:{d}/in.sock", "upstream": f"unix:{self.app}",
             "profile": "hybrid", "cert": f"{p}/server-mldsa87.crt", "key": f"{p}/server-mldsa87.key",
             "classical_cert": f"{p}/server-p384.crt", "classical_key": f"{p}/server-p384.key",
             "handshake_timeout": 10},
            {"name": "out", "mode": "outbound", "listen": f"unix:{d}/out.sock", "upstream": f"unix:{d}/in.sock",
             "server_name": "sidecar", "profile": "pqc-only", "trust": [f"{p}/root-mldsa87.crt"],
             "allowed_peers": f"{p}/server-pin.txt", "handshake_timeout": 10},
        ]

    def toml(self, listeners: list[dict] | None = None, admin: dict | None = None, top: str = "",
             in_admin: str = "", in_listener: dict | None = None, tail: str = "") -> str:
        ls = self.listeners() if listeners is None else listeners
        adm = {"listen": self.admin} if admin is None else admin
        out = top
        out += "[admin]\n" + "".join(f"{k} = {_q(v)}\n" for k, v in adm.items()) + in_admin + "\n"
        for i, l in enumerate(ls):
            out += "[[listener]]\n" + "".join(f"{k} = {_q(v)}\n" for k, v in l.items())
            out += (in_listener or {}).get(i, "") + "\n"
        return out + tail


def _shapes(kind: str, S: str, d: Path, pki: Path) -> list[tuple[str, object]]:
    var = "${LSC_S}"
    raw = [("raw", S), ("var", var)]
    if kind == "addr":
        return raw + [("unix-path", f"unix:/nonexistent/{S}"), ("unix-var", f"unix:{d}/{var}"),
                      ("v6-host", f"[{S}]:18443"), ("host", f"{S}:18443"), ("var-port", f"{var}:18443")]
    if kind == "path":
        return raw + [("in-path", f"/pki/{S}"), ("var-in-path", f"/pki/{var}")]
    if kind == "path_list":
        return [("raw", S), ("list", [S]), ("list-var", [f"{pki}/root-mldsa87.crt", var])]
    if kind == "pin_list":
        return raw + [("list", [S]), ("list-mixed", ["a" * 96, S])]
    if kind == "int_range":
        return raw + [("float-ish", f"1{S}")]
    return raw


def _cases(base: Base, S: str):
    """Yield (label, surface, toml_text | None, args, env). `args` are the CLI
    args before --check; env is merged over _gate_env(S)."""
    d, pki = base.d, base.pki
    tables = sorted({k.split(".")[0] for k in REGISTRY if "." in k and not k.startswith("env.")})
    for key, spec in sorted(REGISTRY.items()):
        if key.startswith("env."):
            continue
        parts = key.split(".")
        for shape, val in _shapes(spec.kind, S, d, pki):
            if parts[0] == "listener":
                for i in (0, 1):
                    ls = base.listeners()
                    ls[i][parts[1]] = val
                    if parts[1] == "allowed_peers" and i == 0:
                        ls[0]["trust"] = [f"{pki}/root-mldsa87.crt"]
                    yield f"{key}[{i}].{shape}", "field", base.toml(ls), [], {}
            elif parts[0] == "admin":
                yield f"{key}.{shape}", "field", base.toml(admin={parts[1]: val}), [], {}
            elif len(parts) == 1:
                yield f"{key}.{shape}", "field", base.toml(top=f"{key} = {_q(val)}\n"), [], {}
            elif parts[0] == "profile":
                tail = f"\n[profile.p1]\n{parts[2]} = {_q(val)}\n"
                yield f"{key}.{shape}", "field", base.toml(tail=tail), [], {}
            else:
                yield f"{key}.{shape}", "field", base.toml(tail=f"\n[{parts[0]}]\n{parts[1]} = {_q(val)}\n"), [], {}
        # the file a path field points to, holding the secret
        if spec.kind in ("path", "path_list", "pin_list") and parts[0] == "listener":
            for armor in ("bare", "armored"):
                f = d / f"content-{parts[1]}-{armor}-{sum(map(ord, S)) % 100000}.txt"  # per secret
                f.write_text(S + "\n" if armor == "bare" else
                             f"-----BEGIN CERTIFICATE-----\n{S}\n-----END CERTIFICATE-----\n")
                ls = base.listeners()
                i = 1 if parts[1] in ("trust", "allowed_peers") else 0
                ls[i][parts[1]] = [str(f)] if spec.kind == "path_list" else str(f)
                if parts[1] == "key":
                    ls[i]["cert"] = f"{pki}/server-mldsa87.crt"
                if parts[1] == "classical_key":
                    ls[i]["classical_cert"] = f"{pki}/server-p384.crt"
                yield f"file:{key}.{armor}", "file_content", base.toml(ls), [], {}
    # env: the env listener (appended after the file's listeners), each variable
    env_base = {"LATTICE_SIDECAR_LISTEN": f"unix:{d}/env.sock", "LATTICE_SIDECAR_UPSTREAM": f"unix:{base.app}",
                "LATTICE_SIDECAR_CERT": f"{pki}/server-mldsa87.crt",
                "LATTICE_SIDECAR_KEY": f"{pki}/server-mldsa87.key", "LATTICE_SIDECAR_ADMIN": base.admin}
    for key, spec in sorted(REGISTRY.items()):
        if not spec.env:
            continue
        for shape, val in (("raw", S), ("var", "${LSC_S}"), ("unix", f"unix:/x/{S}")):
            yield f"env:{spec.env}.{shape}", "env", None, [], {**env_base, spec.env: val}
    # unknown key NAMES at every level
    q = json.dumps(S)
    yield "unknown.top", "unknown_key", base.toml(top=f"{q} = 1\n"), [], {}
    yield "unknown.admin", "unknown_key", base.toml(in_admin=f"{q} = 1\n"), [], {}
    for i in (0, 1):
        yield f"unknown.listener[{i}]", "unknown_key", base.toml(in_listener={i: f"{q} = 1\n"}), [], {}
        yield f"unknown.listener[{i}].value", "unknown_key", base.toml(in_listener={i: f"{q} = {q}\n"}), [], {}
        yield f"unknown.listener[{i}].dotted", "unknown_key", base.toml(in_listener={i: f"cert2.{q} = 1\n"}), [], {}
        yield f"unknown.listener[{i}].inline", "unknown_key", base.toml(in_listener={i: f"x = {{{q} = 1}}\n"}), [], {}
    yield "unknown.table", "unknown_key", base.toml(tail=f"\n[{q}]\nx = 1\n"), [], {}
    yield "unknown.array-table", "unknown_key", base.toml(tail=f"\n[[{q}]]\nx = 1\n"), [], {}
    for t in tables:
        if t in ("admin", "listener"):
            continue
        hdr = "[profile.p1]" if t == "profile" else f"[{t}]"
        yield f"unknown.{t}", "unknown_key", base.toml(tail=f"\n{hdr}\n{q} = 1\n"), [], {}
    # broken TOML
    yield "toml.dup", "broken_toml", f"{q} = 1\n{q} = 2\n", [], {}
    yield "toml.dup-inline", "broken_toml", f'[[listener]]\nx = {{{q} = 1, {q} = 2}}\n', [], {}
    yield "toml.bad-value", "broken_toml", f"key = {S}\n", [], {}
    yield "toml.unterminated", "broken_toml", f'name = "{S}\n', [], {}
    yield "toml.bad-header", "broken_toml", f"[{S}\n", [], {}
    # the config path itself
    yield "config_path.arg", "config_path", None, ["--config", f"/nonexistent/{S}"], {}
    yield "config_path.env", "config_path", None, [], {"LATTICE_SIDECAR_CONFIG": f"/nonexistent/{S}"}


# ---------------------------------------------------------------- clients

def _tls_get(addr: str, pki: Path, groups: str = "SecP384r1MLKEM1024:secp384r1") -> str:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(f"{pki}/root-mldsa87.crt")
    ctx.load_verify_locations(f"{pki}/root-p384.crt")
    ctx.set_groups(groups)
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    try:
        s.connect(addr[5:])
        with ctx.wrap_socket(s, server_hostname="sidecar") as t:
            t.sendall(b"GET /gate HTTP/1.0\r\nHost: sidecar\r\n\r\n")
            return t.recv(65536).decode("latin-1")
    except (OSError, ssl.SSLError) as e:
        return f"[client error {type(e).__name__}]"
    finally:
        s.close()


def _raw(addr: str, data: bytes) -> str:
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    try:
        s.connect(addr[5:])
        s.sendall(data)
        return s.recv(65536).decode("latin-1")
    except OSError as e:
        return f"[client error {type(e).__name__}]"
    finally:
        s.close()


# ------------------------------------------------------------------ runner

def _run_case(base: Base, S: str, kind: str, case) -> dict:
    label, surface, text, args, env = case
    scan = planted.Scanner(S)
    cdir = Path(tempfile.mkdtemp(prefix="lnc-"))
    hit_surfaces = {surface, "check"}
    outputs: list[tuple[str, str]] = []
    argv = list(args)
    if text is not None:
        cfg = cdir / "c.toml"
        cfg.write_text(text.replace(str(base.d), str(cdir)))
        argv = ["--config", str(cfg)] + argv
        for f in base.d.glob("content-*"):
            (cdir / f.name).write_text(f.read_text())
    env = {k: v.replace(str(base.d), str(cdir)) for k, v in env.items()}
    rc, out = run_cli([*argv, "--check"], clean_env(_gate_env(S, env), test_mode=True))
    outputs.append(("--check", out))
    started = False
    admin = f"unix:{cdir}/admin.sock"
    if rc == 0:
        sc = SidecarProc(cdir, env=_gate_env(S, env), args=argv, admin=admin)
        if sc.ready:
            started = True
            hit_surfaces.add("startup_log")
            if (cdir / "in.sock").exists():
                resp = _tls_get(f"unix:{cdir}/in.sock", base.pki)
                outputs.append(("conn-good", resp))
                if resp.startswith("HTTP/1.") and resp.split()[1] == "200":
                    hit_surfaces.add("conn_good")
                outputs.append(("conn-refused", _raw(f"unix:{cdir}/in.sock", b"\x16\x03\x01\x00\x05hello")))
                hit_surfaces.add("conn_refused")
            if (cdir / "out.sock").exists():
                resp = _raw(f"unix:{cdir}/out.sock", b"GET /gate-out HTTP/1.0\r\nHost: x\r\n\r\n")
                outputs.append(("conn-outbound", resp))
                if resp.startswith("HTTP/1.") and resp.split()[1] == "200":
                    hit_surfaces.add("conn_outbound")
            if (cdir / "admin.sock").exists():
                for path, method, name in (("/health", "GET", "/health"), ("/ready", "GET", "/ready"),
                                           ("/about", "GET", "/about"), ("/version", "GET", "/version"),
                                           ("/nope", "GET", "404"), ("/", "POST", "405"),
                                           ("/about", "HEAD", "HEAD")):
                    try:
                        outputs.append((f"admin {method} {path}", http(admin, path, method)[1]))
                        hit_surfaces.add(name)
                    except OSError as e:
                        outputs.append((f"admin {method} {path}", f"[admin error {type(e).__name__}]"))
            time.sleep(0.2)  # let the connection log lines land
        outputs.append(("process output", sc.stop()))
    leaks = []
    for where, text_out in outputs:
        hits = scan.hits(text_out)
        if hits:
            leaks.append({"where": where, "run": hits[0], "snippet": scan.snippet(text_out, hits[0])})
        if "Traceback (most recent call last)" in text_out:
            leaks.append({"where": where, "run": "<traceback>", "snippet": text_out[-400:]})
    return {"case": label, "secret": kind, "rc": rc, "started": started, "surfaces": sorted(hit_surfaces),
            "leaks": leaks}


@pytest.fixture(scope="module")
def gate_app():
    d = Path(tempfile.mkdtemp(prefix="lna-"))
    app = HttpEcho(f"unix:{d}/app.sock")
    yield f"{d}/app.sock"
    app.close()


def _report(results: list[dict]) -> dict:
    leaking = [r for r in results if r["leaks"]]
    summary = {"seed": SEED, "registry": REG_NAME, "cases": len(results), "leaking_cases": len(leaking),
               "started": sum(r["started"] for r in results),
               "leaks": [{"case": r["case"], "secret": r["secret"], **r["leaks"][0]} for r in leaking]}
    if os.environ.get("S0_LEAK_REPORT"):
        Path(os.environ["S0_LEAK_REPORT"]).write_text(json.dumps({**summary, "results": results}, indent=1))
    return summary


def test_no_secrets(pki, gate_app):
    """The I-4 gate: every case, every surface, real processes, redaction off."""
    rng = random.Random(SEED)
    base = Base(pki, gate_app)
    jobs = []
    for kind, S in planted.secrets_for_run(rng):
        for case in _cases(base, S):
            jobs.append((kind, S, case))
    with ThreadPoolExecutor(WORKERS) as ex:
        results = list(ex.map(lambda j: _run_case(base, j[1], j[0], j[2]), jobs))
    summary = _report(results)
    hit = set().union(*(set(r["surfaces"]) for r in results))
    missing = [s for s in SURFACES if s not in hit]
    lines = [f"[seed {SEED}, registry {REG_NAME}] {summary['leaking_cases']} of {summary['cases']} cases leak"]
    lines += [f"  {l['case']} ({l['secret']}) via {l['where']}: ...{l['snippet']}..." for l in summary["leaks"][:40]]
    assert not summary["leaks"], "\n".join(lines)
    assert not missing, f"[seed {SEED}] surfaces never exercised: {missing}"
    assert summary["started"] >= 10, summary["started"]  # the running paths were really hit


def test_no_secrets_version_help():
    """--version and --help with the secret in every LATTICE_SIDECAR_* variable."""
    rng = random.Random(SEED ^ 0x7E1)
    for _, S in planted.secrets_for_run(rng):
        scan = planted.Scanner(S)
        env = {spec.env: S for spec in REGISTRY.values() if spec.env}
        for args in (["--version"], ["--help"]):
            rc, out = run_cli(args, clean_env(_gate_env(S, env)))
            assert rc == 0, (args, rc, out)
            assert not scan.hits(out) and "Traceback" not in out, (args, out)


@pytest.mark.v1_change("S5", "argparse echoes unknown arguments; v1 prints a safe usage error and exits 64 (ICD I-4, I-6)")
def test_no_secrets_in_cli_usage_errors():
    """A CLI argument is operator input like a config value (ICD I-4). v0's
    argparse prints `unrecognized arguments: <the argument>`."""
    rng = random.Random(SEED ^ 0xC11)
    leaks = []
    for _, S in planted.secrets_for_run(rng):
        scan = planted.Scanner(S)
        for args in ([f"--{S}"], [f"--config={S}", f"--x={S}"], [S], ["--check", S]):
            rc, out = run_cli(args, clean_env(_gate_env(S)))
            if scan.hits(out) or "Traceback" in out:
                leaks.append((args[0][:20], out[-300:]))
    assert not leaks, leaks


@pytest.mark.v1_change("S5", "v0 has no SIGHUP reload: the signal ends the process (ICD I-9)")
def test_no_secrets_across_reload(pki, gate_app):
    """Start clean, then move the secret into a field and SIGHUP: neither the
    failed reload nor a later good one may print it. Each SIGHUP waits for
    ITS OWN outcome (counted, so an earlier reload's event never matches)."""
    rng = random.Random(SEED ^ 0x4E1)
    base = Base(pki, gate_app)
    outcomes = ("reload_ok", "reload_failed", "reload_requires_restart")
    for kind, S in planted.secrets_for_run(rng):
        scan = planted.Scanner(S)
        cdir = Path(tempfile.mkdtemp(prefix="lnr-"))
        cfg = cdir / "c.toml"
        cfg.write_text(base.toml().replace(str(base.d), str(cdir)))
        sc = SidecarProc(cdir, config_path=cfg, env=_gate_env(S), admin=f"unix:{cdir}/admin.sock")
        assert sc.ready, sc.stop()
        # I-8 FC7 / I-9: a cert or pin file that does not exist fails; upstream
        # is restart-only; name is reloadable, but only the DNS-label secret is
        # a valid name ([A-Za-z0-9_.-]{1,64}), so the base64 one fails.
        want = {"cert": "reload_failed", "upstream": "reload_requires_restart",
                "name": "reload_ok" if kind == "dns" else "reload_failed", "allowed_peers": "reload_failed"}
        for field, expect in want.items():
            ls = base.listeners()
            ls[0][field] = S if field != "upstream" else f"unix:/x/{S}"
            cfg.write_text(base.toml(ls).replace(str(base.d), str(cdir)))
            n = sum(len(sc.events(e)) for e in outcomes)
            sc.sighup()
            deadline = time.time() + 10
            while len(got := [r for r in sc.logs() if r.get("event") in outcomes]) <= n and time.time() < deadline:
                time.sleep(0.05)
            assert len(got) > n, f"no reload outcome for {field}:\n{sc.text()}"
            assert got[n]["event"] == expect, (field, kind, got[n]["event"])
        about = sc.admin("/about")[1]
        out = sc.stop()
        assert sc.proc.returncode == 0, out
        assert not scan.hits(out + about), scan.snippet(out + about, scan.hits(out + about)[0])


def _pin_of(pin_file: Path) -> str:
    return next(ln.split()[0] for ln in pin_file.read_text().splitlines()
                if ln.strip() and not ln.lstrip().startswith("#"))


def test_no_secrets_pinned_accept(pki, gate_app):
    """ICR-3-S8 part 2. allowed_peers holds the connecting peer's REAL pin, as a
    pin file and inline (plain hex, sha384/ prefix, upper case); a pinned
    outbound listener holds the server's real pin (pin file). Every handshake
    completes and is admitted by that pin, the last-resort redaction is OFF, and
    neither pin may appear in the process output, /about or /ready: accept and
    connect log `peer_pin_index` (ICD I-3, I-5), never the allowlist entry."""
    client_pin, server_pin = _pin_of(pki / "pins.txt"), _pin_of(pki / "server-pin.txt")
    cdir = Path(tempfile.mkdtemp(prefix="lnp-"))
    forms = {"file": str(pki / "pins.txt"), "hex": [client_pin], "sha384": [f"sha384/{client_pin}"],
             "upper": [client_pin.upper()]}
    ls = [{"name": f"pin-{k}", "mode": "inbound", "listen": f"unix:{cdir}/{k}.sock", "upstream": f"unix:{gate_app}",
           "profile": "pqc-only", "cert": f"{pki}/server-mldsa87.crt", "key": f"{pki}/server-mldsa87.key",
           "trust": [f"{pki}/root-mldsa87.crt"], "allowed_peers": v, "handshake_timeout": 10}
          for k, v in forms.items()]
    ls.append({"name": "pin-out", "mode": "outbound", "listen": f"unix:{cdir}/out.sock",
               "upstream": f"unix:{cdir}/file.sock", "server_name": "sidecar", "profile": "pqc-only",
               "trust": [f"{pki}/root-mldsa87.crt"], "cert": f"{pki}/client-known.crt",
               "key": f"{pki}/client-known.key", "allowed_peers": str(pki / "server-pin.txt"),
               "handshake_timeout": 10})
    admin = f"unix:{cdir}/admin.sock"
    text = "[admin]\n" + f"listen = {_q(admin)}\n\n" + "".join(
        "[[listener]]\n" + "".join(f"{k} = {_q(v)}\n" for k, v in l.items()) + "\n" for l in ls)
    env = {"LATTICE_SIDECAR_TEST": "1", "LATTICE_SIDECAR_TEST_NO_REDACT": "1"}
    sc = SidecarProc(cdir, config_text=text, env=env, admin=admin)
    assert sc.ready, sc.stop()
    try:
        for i, k in enumerate(forms):
            r = probe(f"unix:{cdir}/{k}.sock", groups="SecP384r1MLKEM1024", ca=[f"{pki}/root-mldsa87.crt"],
                      cert=f"{pki}/client-known.crt", key=f"{pki}/client-known.key", server_name="sidecar",
                      path="/gate-pin")
            assert r.get("ok") and r.get("status") == 200, (k, r, sc.text())
            ev = sc.wait_event("tls_accepted", listener=i)
            assert ev.get("peer_pin_index") == 1 and "peer_pin" not in ev, (k, ev)
        resp = _raw(f"unix:{cdir}/out.sock", b"GET /gate-pin-out HTTP/1.0\r\nHost: x\r\n\r\n")
        assert resp.startswith("HTTP/1.") and resp.split()[1] == "200", (resp, sc.text())
        ev = sc.wait_event("tls_connected", listener=len(forms))
        assert ev.get("peer_pin_index") == 1 and "peer_pin" not in ev, ev
        admin_out = sc.admin("/about")[1] + sc.admin("/ready")[1]
        time.sleep(0.2)  # let the connection log lines land
    finally:
        out = sc.stop()
    for name, pin in (("client allowlist pin", client_pin), ("server allowlist pin", server_pin)):
        scan = planted.Scanner(pin)
        hits = scan.hits(out + admin_out)
        assert not hits, f"{name} printed: ...{scan.snippet(out + admin_out, hits[0])}..."
    assert "Traceback (most recent call last)" not in out, out[-400:]
