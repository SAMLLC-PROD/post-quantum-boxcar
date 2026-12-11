"""S6: the image HEALTHCHECK (packaging/image/healthcheck.py, ICD I-7).

It must find the admin address the way the sidecar does (config.load), check
/ready there, skip (exit 0) when admin is off, and print nothing (ICD I-4: the
HEALTHCHECK output is an output, and the admin address is a config value).
"""
from __future__ import annotations

import http.server
import importlib.util
import os
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from lattice_sidecar import config

SIDECAR = Path(__file__).resolve().parents[1]
HC_PATH = SIDECAR / "packaging" / "image" / "healthcheck.py"
_spec = importlib.util.spec_from_file_location("s6_healthcheck", HC_PATH)
hc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hc)

# Run the healthcheck as its own process, with no /proc to search, so it reads
# only the environment the test gives it (a session sidecar may be running).
HC_CMD = [sys.executable, "-c", "import importlib.util, sys; from pathlib import Path; "
          f"s = importlib.util.spec_from_file_location('hc', {str(HC_PATH)!r}); m = importlib.util.module_from_spec(s); "
          "s.loader.exec_module(m); sys.exit(m.main(proc=Path('/nonexistent-proc')))"]
SECRETISH = "Zq7xV3nK9pL2mW8rT4yB6cD1fG5hJ0sA3eU7iO9kN2bM4vC8xZ6"


def _cfg(tmp_path: Path, pki: Path, admin: str | None) -> Path:
    adm = f'[admin]\nlisten = "{admin}"\n\n' if admin is not None else ""
    p = tmp_path / "sidecar.toml"
    p.write_text(adm + f"""[[listener]]
name = "a"
mode = "inbound"
listen = "127.0.0.1:18443"
upstream = "127.0.0.1:18080"
cert = "{pki}/server-mldsa87.crt"
key = "{pki}/server-mldsa87.key"
""")
    return p


def _sidecar_view(path: Path, env: dict) -> str | None:
    """What config.load() makes of the admin setting, as the healthcheck's string form."""
    old = dict(os.environ)
    os.environ.clear()
    os.environ.update(env)          # config._expand uses os.path.expandvars
    try:
        a = config.load(str(path), env).admin
    finally:
        os.environ.clear()
        os.environ.update(old)
    if a is None:
        return None
    return f"unix:{a.path}" if a.path else f"{a.host}:{a.port}"


def _hc_view(path: Path, env: dict) -> str | None:
    s = hc.admin_setting(["python", "-m", "lattice_sidecar", "--config", str(path)], env)
    if s is None:
        return None
    kind, where = hc.target(s)
    return f"unix:{where}" if kind == "unix" else f"{where[0]}:{where[1]}"


@pytest.mark.parametrize("admin,env,want", [
    ("127.0.0.1:9901", {}, "127.0.0.1:9901"),
    ("0.0.0.0:9902", {}, "127.0.0.1:9902"),            # wildcard bind -> checked on loopback
    ("[::]:9903", {}, "::1:9903"),
    ("off", {}, None),
    (None, {}, None),                                   # no [admin] table
    ("${ADM_HOST}:9904", {"ADM_HOST": "127.0.0.1"}, "127.0.0.1:9904"),
    ("127.0.0.1:9905", {"LATTICE_SIDECAR_ADMIN": "127.0.0.1:9906"}, "127.0.0.1:9906"),   # env wins
    ("127.0.0.1:9907", {"LATTICE_SIDECAR_ADMIN": ""}, "127.0.0.1:9907"),                 # empty env: file
    ("127.0.0.1:9908", {"LATTICE_SIDECAR_ADMIN": "off"}, None),
    ("unix:/run/lattice-sidecar/admin.sock", {}, "unix:/run/lattice-sidecar/admin.sock"),
])
def test_admin_address_matches_config_load(tmp_path, pki, admin, env, want):
    p = _cfg(tmp_path, pki, admin)
    got = _hc_view(p, env)
    assert got == want
    side = _sidecar_view(p, env)
    if side is None:
        assert got is None
    else:   # config.load keeps the bind address; the healthcheck dials loopback for a wildcard
        host = side.rsplit(":", 1)[0]
        assert got == side or host in ("0.0.0.0", "::"), (got, side)


def test_ready_against_the_running_sidecar(sidecar):
    """The session sidecar (conftest) serves admin on a unix socket: the check passes."""
    s = hc.admin_setting(["python", "-m", "lattice_sidecar", "--config", str(sidecar.cfg)], dict(os.environ))
    assert s and s.startswith("unix:")
    assert hc.ready(*hc.target(s)) is True
    assert hc.about_version(*hc.target(s)) == __import__("lattice_sidecar").__version__


class _H(http.server.BaseHTTPRequestHandler):
    code = 200

    def do_GET(self):  # noqa: N802
        self.send_response(self.code if self.path == "/ready" else 404)
        self.end_headers()
        self.wfile.write(b'{"ready":true}' if self.code == 200 else b'{"ready":false}')

    def log_message(self, *a):
        pass


@pytest.mark.parametrize("code,rc", [(200, 0), (503, 1)])
def test_exit_code_follows_ready_and_prints_nothing(code, rc):
    handler = type("H", (_H,), {"code": code})
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        env = {**os.environ, "LATTICE_SIDECAR_ADMIN": f"127.0.0.1:{srv.server_address[1]}"}
        r = subprocess.run(HC_CMD, env=env, capture_output=True, text=True, timeout=10)
    finally:
        srv.shutdown()
    assert r.returncode == rc
    assert r.stdout == "" and r.stderr == ""


def test_unreachable_and_bad_settings_are_silent_failures(tmp_path):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()           # nothing listens there now
    for adm in (f"127.0.0.1:{port}", f"{SECRETISH}:{port}", f"unix:/nonexistent/{SECRETISH}", SECRETISH):
        env = {**os.environ, "LATTICE_SIDECAR_ADMIN": adm}
        r = subprocess.run(HC_CMD, env=env, capture_output=True, text=True, timeout=10)
        assert r.returncode == 1
        assert r.stdout == "" and r.stderr == "", "the healthcheck must print nothing (ICD I-4)"


def test_admin_off_skips(tmp_path):
    env = {**os.environ, "LATTICE_SIDECAR_ADMIN": "off"}
    r = subprocess.run(HC_CMD, env=env, capture_output=True, text=True, timeout=10)
    assert (r.returncode, r.stdout, r.stderr) == (0, "", "")


def test_unreadable_config_is_a_silent_failure(tmp_path):
    bad = tmp_path / "bad.toml"
    bad.write_text(f'[admin]\nlisten = "{SECRETISH}\n')       # broken TOML holding a secret-shaped value
    env = {k: v for k, v in os.environ.items() if k != "LATTICE_SIDECAR_ADMIN"}
    env["LATTICE_SIDECAR_CONFIG"] = str(bad)
    r = subprocess.run(HC_CMD, env=env, capture_output=True, text=True, timeout=10)
    assert r.returncode == 1 and r.stdout == "" and r.stderr == ""


# --- review finding 1 (S6 review, Medium): the v1 default admin address.
# ICD I-1 / S1 config.py: a v1 file (config_version = 1) with no [admin] listen,
# or a file-less v1 env listener, listens on 127.0.0.1:9901 (V1_ADMIN_DEFAULT).
# v0 had no default admin. The healthcheck must dial the default, not skip.
V1_DEFAULT = "127.0.0.1:9901"


def _v1_file(tmp_path: Path, admin_block: str) -> Path:
    p = tmp_path / "v1.toml"
    p.write_text(f"config_version = 1\n{admin_block}\n[[listener]]\nname = \"a\"\nmode = \"inbound\"\n"
                 "listen = \"127.0.0.1:18443\"\nupstream = \"127.0.0.1:18080\"\n")
    return p


@pytest.mark.parametrize("admin_block,env,want", [
    ("", {}, V1_DEFAULT),                                           # no [admin] table
    ("[admin]\n", {}, V1_DEFAULT),                                  # table without listen
    ('[admin]\nlisten = "off"\n', {}, None),                        # explicit off stays off
    ('[admin]\nlisten = ""\n', {}, None),
    ('[admin]\nlisten = "127.0.0.1:9911"\n', {}, "127.0.0.1:9911"),
    ("", {"LATTICE_SIDECAR_ADMIN": "off"}, None),                   # env still wins
    ("", {"LATTICE_SIDECAR_ADMIN": "127.0.0.1:9912"}, "127.0.0.1:9912"),
    ("", {"LATTICE_SIDECAR_ADMIN": ""}, V1_DEFAULT),                # empty env: the file's (default) value
])
def test_v1_file_without_admin_listen_is_the_default(tmp_path, admin_block, env, want):
    p = _v1_file(tmp_path, admin_block)
    assert hc.admin_setting(["python", "-m", "lattice_sidecar", "--config", str(p)], env) == want
    # When the data plane reads schema v1 (S1 merged), it must agree with config.load().
    if getattr(config, "V1_ADMIN_DEFAULT", None) is not None:
        assert config.V1_ADMIN_DEFAULT == V1_DEFAULT


def test_v0_file_without_admin_stays_off(tmp_path, pki):
    p = _cfg(tmp_path, pki, None)                       # no config_version: v0, no default admin
    assert hc.admin_setting(["python", "-m", "lattice_sidecar", "--config", str(p)], {}) is None


@pytest.mark.parametrize("env,want", [
    ({"LATTICE_SIDECAR_LISTEN": "127.0.0.1:18443", "LATTICE_SIDECAR_CRYPTO_PROFILE": "cnsa2"}, V1_DEFAULT),
    ({"LATTICE_SIDECAR_LISTEN": "127.0.0.1:18443", "LATTICE_SIDECAR_RELOAD_WATCH": "true"}, V1_DEFAULT),
    ({"LATTICE_SIDECAR_LISTEN": "127.0.0.1:18443", "LATTICE_SIDECAR_PROFILE": "pqc-only"}, None),   # v0 env
    ({"LATTICE_SIDECAR_LISTEN": "127.0.0.1:18443"}, None),                                          # no v1 var: v0
])
def test_file_less_env_listener_follows_its_schema(monkeypatch, tmp_path, env, want):
    monkeypatch.setattr(hc, "DEFAULT_CONFIG", str(tmp_path / "absent.toml"))
    assert hc.admin_setting(["python", "-m", "lattice_sidecar"], env) == want


def _fake_proc(root: Path, argv: list[str], env: dict) -> Path:
    d = root / "proc" / "1"
    d.mkdir(parents=True)
    (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
    (d / "environ").write_bytes(b"\0".join(f"{k}={v}".encode() for k, v in env.items()) + b"\0")
    return root / "proc"


@pytest.mark.parametrize("ready_answer,rc", [(True, 0), (False, 1)])
def test_main_dials_the_v1_default_and_follows_ready(monkeypatch, tmp_path, ready_answer, rc):
    """The HEALTHCHECK path end to end (fake /proc of the sidecar): exit = /ready at 127.0.0.1:9901."""
    p = _v1_file(tmp_path, "")
    proc = _fake_proc(tmp_path, ["python", "-m", "lattice_sidecar", "--config", str(p)], {})
    dialled = []
    monkeypatch.setattr(hc, "ready", lambda kind, where, timeout=2.0: dialled.append((kind, where)) or ready_answer)
    monkeypatch.setattr(sys, "argv", ["healthcheck.py"])
    assert hc.main(proc=proc) == rc
    assert dialled == [("tcp", ("127.0.0.1", 9901))]


def test_about_version_uses_the_v1_default(monkeypatch, tmp_path, capsys):
    p = _v1_file(tmp_path, "")
    proc = _fake_proc(tmp_path, ["python", "-m", "lattice_sidecar", "--config", str(p)], {})
    monkeypatch.setattr(hc, "about_version", lambda kind, where, timeout=2.0: f"v@{where[0]}:{where[1]}")
    monkeypatch.setattr(sys, "argv", ["healthcheck.py", "--about-version"])
    assert hc.main(proc=proc) == 0
    assert capsys.readouterr().out.strip() == "v@127.0.0.1:9901"
