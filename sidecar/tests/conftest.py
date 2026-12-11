"""Fixtures: an ephemeral demo PKI, the unmodified echo app, and a sidecar
subprocess. Everything runs on unix sockets under a tmp dir (no TCP, no hosts),
so the same proofs run where loopback TCP is firewalled.

Needs Python >= 3.15 linked to OpenSSL >= 3.5, and an OpenSSL >= 3.5 CLI for
the PKI ($LATTICE_TEST_OPENSSL, default `openssl`).
"""
from __future__ import annotations

import json
import os
import shutil
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SIDECAR = HERE.parent
sys.path.insert(0, str(SIDECAR))
sys.path.insert(0, str(HERE))

# Every sidecar a test starts runs in test mode: an unregistered log event or
# field raises (ICD I-5). tests/fixtures/sidecar.py sets it per process too.
os.environ["LATTICE_SIDECAR_TEST"] = "1"

# --- v0 -> v1 behaviour changes (packet S0, Do 8) -------------------------
# @pytest.mark.v1_change("S1", "why")    asserts v1 behaviour the section has
#     not delivered yet: a STRICT expected failure until that section merges.
# @pytest.mark.v0_behaviour("S5", "why") asserts v0 behaviour that section
#     retires: runs normally until it merges, then a STRICT expected failure
#     (kept, never deleted; listed under "changed from v0" in the notes).
# The flip for a merge is one edit: add the section to DELIVERED.
DELIVERED = {"S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8"}


def pytest_configure(config):
    config.addinivalue_line("markers", "v1_change(section, reason): v1 behaviour owed by SECTION (strict xfail "
                                       "until SECTION is in conftest.DELIVERED)")
    config.addinivalue_line("markers", "v0_behaviour(section, reason): v0 behaviour SECTION retires (strict "
                                       "xfail once SECTION is in conftest.DELIVERED)")


def pytest_collection_modifyitems(config, items):
    for item in items:
        for m in item.iter_markers("v1_change"):
            sec, why = m.args[0], (m.args[1] if len(m.args) > 1 else "")
            if sec not in DELIVERED:
                item.add_marker(pytest.mark.xfail(strict=True, reason=f"v1 change owed by {sec}: {why}"))
        for m in item.iter_markers("v0_behaviour"):
            sec, why = m.args[0], (m.args[1] if len(m.args) > 1 else "")
            if sec in DELIVERED:
                item.add_marker(pytest.mark.xfail(strict=True, reason=f"v0 behaviour retired by {sec}: {why}"))


if ssl.OPENSSL_VERSION_INFO < (3, 5) or not hasattr(ssl.SSLContext, "set_groups"):
    pytest.skip(f"needs Python>=3.15 + OpenSSL>=3.5 (have {sys.version.split()[0]}, {ssl.OPENSSL_VERSION})",
                allow_module_level=True)


def _openssl_cli() -> str | None:
    exe = os.environ.get("LATTICE_TEST_OPENSSL", "openssl")
    if not shutil.which(exe):
        return None
    out = subprocess.run([exe, "version"], capture_output=True, text=True).stdout.split()
    if len(out) < 2:
        return None
    major, minor = (int(x) for x in out[1].split(".")[:2])
    return exe if (major, minor) >= (3, 5) else None


@pytest.fixture(scope="session")
def pki(tmp_path_factory) -> Path:
    exe = _openssl_cli()
    if not exe:
        pytest.skip("no OpenSSL >= 3.5 CLI (set LATTICE_TEST_OPENSSL)")
    out = tmp_path_factory.mktemp("pki")
    subprocess.run(["sh", str(SIDECAR / "demo" / "gen-demo-pki.sh"), str(out)], check=True,
                   env={**os.environ, "OPENSSL": exe}, capture_output=True)
    return out


@pytest.fixture(scope="session")
def pki_v1(tmp_path_factory):
    """The v1 test PKI (tests/fixtures/pki.py): every algorithm, bad and rotation certs."""
    from fixtures.pki import make_pki, openssl_cli
    if not openssl_cli():
        pytest.skip("no OpenSSL >= 3.5 CLI (set LATTICE_TEST_OPENSSL)")
    return make_pki(tmp_path_factory.mktemp("pki-v1"))


@pytest.fixture(scope="session")
def sockdir(tmp_path_factory) -> Path:
    # AF_UNIX paths are limited to ~107 bytes; pytest tmp paths can be long.
    import tempfile
    d = Path(tempfile.mkdtemp(prefix="lsc-"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


class EchoApp:
    def __init__(self, addr: str):
        import echo_app
        self.requests: list[str] = []
        app = self

        class Counting(echo_app.Echo):  # Echo itself is untouched; this only counts requests
            def do_GET(self):
                app.requests.append(self.path)
                super().do_GET()

        self.addr = addr
        self.srv = echo_app.make_server(addr)
        self.srv.RequestHandlerClass = Counting
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()


@pytest.fixture(scope="session")
def app(sockdir):
    a = EchoApp(f"unix:{sockdir}/app.sock")
    yield a
    a.close()


class Sidecar:
    def __init__(self, config_text: str, workdir: Path, env=None):
        self.cfg = workdir / f"sidecar-{id(self)}.toml"
        self.cfg.write_text(config_text)
        self.logf = workdir / f"sidecar-{id(self)}.log"
        self._fh = open(self.logf, "w")
        self.proc = subprocess.Popen([sys.executable, "-m", "lattice_sidecar", "--config", str(self.cfg)],
                                     cwd=SIDECAR, stdout=self._fh, stderr=subprocess.STDOUT,
                                     env={**os.environ, **(env or {})})
        deadline = time.time() + 15
        while time.time() < deadline:
            if any(r.get("event") == "ready" for r in self.logs()):
                return
            if self.proc.poll() is not None:
                raise RuntimeError(f"sidecar exited {self.proc.returncode}: {self.logf.read_text()}")
            time.sleep(0.05)
        raise RuntimeError(f"sidecar not ready: {self.logf.read_text()}")

    def logs(self) -> list[dict]:
        out = []
        for ln in self.logf.read_text().splitlines():
            try:
                out.append(json.loads(ln))
            except json.JSONDecodeError:
                out.append({"event": "raw", "line": ln})
        return out

    def events(self, event: str, **match) -> list[dict]:
        return [r for r in self.logs() if r.get("event") == event
                and all(r.get(k) == v for k, v in match.items())]

    def wait_event(self, event: str, timeout=5.0, **match) -> dict:
        deadline = time.time() + timeout
        while time.time() < deadline:
            ev = self.events(event, **match)
            if ev:
                return ev[-1]
            time.sleep(0.05)
        raise AssertionError(f"no {event} {match} in log:\n{self.logf.read_text()}")

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self._fh.close()
        refused = self.events("log_field_refused")
        assert not refused, f"unregistered log events/fields (ICD I-5): {refused}"


def demo_config(pki: Path, d: Path) -> str:
    return f"""
[admin]
listen = "unix:{d}/admin.sock"

[[listener]]
name = "public"
mode = "inbound"
listen = "unix:{d}/public.sock"
upstream = "unix:{d}/app.sock"
profile = "hybrid"
cert = "{pki}/server-mldsa87.crt"
key = "{pki}/server-mldsa87.key"
classical_cert = "{pki}/server-p384.crt"
classical_key = "{pki}/server-p384.key"

[[listener]]
name = "pinned"
mode = "inbound"
listen = "unix:{d}/pinned.sock"
upstream = "unix:{d}/app.sock"
profile = "pqc-only"
cert = "{pki}/server-mldsa87.crt"
key = "{pki}/server-mldsa87.key"
trust = ["{pki}/root-mldsa87.crt"]
allowed_peers = "{pki}/pins.txt"

[[listener]]
name = "out"
mode = "outbound"
listen = "unix:{d}/out.sock"
upstream = "unix:{d}/pinned.sock"
server_name = "sidecar"
profile = "pqc-only"
trust = ["{pki}/root-mldsa87.crt"]
cert = "{pki}/client-known.crt"
key = "{pki}/client-known.key"
allowed_peers = "{pki}/server-pin.txt"

[[listener]]
name = "out-wrongpin"
mode = "outbound"
listen = "unix:{d}/out-wrongpin.sock"
upstream = "unix:{d}/pinned.sock"
server_name = "sidecar"
profile = "pqc-only"
trust = ["{pki}/root-mldsa87.crt"]
cert = "{pki}/client-known.crt"
key = "{pki}/client-known.key"
allowed_peers = "{pki}/pins.txt"
"""


@pytest.fixture(scope="session")
def sidecar(pki, sockdir, app):
    sc = Sidecar(demo_config(pki, sockdir), sockdir)
    yield sc
    sc.stop()
