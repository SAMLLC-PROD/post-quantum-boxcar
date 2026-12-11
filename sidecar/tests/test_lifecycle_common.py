"""Helpers shared by the S5 lifecycle tests (no tests in this file).

Everything runs on unix sockets under short tmp dirs, contacts no host, and
uses the I-12 fixtures (pki_v1, SidecarProc, TcpEcho, HttpEcho). A helper that
should become a shared fixture goes to S0 as a promotion request (I-12).
"""
from __future__ import annotations

import hashlib
import json
import shutil
import socket
import ssl
import tempfile
import threading
import time
from pathlib import Path

import pytest
from types import SimpleNamespace

from fixtures.apps import TcpEcho
from fixtures.sidecar import SidecarProc, http

HYBRID = "SecP384r1MLKEM1024"


def extra_pki(pki):
    """Leaves the S5 tests add to the session PKI (idempotent): a second
    ML-DSA-87 root with a client under it, a second P-384 leaf."""
    if not (pki.dir / "s5-client2.crt").exists():
        pki.issue("s5-p384-b", "root-p384", alg="p384")
        pki.root("s5-root2", "mldsa87", "TEST second ML-DSA-87 root (S5)")
        pki.issue("s5-client2", "s5-root2", alg="mldsa87", cn="client-2", eku="clientAuth", san=None)
    return pki


class PlainLink:
    """A long-lived plaintext link into an OUTBOUND listener (unix:/path); a
    thread reads the counter the remote app streams back."""

    def __init__(self, addr: str):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(30)
        self.sock.connect(addr[5:])
        self.last = 0
        self.closed = threading.Event()
        threading.Thread(target=self._read, daemon=True).start()

    _read = None  # set below (shared with Link)
    rising = None

    def close(self) -> None:
        # shutdown() first: close() alone does not send FIN while the reader
        # thread is blocked in recv() on the same socket.
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def short_dir(prefix: str = "s5-") -> Path:
    return Path(tempfile.mkdtemp(prefix=prefix))  # AF_UNIX paths must stay short


def toml_listener(**kv) -> str:
    out = "[[listener]]\n"
    for k, v in kv.items():
        if v is None:
            continue
        out += f"{k} = {json.dumps(v)}\n"
    return out + "\n"


def config(d: Path, *listeners: dict, admin: str | None = "admin.sock") -> str:
    text = f'[admin]\nlisten = "unix:{d}/{admin}"\n\n' if admin else ""
    return text + "".join(toml_listener(**l) for l in listeners)


def inbound(d: Path, pki, name="in", upstream="app.sock", **kw) -> dict:
    base = {"name": name, "mode": "inbound", "listen": f"unix:{d}/{name}.sock", "upstream": f"unix:{d}/{upstream}",
            "profile": "pqc-only", "cert": f"{d}/live.crt", "key": f"{d}/live.key"}
    base.update(kw)
    return base


def install(pki, src: str, d: Path, dst: str = "live") -> None:
    """Install pki SRC.crt/.key as D/DST.crt/.key, atomically per file (an
    in-place rotation: same paths, new content)."""
    for ext in ("crt", "key"):
        tmp = d / f".{dst}.{ext}.tmp"
        shutil.copyfile(pki[f"{src}.{ext}"], tmp)
        tmp.chmod(0o600 if ext == "key" else 0o644)
        tmp.replace(d / f"{dst}.{ext}")


def write_atomic(path: Path, text: str) -> None:
    tmp = path.with_name("." + path.name + ".tmp")
    tmp.write_text(text)
    tmp.replace(path)


def spki_pin_of_der(cert_der: bytes) -> str:
    import sys
    from pathlib import Path as _P
    sys.path.insert(0, str(_P(__file__).resolve().parents[1]))
    from lattice_sidecar import der
    return der.spki_pin(cert_der)


def tls_connect(addr: str, pki, *, client: str | None = None, groups: str = HYBRID, ca: str = "root-mldsa87.crt",
                timeout: float = 5.0, server_name: str = "sidecar",
                sigalgs: str | None = None) -> tuple[ssl.SSLSocket | None, dict]:
    """A TLS 1.3 client socket to a sidecar inbound listener (unix:/path).
    Returns (socket or None, facts: ok, pin (server SPKI pin), error)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(str(pki[ca]))
    ctx.set_groups(groups)
    if sigalgs:
        ctx.set_server_sigalgs(sigalgs)
    if client:
        ctx.load_cert_chain(str(pki[f"{client}.crt"]), str(pki[f"{client}.key"]))
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    try:
        s.connect(addr[5:] if addr.startswith("unix:") else addr)
        t = ctx.wrap_socket(s, server_hostname=server_name)
        return t, {"ok": True, "pin": spki_pin_of_der(t.getpeercert(binary_form=True)), "error": None}
    except (OSError, ssl.SSLError) as e:
        s.close()
        return None, {"ok": False, "pin": None, "error": type(e).__name__}


def request(addr: str, pki, *, payload: bytes = b"ping\n", **kw) -> dict:
    """One TLS request/response through an inbound listener to a TCP echo app.
    relayed=True only if upstream bytes came back (the peer was relayed)."""
    t, facts = tls_connect(addr, pki, **kw)
    if t is None:
        return {**facts, "relayed": False}
    try:
        t.sendall(payload)
        data = b""
        while len(data) < len(payload):
            chunk = t.recv(65536)
            if not chunk:
                break
            data += chunk
        facts["relayed"] = bool(data)  # echo app: the payload; counter app: digits
    except (OSError, ssl.SSLError) as e:
        facts["relayed"] = False
        facts["error"] = type(e).__name__
    finally:
        t.close()
    return facts


class Link:
    """A long-lived TLS link to a TcpEcho(counter=True) app behind the sidecar.
    A thread reads the streamed counter; `last` rises while the link is up."""

    def __init__(self, addr: str, pki, client: str | None = None, **kw):
        self.sock, self.facts = tls_connect(addr, pki, client=client, timeout=30, **kw)
        assert self.sock is not None, self.facts
        self.sock.settimeout(30)
        self.last = 0
        self.closed = threading.Event()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        buf = b""
        try:
            while chunk := self.sock.recv(4096):
                buf += chunk
                *lines, buf = buf.split(b"\n")
                for ln in lines:
                    if ln.strip().isdigit():
                        self.last = int(ln)
        except (OSError, ssl.SSLError):
            pass
        self.closed.set()

    def rising(self, timeout: float = 5.0) -> bool:
        """True once the counter has moved on by at least 2 since the call."""
        a = self.last
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.last >= a + 2:
                return True
            time.sleep(0.05)
        return False

    def close(self) -> None:
        # shutdown() first: close() alone does not send FIN while the reader
        # thread is blocked in recv() on the same socket.
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def start(d: Path, text: str, **kw) -> SidecarProc:
    sc = SidecarProc(d, config_text=text, admin=f"unix:{d}/admin.sock", **kw)
    assert sc.ready, sc.stop()
    return sc


def reload_and_wait(sc: SidecarProc, timeout: float = 10.0) -> dict:
    """SIGHUP, then wait for THIS reload's outcome (counted, not matched against
    earlier events)."""
    names = ("reload_ok", "reload_failed", "reload_requires_restart")
    n = sum(len(sc.events(e)) for e in names)
    sc.sighup()
    deadline = time.time() + timeout
    while time.time() < deadline:
        outs = [r for r in sc.logs() if r.get("event") in names]
        if len(outs) > n:
            return outs[n]
        time.sleep(0.03)
    raise AssertionError(f"no reload outcome in {timeout}s:\n{sc.text()}")


def about(sc: SidecarProc) -> dict:
    code, text = sc.admin("/about")
    assert code == 200, text
    return json.loads(text.split("\r\n\r\n", 1)[1])


def ready(sc: SidecarProc) -> tuple[int, dict]:
    code, text = sc.admin("/ready")
    return code, json.loads(text.split("\r\n\r\n", 1)[1])


def pin_of(pki, cert: str) -> str:
    return pki.pin(cert)


def sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


__all__ = ["HYBRID", "Link", "about", "config", "http", "inbound", "install", "pin_of", "ready", "reload_and_wait",
           "request", "short_dir", "start", "tls_connect", "write_atomic"]

PlainLink._read = Link._read
PlainLink.rising = Link.rising


# ---- fixtures (import them into a test module: `from test_lifecycle_common import env, pki`)

@pytest.fixture(scope="module")
def pki(pki_v1):
    """pki_v1 plus two leaves this module needs (issued once into the session PKI)."""
    return extra_pki(pki_v1)


@pytest.fixture
def env(pki):
    d = short_dir()
    echo = TcpEcho(f"unix:{d}/app.sock")
    ctr = TcpEcho(f"unix:{d}/ctr.sock", counter=True, interval=0.05)
    install(pki, "rot-a", d)
    shutil.copyfile(pki["pins.txt"], d / "pins.txt")
    procs: list = []
    links: list = []

    def run(text: str, **kw):
        sc = start(d, text, **kw)
        procs.append(sc)
        return sc

    def link(addr: str, **kw) -> Link:
        lk = Link(addr, pki, **kw)
        links.append(lk)
        return lk

    yield SimpleNamespace(d=d, pki=pki, run=run, link=link, cfg=d / "c.toml", echo=echo, ctr=ctr)
    for lk in links:
        lk.close()
    for sc in procs:
        sc.stop()
        assert not sc.refused_fields(), sc.refused_fields()
    echo.close()
    ctr.close()
    shutil.rmtree(d, ignore_errors=True)


def _start(env, *listeners, admin="admin.sock"):
    text = config(env.d, *listeners, admin=admin)
    sc = env.run(text)
    env.cfg = Path(sc.proc.args[sc.proc.args.index("--config") + 1])
    return sc


def _rewrite(env, *listeners, admin="admin.sock", extra: str = "") -> None:
    write_atomic(env.cfg, extra + config(env.d, *listeners, admin=admin))


def _addr(env, name="in"):
    return f"unix:{env.d}/{name}.sock"
