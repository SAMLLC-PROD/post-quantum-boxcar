"""Demo/test client: one HTTP GET over TLS 1.3 (or plain), reports what was negotiated.

  python -m lattice_sidecar.probe ADDR [--groups G] [--sigalgs S] [--ca CA]...
         [--cert C --key K] [--server-name N] [--plain] [--expect-group G]
         [--expect-sigalg S] [--expect-status N] [--expect-refused]

ADDR is host:port or unix:/path. Prints one JSON line; exit 0 iff every
--expect-* held. --groups secp384r1 --sigalgs ecdsa_secp384r1_sha384 makes it a
classical-only client (no PQC offered at all).
"""
from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys

from . import der
from .config import Addr
from .product import PROBE_PROG


def _connect(addr: Addr, timeout: float) -> socket.socket:
    if addr.path:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(timeout)
        s.connect(addr.path)
        return s
    return socket.create_connection((addr.host, addr.port), timeout=timeout)


def probe(addr: str, *, groups=None, sigalgs=None, ca=(), cert=None, key=None, server_name="localhost",
          plain=False, path="/", timeout=10.0) -> dict:
    a = Addr.parse(addr)
    out: dict = {"addr": addr, "client_openssl": ssl.OPENSSL_VERSION}
    raw = _connect(a, timeout)
    try:
        if plain:
            s = raw
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            for c in ca:
                ctx.load_verify_locations(cafile=c)
            if groups and hasattr(ctx, "set_groups"):
                ctx.set_groups(groups)
                out["offered_groups"] = groups
            if sigalgs and hasattr(ctx, "set_server_sigalgs"):
                ctx.set_server_sigalgs(sigalgs)
            if cert:
                ctx.load_cert_chain(cert, key)
            s = ctx.wrap_socket(raw, server_hostname=server_name)
            out.update(tls_version=s.version(), cipher=s.cipher()[0])
            if hasattr(s, "group"):
                out.update(group=s.group(), server_sigalg=s.server_sigalg())
            peer = s.getpeercert(binary_form=True)
            out["server_key_alg"] = der.spki_algorithm(peer)
        host = server_name or "localhost"
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        buf = b""
        while True:
            try:
                chunk = s.recv(65536)
            except (ssl.SSLError, ConnectionError) as e:
                if not buf:
                    raise
                break
            if not chunk:
                break
            buf += chunk
        if not buf:
            raise ConnectionError("connection closed with no response (refused after handshake)")
        status_line = buf.split(b"\r\n", 1)[0].decode("latin-1")
        out["status"] = int(status_line.split()[1])
        out["body"] = buf.split(b"\r\n\r\n", 1)[-1][:400].decode("utf-8", "replace")
        out["ok"] = True
    except (ssl.SSLError, OSError) as e:
        out.update(ok=False, error=f"{type(e).__name__}: {e}")
    finally:
        raw.close()
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog=PROBE_PROG)
    ap.add_argument("addr")
    ap.add_argument("--groups")
    ap.add_argument("--sigalgs")
    ap.add_argument("--ca", action="append", default=[])
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--server-name", default="localhost")
    ap.add_argument("--path", default="/")
    ap.add_argument("--plain", action="store_true")
    ap.add_argument("--label", default="")
    ap.add_argument("--expect-group")
    ap.add_argument("--expect-sigalg")
    ap.add_argument("--expect-status", type=int)
    ap.add_argument("--expect-refused", action="store_true")
    a = ap.parse_args(argv)
    r = probe(a.addr, groups=a.groups, sigalgs=a.sigalgs, ca=a.ca, cert=a.cert, key=a.key,
              server_name=a.server_name, plain=a.plain, path=a.path)
    fails = []
    if a.expect_refused:
        if r["ok"]:
            fails.append("expected refusal but got a response")
    else:
        if not r["ok"]:
            fails.append(r.get("error"))
        if a.expect_group and r.get("group") != a.expect_group:
            fails.append(f"group {r.get('group')} != {a.expect_group}")
        if a.expect_sigalg and r.get("server_sigalg") != a.expect_sigalg:
            fails.append(f"sigalg {r.get('server_sigalg')} != {a.expect_sigalg}")
        if a.expect_status and r.get("status") != a.expect_status:
            fails.append(f"status {r.get('status')} != {a.expect_status}")
    r.pop("body", None) if not r.get("ok") else None
    r["result"] = "PASS" if not fails else "FAIL"
    if a.label:
        r = {"label": a.label, **r}
    if fails:
        r["failures"] = fails
    print(json.dumps(r))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
