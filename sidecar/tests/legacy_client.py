"""A classical-only TLS 1.3 client: stdlib only, meant to run under a Python
linked to OpenSSL < 3.5 (no ML-KEM / ML-DSA support at all). Usage:
    legacy_client.py unix:/path|host:port CAFILE
Prints one JSON line with the HTTP status and the client's OpenSSL version."""
import json
import socket
import ssl
import sys

addr, ca = sys.argv[1], sys.argv[2]
if addr.startswith("unix:"):
    raw = socket.socket(socket.AF_UNIX)
    raw.connect(addr[5:])
else:
    h, _, p = addr.rpartition(":")
    raw = socket.create_connection((h, int(p)))
ctx = ssl.create_default_context(cafile=ca)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
out = {"client_openssl": ssl.OPENSSL_VERSION}
try:
    s = ctx.wrap_socket(raw, server_hostname="localhost")
    out.update(tls_version=s.version(), cipher=s.cipher()[0])
    s.sendall(b"GET /legacy HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    buf = b""
    while chunk := s.recv(65536):
        buf += chunk
    out["status"] = int(buf.split(b"\r\n", 1)[0].split()[1])
    out["ok"] = True
except (ssl.SSLError, OSError, IndexError, ValueError) as e:
    out.update(ok=False, error=f"{type(e).__name__}: {e}")
print(json.dumps(out))
