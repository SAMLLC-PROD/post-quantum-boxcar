"""Self-tests for the v1 shared fixtures (ICD I-12): what pki.py, apps.py and
secrets.py promise is really there, checked with the OpenSSL CLI and sockets."""
from __future__ import annotations

import random
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from fixtures import secrets as planted
from fixtures.apps import TcpEcho


def _x509(pki, name: str, *args: str) -> str:
    return subprocess.run([pki.openssl, "x509", "-in", str(pki[name]), "-noout", *args], check=True,
                          capture_output=True, text=True).stdout


def _verify(pki, root: str, leaf: str) -> subprocess.CompletedProcess:
    return subprocess.run([pki.openssl, "verify", "-CAfile", str(pki[root]), str(pki[leaf])],
                          capture_output=True, text=True)


def test_pki_algorithms(pki_v1):
    want = {"server-mldsa87.crt": "ML-DSA-87", "server-mldsa65.crt": "ML-DSA-65", "server-mldsa44.crt": "ML-DSA-44",
            "server-p256.crt": "id-ecPublicKey", "server-p384.crt": "id-ecPublicKey",
            "server-rsa2048.crt": "rsaEncryption", "root-slhdsa.crt": "SLH-DSA-SHAKE-256s"}
    for cert, alg in want.items():
        assert f"Public Key Algorithm: {alg}" in _x509(pki_v1, cert, "-text"), cert
    for leaf, root in (("server-mldsa87.crt", "root-mldsa87.crt"), ("server-mldsa65.crt", "root-mldsa65.crt"),
                       ("server-mldsa44.crt", "root-mldsa44.crt"), ("server-rsa2048.crt", "root-p384.crt"),
                       ("client-known.crt", "root-mldsa87.crt")):
        assert _verify(pki_v1, root, leaf).returncode == 0, leaf
    assert not list(pki_v1.dir.glob("*.csr")) and not list(pki_v1.dir.glob("*.ext"))


def test_pki_slhdsa_root_over_mldsa87_leaf(pki_v1):
    """I-2 rule 3 (b): a hash-based CA signature over an ML-DSA-87 leaf. The CLI
    verifies the chain here; whether the sidecar's TLS stack does is S1's proof."""
    assert "Signature Algorithm: SLH-DSA-SHAKE-256s" in _x509(pki_v1, "server-slh-mldsa87.crt", "-text")
    assert "Public Key Algorithm: ML-DSA-87" in _x509(pki_v1, "server-slh-mldsa87.crt", "-text")
    r = _verify(pki_v1, "root-slhdsa.crt", "server-slh-mldsa87.crt")
    assert r.returncode == 0, r.stdout + r.stderr


def test_pki_bad_certs(pki_v1):
    assert "certificate has expired" in _verify(pki_v1, "root-mldsa87.crt", "server-expired.crt").stderr + \
        _verify(pki_v1, "root-mldsa87.crt", "server-expired.crt").stdout
    r = _verify(pki_v1, "root-mldsa87.crt", "server-notyet.crt")
    assert r.returncode != 0 and "not yet valid" in r.stdout + r.stderr
    cert_pub = subprocess.run([pki_v1.openssl, "x509", "-in", str(pki_v1["server-mismatch.crt"]), "-noout", "-pubkey"],
                              capture_output=True, text=True).stdout
    key_pub = subprocess.run([pki_v1.openssl, "pkey", "-in", str(pki_v1["server-mismatch.key"]), "-pubout"],
                             capture_output=True, text=True).stdout
    assert cert_pub and key_pub and cert_pub != key_pub


def test_pki_rotation_and_pins(pki_v1):
    a, b, c = (pki_v1.pin(f"rot-{x}.crt") for x in "abc")
    assert a == b != c  # A -> B keeps the key (same SPKI pin); A -> C is a new key
    assert _x509(pki_v1, "rot-a.crt", "-serial") != _x509(pki_v1, "rot-b.crt", "-serial")
    assert pki_v1.pin("client-known.crt") in pki_v1["pins.txt"].read_text()
    assert pki_v1.pin("client-unknown.crt") not in pki_v1["pins.txt"].read_text()
    assert {a, c} <= set(pki_v1["pins-ac.txt"].read_text().split())
    assert (pki_v1.dir / "ca-keys").stat().st_mode & 0o077 == 0
    assert all(k.stat().st_mode & 0o077 == 0 for k in pki_v1.dir.glob("*.key"))


def test_pki_seed_only_key_recorded(pki_v1):
    """F12 is S2's question. The fixture only records whether this OpenSSL
    writes a seed-only ML-DSA-87 private key, and that it is much smaller than
    the expanded form when it does."""
    if pki_v1.seed_only_key is None:
        return
    full = pki_v1["server-mldsa87.key"].stat().st_size
    assert pki_v1.seed_only_key.stat().st_size < full / 10


def test_tcp_echo_and_counter():
    d = Path(tempfile.mkdtemp(prefix="lfx-"))
    echo = TcpEcho(f"unix:{d}/e.sock")
    s = socket.socket(socket.AF_UNIX)
    s.connect(f"{d}/e.sock")
    s.sendall(b"ping")
    assert s.recv(16) == b"ping"
    s.close()
    echo.close()
    ctr = TcpEcho(f"unix:{d}/c.sock", counter=True, interval=0.05)
    s = socket.socket(socket.AF_UNIX)
    s.connect(f"{d}/c.sock")
    time.sleep(0.4)
    data = s.recv(4096).decode().split()
    s.close()
    ctr.close()
    assert data[:3] == ["1", "2", "3"]


def test_secret_scanner():
    rng = random.Random(7)
    (k1, b64), (k2, dns) = planted.secrets_for_run(rng)
    assert {"+", "/", "="} <= set(b64) and len(b64) >= 56
    assert dns.isalnum() and len(dns) <= 63 and dns[0].isalpha()
    sc = planted.Scanner(b64)
    assert sc.hits(f"x {b64[20:32]} y") and sc.hits(b64[3:15].lower()) and not sc.hits(b64[:11])
    assert sc.hits(b64.replace("/", "\\/")[8:40])  # "/" escaped as "\/"
