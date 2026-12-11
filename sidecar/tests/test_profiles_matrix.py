"""Profile x fallback x client-offer matrix (packet S1, Proofs): real TLS 1.3
handshakes against a real sidecar process over unix sockets, from Python
clients and the stock OpenSSL s_client.

Every listener gets every offer, one group at a time. A group in the
listener's effective list must be accepted AND negotiated; every other group
must be refused (no handshake, no byte to the app). Pure ML-KEM is refused
except under allow_pure_pq. The expected lists are the ICD I-2 table, written
out here, not read from the code.
"""
from __future__ import annotations

import os
import re
import subprocess
import time

import pytest

from conftest import Sidecar
from lattice_sidecar.probe import probe

ALL_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024",
              "x25519", "x448", "secp256r1", "secp384r1", "secp521r1", "ffdhe2048", "ffdhe3072",
              "brainpoolP384r1tls13"]
CNSA = ["SecP384r1MLKEM1024"]
WEB = ["X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768"]

# listener name -> (config lines, effective groups in server preference order, root for its pq cert,
#                   client sigalgs that reach its pq identity)
LISTENERS = {
    "cnsa2": ('crypto_profile = "cnsa2"\ncert = "{p}/server-mldsa87.crt"\nkey = "{p}/server-mldsa87.key"\n',
              CNSA),
    "cnsa2-fb": ('crypto_profile = "cnsa2"\nclassical_fallback = true\ncert = "{p}/server-mldsa87.crt"\n'
                 'key = "{p}/server-mldsa87.key"\nclassical_cert = "{p}/server-p384.crt"\n'
                 'classical_key = "{p}/server-p384.key"\n', CNSA + ["secp384r1"]),
    # web / web-fb opted in to serving the pq slot (web_pq_cert, the maintainer's ruling on ICR-1-S2);
    # web-default is the default: classical certificate only (test_profiles_web_pq_cert.py)
    "web": ('crypto_profile = "web-compatible"\nweb_pq_cert = true\ncert = "{p}/server-mldsa87.crt"\nkey = "{p}/server-mldsa87.key"\n'
            'classical_cert = "{p}/server-p256.crt"\nclassical_key = "{p}/server-p256.key"\n', WEB),
    "web-fb": ('crypto_profile = "web-compatible"\nclassical_fallback = true\nweb_pq_cert = true\ncert = "{p}/server-mldsa87.crt"\n'
               'key = "{p}/server-mldsa87.key"\nclassical_cert = "{p}/server-p256.crt"\n'
               'classical_key = "{p}/server-p256.key"\n', WEB + ["x25519", "secp256r1", "secp384r1"]),
    # custom: algorithms swapped (group, sigalg, suite, identity all differ from the base)
    "swap": ('crypto_profile = "custom:swap"\ncert = "{p}/server-mldsa65.crt"\nkey = "{p}/server-mldsa65.key"\n',
             ["SecP256r1MLKEM768"]),
    # custom: pure ML-KEM admitted only because allow_pure_pq = true
    "purepq": ('crypto_profile = "custom:purepq"\ncert = "{p}/server-mldsa87.crt"\nkey = "{p}/server-mldsa87.key"\n',
               ["SecP384r1MLKEM1024", "MLKEM1024"]),
}
PROFILES = """
[profile.swap]
base = "cnsa2"
groups = ["SecP256r1MLKEM768"]
sigalgs = ["mldsa65"]
ciphersuites = ["TLS_AES_128_GCM_SHA256"]

[profile.purepq]
base = "cnsa2"
groups = ["SecP384r1MLKEM1024", "MLKEM1024"]
allow_pure_pq = true
"""


def _config(pki, d) -> str:
    out = 'config_version = 1\n\n[admin]\nlisten = "off"\n'
    for name, (lines, _) in LISTENERS.items():
        out += (f'\n[[listener]]\nname = "{name}"\nmode = "inbound"\nlisten = "unix:{d}/m-{name}.sock"\n'
                f'upstream = "unix:{d}/app.sock"\n' + lines.format(p=pki.dir))
    return out + PROFILES


@pytest.fixture(scope="module")
def matrix(pki_v1, sockdir, app, tmp_path_factory):
    sc = Sidecar(_config(pki_v1, sockdir), tmp_path_factory.mktemp("matrix"))
    yield sc
    sc.stop()


def _cas(pki):
    return [str(pki[f"root-{a}.crt"]) for a in ("mldsa87", "mldsa65", "p384")]


@pytest.mark.parametrize("group", ALL_GROUPS)
@pytest.mark.parametrize("lname", list(LISTENERS))
def test_python_client_one_group(matrix, pki_v1, sockdir, app, lname, group):
    want = LISTENERS[lname][1]
    n = len(app.requests)
    r = probe(f"unix:{sockdir}/m-{lname}.sock", groups=group, ca=_cas(pki_v1), server_name="sidecar",
              path=f"/m/{lname}/{group}", timeout=5)
    if group in want:
        assert r["ok"] and r["group"] == group and r["status"] == 200, r
        assert app.requests[n:] == [f"/m/{lname}/{group}"]
    else:
        assert not r["ok"], r
        assert len(app.requests) == n, "a refused offer must never reach the app"


def test_pure_mlkem_refused_except_allow_pure_pq(matrix, pki_v1, sockdir):
    for lname in LISTENERS:
        for g in ("MLKEM512", "MLKEM768", "MLKEM1024"):
            r = probe(f"unix:{sockdir}/m-{lname}.sock", groups=g, ca=_cas(pki_v1), server_name="sidecar", timeout=5)
            assert r["ok"] == (lname == "purepq" and g == "MLKEM1024"), (lname, g, r)


@pytest.mark.parametrize("lname,offer,want", [
    # a client that prefers a group the listener refuses still lands on the best common one
    ("cnsa2", "X25519MLKEM768:x25519:secp384r1:SecP384r1MLKEM1024", "SecP384r1MLKEM1024"),
    # fallback on, classical key share first: the PQ tier still wins (HelloRetryRequest)
    ("cnsa2-fb", "secp384r1:SecP384r1MLKEM1024", "SecP384r1MLKEM1024"),
    ("cnsa2-fb", "x25519:secp256r1:secp384r1", "secp384r1"),            # classical only: fallback group
    ("web", "x25519:X25519MLKEM768", "X25519MLKEM768"),
    ("web-fb", "secp256r1:x25519:SecP256r1MLKEM768", "SecP256r1MLKEM768"),
    ("web-fb", "x25519:X25519MLKEM768", "X25519MLKEM768"),              # a browser that leads with x25519
    # inside the PQ tier the client's key share decides (no HelloRetryRequest): both are hybrids
    ("web-fb", "SecP384r1MLKEM1024:X25519MLKEM768", "SecP384r1MLKEM1024"),
    ("swap", "X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768", "SecP256r1MLKEM768"),
])
def test_multi_group_offer_pq_tier_wins(matrix, pki_v1, sockdir, lname, offer, want):
    """A client that offers any group of the listener's PQ tier gets a PQ
    group, even when its own first choice (and key share) is classical: a
    client cannot be pulled, or pull itself, onto classical while it offers a
    hybrid the listener accepts."""
    r = probe(f"unix:{sockdir}/m-{lname}.sock", groups=offer, ca=_cas(pki_v1), server_name="sidecar", timeout=5)
    assert r["ok"] and r["group"] == want, (lname, offer, r)


@pytest.mark.parametrize("lname,sigalgs,ok,server_sigalg,key_alg", [
    ("cnsa2", "mldsa87", True, "mldsa87", "ML-DSA-87"),
    ("cnsa2", "ecdsa_secp384r1_sha384", False, None, None),       # classical-only client, fallback off
    ("cnsa2-fb", "ecdsa_secp384r1_sha384", True, "ecdsa_secp384r1_sha384", "EC"),
    ("cnsa2-fb", "ecdsa_secp256r1_sha256", False, None, None),    # not in cnsa2's list even with fallback
    ("web", "mldsa87:ecdsa_secp256r1_sha256", True, "mldsa87", "ML-DSA-87"),
    ("web", "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256", True, "ecdsa_secp256r1_sha256", "EC"),  # browser-like
    ("swap", "mldsa65", True, "mldsa65", "ML-DSA-65"),
    ("swap", "mldsa87", False, None, None),                       # swapped away
])
def test_sigalg_matrix(matrix, pki_v1, sockdir, lname, sigalgs, ok, server_sigalg, key_alg):
    group = LISTENERS[lname][1][-1] if lname.endswith("-fb") else LISTENERS[lname][1][0]
    r = probe(f"unix:{sockdir}/m-{lname}.sock", groups=group, sigalgs=sigalgs, ca=_cas(pki_v1),
              server_name="sidecar", timeout=5)
    assert r["ok"] == ok, r
    if ok:
        assert r["server_sigalg"] == server_sigalg and r["server_key_alg"] == key_alg, r


def test_swapped_suite_negotiated(matrix, pki_v1, sockdir):
    r = probe(f"unix:{sockdir}/m-swap.sock", groups="SecP256r1MLKEM768", ca=_cas(pki_v1), server_name="sidecar")
    assert r["ok"] and r["cipher"] == "TLS_AES_128_GCM_SHA256" and r["server_sigalg"] == "mldsa65", r
    r = probe(f"unix:{sockdir}/m-cnsa2.sock", groups="SecP384r1MLKEM1024", ca=_cas(pki_v1), server_name="sidecar")
    assert r["cipher"] == "TLS_AES_256_GCM_SHA384", r


def test_server_logs_match_client_view(matrix, pki_v1, sockdir):
    """The sidecar's own record of a handshake names the same group and profile."""
    r = probe(f"unix:{sockdir}/m-web-fb.sock", groups="secp256r1", ca=_cas(pki_v1), server_name="sidecar")
    assert r["ok"] and r["group"] == "secp256r1", r
    idx = list(LISTENERS).index("web-fb")
    ev = matrix.wait_event("tls_accepted", listener=idx, group="secp256r1")
    assert ev["kex"] == "classical" and ev["server_sigalg"] == r["server_sigalg"]


# ------------------------------------------------------------- s_client

def _ca_bundle(pki) -> str:
    """One CA file for s_client: every root a matrix listener's identities chain to."""
    b = pki.dir / "matrix-cas.pem"
    if not b.exists():
        b.write_text("".join(pki[f"root-{a}.crt"].read_text() for a in ("mldsa87", "mldsa65", "p384")))
    return str(b)


def _s_client(pki, sock: str, groups: str, sigalgs: str | None = None) -> str:
    exe = pki.openssl
    args = [exe, "s_client", "-unix", sock, "-groups", groups, "-CAfile", _ca_bundle(pki),
            "-verify_return_error", "-verify_hostname", "sidecar", "-servername", "sidecar", "-brief"]
    if sigalgs:
        args += ["-sigalgs", sigalgs]
    r = subprocess.run(args, input="", capture_output=True, text=True, timeout=20)
    return r.stdout + r.stderr


_TEMP_KEY = {"prime256v1": "secp256r1", "X25519": "x25519", "X448": "x448"}


def _negotiated(out: str) -> str | None:
    """The group s_client -brief reports: `Negotiated TLS1.3 group: G` (PQ
    groups) or `Peer Temp Key: ECDH, <curve>, N bits` / `X25519, N bits`."""
    if "CONNECTION ESTABLISHED" not in out:
        return None
    m = re.search(r"Negotiated TLS1\.3 group: (\S+)", out)
    if m:
        return m.group(1)
    m = re.search(r"Peer Temp Key: (?:ECDH, )?([A-Za-z0-9]+),", out)
    return _TEMP_KEY.get(m.group(1), m.group(1)) if m else "unparsed"


@pytest.mark.parametrize("lname", list(LISTENERS))
def test_openssl_s_client_matrix(matrix, pki_v1, sockdir, lname):
    """The stock OpenSSL 3.5 s_client, one group per run, every listener."""
    want = LISTENERS[lname][1]
    for g in ALL_GROUPS:
        out = _s_client(pki_v1, f"{sockdir}/m-{lname}.sock", g)
        got = _negotiated(out)
        assert got == (g if g in want else None), (lname, g, out[-600:])


def test_openssl_s_client_proof_lines(matrix, pki_v1, sockdir):
    """The packet's two real-software lines (recorded in results/s1/ by proofs.sh)."""
    out = _s_client(pki_v1, f"{sockdir}/m-web.sock", "X25519MLKEM768")
    assert _negotiated(out) == "X25519MLKEM768", out
    assert "Signature type: ecdsa_secp256r1_sha256" in out or "Signature type: mldsa87" in out, out
    out = _s_client(pki_v1, f"{sockdir}/m-cnsa2.sock", "SecP384r1MLKEM1024", sigalgs="mldsa87")
    assert _negotiated(out) == "SecP384r1MLKEM1024" and "Signature type: mldsa87" in out, out
    assert "Verification: OK" in out
