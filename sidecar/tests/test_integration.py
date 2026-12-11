"""Proof bar for sidecar v0, end to end through a real sidecar process.

  1. unmodified app reachable over PQC/hybrid: SecP384r1MLKEM1024 + ML-DSA-87
  2. classical-only client still connects (P-384 + ECDSA) via the hybrid listener
  3. pinned-peer reject: CA-valid but unpinned identity refused, app never hit
  plus pqc-only refusing classical peers, outbound mode, admin endpoints.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys

import pytest

from conftest import HERE
from lattice_sidecar.probe import probe

PQC_SIG = "mldsa87"
HYBRID = "SecP384r1MLKEM1024"


def _p(sockdir, name):
    return f"unix:{sockdir}/{name}.sock"


def test_pqc_client_gets_hybrid_mlkem1024_and_mldsa87(sidecar, sockdir, pki, app):
    n = len(app.requests)
    r = probe(_p(sockdir, "public"), groups=HYBRID, ca=[f"{pki}/root-mldsa87.crt"], path="/pqc")
    assert r["ok"], r
    assert r["group"] == HYBRID
    assert r["server_sigalg"] == PQC_SIG
    assert r["server_key_alg"] == "ML-DSA-87"
    assert r["tls_version"] == "TLSv1.3" and r["cipher"] == "TLS_AES_256_GCM_SHA384"
    assert r["status"] == 200 and json.loads(r["body"])["path"] == "/pqc"
    assert app.requests[n:] == ["/pqc"]
    ev = sidecar.wait_event("tls_accepted", listener=0, group=HYBRID)
    assert ev["kex"] == "pqc-hybrid" and ev["server_sigalg"] == PQC_SIG


def test_pure_mlkem1024_client(sidecar, sockdir, pki):
    """The demo config is a v0 file, so in v1 it reads as `cnsa2-v0compat`
    (ICD I-1, I-2 rule 1): pure ML-KEM-1024 stays accepted there. The v1
    refusal under the built-in profiles is test_v1_pure_mlkem1024_refused_under_builtin."""
    r = probe(_p(sockdir, "public"), groups="MLKEM1024", ca=[f"{pki}/root-mldsa87.crt"])
    assert r["ok"] and r["group"] == "MLKEM1024" and r["server_sigalg"] == PQC_SIG, r


def test_client_preferring_other_pq_groups_still_lands_on_cnsa_hybrid(sidecar, sockdir, pki):
    # A client whose first choice is X25519MLKEM768 (browser default) but which
    # also supports the CNSA hybrid gets the CNSA hybrid, not classical.
    r = probe(_p(sockdir, "public"), groups=f"X25519MLKEM768:{HYBRID}:secp384r1",
              sigalgs="ecdsa_secp384r1_sha384:mldsa87", ca=[f"{pki}/root-mldsa87.crt"])
    assert r["ok"] and r["group"] == HYBRID and r["server_sigalg"] == PQC_SIG, r


def test_classical_only_client_connects_via_hybrid_listener(sidecar, sockdir, pki, app):
    n = len(app.requests)
    r = probe(_p(sockdir, "public"), groups="secp384r1", sigalgs="ecdsa_secp384r1_sha384",
              ca=[f"{pki}/root-p384.crt"], path="/classical")
    assert r["ok"], r
    assert r["group"] == "secp384r1" and r["server_sigalg"] == "ecdsa_secp384r1_sha384"
    assert r["server_key_alg"] == "EC" and r["status"] == 200
    assert app.requests[n:] == ["/classical"]
    ev = sidecar.wait_event("tls_accepted", listener=0, group="secp384r1")
    assert ev["kex"] == "classical"  # logged as such: no PQ protection for this peer


def _legacy_python() -> str | None:
    exe = os.environ.get("LATTICE_LEGACY_PYTHON") or shutil.which("python3")
    if not exe or os.path.realpath(exe) == os.path.realpath(sys.executable):
        return None
    v = subprocess.run([exe, "-c", "import ssl;print(*ssl.OPENSSL_VERSION_INFO[:2])"],
                       capture_output=True, text=True).stdout.split()
    return exe if v and tuple(map(int, v)) < (3, 5) else None


def test_real_legacy_openssl_client_connects(sidecar, sockdir, pki, app):
    """A client library with NO PQC support (OpenSSL < 3.5), default settings."""
    exe = _legacy_python()
    if not exe:
        pytest.skip("no Python linked to OpenSSL < 3.5 available (set LATTICE_LEGACY_PYTHON)")
    n = len(app.requests)
    out = subprocess.run([exe, "-I", str(HERE / "legacy_client.py"), _p(sockdir, "public"),
                          f"{pki}/root-p384.crt"], capture_output=True, text=True, timeout=20)
    r = json.loads(out.stdout)
    assert r["ok"] and r["status"] == 200, r
    assert r["client_openssl"].startswith("OpenSSL 3.") and r["tls_version"] == "TLSv1.3"
    assert app.requests[n:] == ["/legacy"]
    ev = sidecar.wait_event("tls_accepted", listener=0, group="secp384r1")
    assert ev["server_sigalg"].startswith("ecdsa")


def test_pqc_only_listener_refuses_classical_client(sidecar, sockdir, pki, app):
    n = len(app.requests)
    r = probe(_p(sockdir, "pinned"), groups="secp384r1", sigalgs="ecdsa_secp384r1_sha384",
              ca=[f"{pki}/root-mldsa87.crt"], cert=f"{pki}/client-known.crt", key=f"{pki}/client-known.key")
    assert not r["ok"], r
    assert len(app.requests) == n
    sidecar.wait_event("tls_handshake_failed", listener=1)


@pytest.mark.v0_behaviour("S5", "tls_accepted no longer carries peer_cn (ICD I-3, I-5)")
def test_pinned_peer_accepted(sidecar, sockdir, pki, app):
    n = len(app.requests)
    r = probe(_p(sockdir, "pinned"), groups=HYBRID, ca=[f"{pki}/root-mldsa87.crt"],
              cert=f"{pki}/client-known.crt", key=f"{pki}/client-known.key", path="/known")
    assert r["ok"] and r["status"] == 200 and r["group"] == HYBRID, r
    assert app.requests[n:] == ["/known"]
    ev = sidecar.wait_event("tls_accepted", listener=1, peer_cn="client-known")
    assert ev["peer_key_alg"] == "ML-DSA-87" and ev["client_sigalg"] == PQC_SIG


@pytest.mark.v0_behaviour("S5", "peer_rejected no longer carries peer_cn (ICD I-3, I-5)")
def test_unpinned_peer_rejected_even_though_ca_valid(sidecar, sockdir, pki, app):
    n = len(app.requests)
    r = probe(_p(sockdir, "pinned"), groups=HYBRID, ca=[f"{pki}/root-mldsa87.crt"],
              cert=f"{pki}/client-unknown.crt", key=f"{pki}/client-unknown.key", path="/unknown")
    assert not r["ok"], r
    assert len(app.requests) == n, "a refused peer must never reach the app"
    ev = sidecar.wait_event("peer_rejected", listener=1, peer_cn="client-unknown")
    assert ev["peer_key_alg"] == "ML-DSA-87"


def test_peer_without_cert_rejected(sidecar, sockdir, pki, app):
    n = len(app.requests)
    r = probe(_p(sockdir, "pinned"), groups=HYBRID, ca=[f"{pki}/root-mldsa87.crt"])
    assert not r["ok"], r
    assert len(app.requests) == n


@pytest.mark.v0_behaviour("S5", "tls_connected no longer carries peer_cn (ICD I-3, I-5)")
def test_outbound_mode_legacy_app_calls_pqc_endpoint(sidecar, sockdir, app):
    """Plain HTTP into the outbound listener -> PQC TLS (pinned both ways) -> app."""
    n = len(app.requests)
    r = probe(_p(sockdir, "out"), plain=True, path="/via-outbound")
    assert r["ok"] and r["status"] == 200, r
    assert app.requests[n:] == ["/via-outbound"]
    ev = sidecar.wait_event("tls_connected", listener=2)
    assert ev["group"] == HYBRID and ev["server_sigalg"] == PQC_SIG and ev["peer_cn"] == "sidecar"


def test_outbound_refuses_unpinned_server(sidecar, sockdir, app):
    n = len(app.requests)
    r = probe(_p(sockdir, "out-wrongpin"), plain=True, path="/never")
    assert not r["ok"], r
    assert len(app.requests) == n
    sidecar.wait_event("peer_rejected", listener=3)


def _admin(sockdir, path):
    s = socket.socket(socket.AF_UNIX)
    s.connect(f"{sockdir}/admin.sock")
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    buf = b""
    while chunk := s.recv(65536):
        buf += chunk
    s.close()
    head, body = buf.split(b"\r\n\r\n", 1)
    return int(head.split()[1]), json.loads(body)


@pytest.mark.v0_behaviour("S0", "/ready carries generation; /about drops kem (ICD I-5)")
def test_admin_health_ready_about(sidecar, sockdir):
    assert _admin(sockdir, "/health") == (200, {"status": "ok"})
    assert _admin(sockdir, "/ready") == (200, {"ready": True})
    code, about = _admin(sockdir, "/about")
    assert code == 200 and about["kem"] == "ML-KEM-1024"
    assert about["openssl"].startswith("OpenSSL 3.")
    ls = about["listeners"]  # identified by index (file order); names are never served
    assert [l["listener"] for l in ls] == [0, 1, 2, 3]
    assert ls[0]["crypto"]["groups"] == [HYBRID, "MLKEM1024", "secp384r1"]
    assert ls[1]["crypto"]["groups"] == [HYBRID, "MLKEM1024"]
    assert ls[1]["pinned_peers"] == 1 and ls[1]["pins_from"] == "file"
    assert ls[0]["listen"] == {"transport": "unix"} and ls[2]["server_name_set"] is True
    assert [s["listener"] for s in about["stats"]] == [0, 1, 2, 3]
    assert "PRIVATE KEY" not in json.dumps(about)
    assert _admin(sockdir, "/nope")[0] == 404


@pytest.mark.v1_change("S0", "ICD I-5 /about and /ready shape")
def test_admin_v1_shape(sidecar, sockdir):
    """The I-5 shape S0 owns: /ready carries the generation; /about is exactly
    ABOUT_FIELDS (kem_mode only with LATTICE_KEM_MODE set); stats use
    STATS_FIELDS (`handshakes`, `active`; no `accepted`)."""
    from lattice_sidecar import product
    from lattice_sidecar.admin import ABOUT_FIELDS, STATS_FIELDS
    assert _admin(sockdir, "/health") == (200, {"status": "ok"})
    assert _admin(sockdir, "/ready") == (200, {"ready": True, "generation": 1})
    code, about = _admin(sockdir, "/about")
    assert code == 200 and tuple(about) == ABOUT_FIELDS
    assert _admin(sockdir, "/version") == (200, about) or _admin(sockdir, "/version")[1].keys() == about.keys()
    assert about["name"] == product.PRODUCT_NAME and about["openssl"].startswith("OpenSSL 3.")
    assert about["generation"] == 1 and about["last_reload"] == "none"
    assert about["profiles"] == ["hybrid", "pqc-only"]  # v0 summaries; S1 fills built-in names
    ls = about["listeners"]
    assert [l["listener"] for l in ls] == [0, 1, 2, 3]
    assert ls[0]["crypto"]["groups"] == [HYBRID, "MLKEM1024", "secp384r1"]
    assert ls[1]["pinned_peers"] == 1 and ls[1]["pins_from"] == "file"
    assert all(tuple(s) == STATS_FIELDS for s in about["stats"])
    assert "accepted" not in json.dumps(about["stats"]) and "kem" not in about
    assert _admin(sockdir, "/nope")[0] == 404


@pytest.mark.v1_change("S5", "stats count `handshakes` (completed) and `active` links (ICD I-5)")
def test_v1_stats_handshakes_and_active(sidecar, sockdir, pki):
    r = probe(_p(sockdir, "public"), groups=HYBRID, ca=[f"{pki}/root-mldsa87.crt"])
    assert r["ok"], r
    _, about = _admin(sockdir, "/about")
    s0 = about["stats"][0]
    assert isinstance(s0["handshakes"], int) and s0["handshakes"] >= 1
    assert isinstance(s0["active"], int)


@pytest.mark.v1_change("S5", "no peer CN logged; accepted peers carry peer_pin_index (ICD I-3, I-5)")
def test_v1_no_peer_cn_and_pin_index(sidecar, sockdir, pki):
    r = probe(_p(sockdir, "pinned"), groups=HYBRID, ca=[f"{pki}/root-mldsa87.crt"],
              cert=f"{pki}/client-known.crt", key=f"{pki}/client-known.key", path="/v1-pin-index")
    assert r["ok"], r
    ev = sidecar.wait_event("tls_accepted", listener=1)
    assert "peer_cn" not in ev and "peer_pin" not in ev and ev.get("peer_pin_index") == 1, ev


def _v1_config(pki, d, profile="cnsa2"):
    return f"""config_version = 1

[admin]
listen = "off"

[[listener]]
mode = "inbound"
listen = "unix:{d}/v1-{profile}.sock"
upstream = "unix:{d}/app.sock"
crypto_profile = "{profile}"
cert = "{pki}/server-mldsa87.crt"
key = "{pki}/server-mldsa87.key"
"""


@pytest.mark.v1_change("S1", "pure ML-KEM refused under the built-in profiles (ICD I-2 rule 1)")
def test_v1_pure_mlkem1024_refused_under_builtin(pki, sockdir, app, tmp_path):
    from conftest import Sidecar
    sc = Sidecar(_v1_config(pki, sockdir), tmp_path)  # v0 code: config_version is an unknown key
    try:
        r = probe(_p(sockdir, "v1-cnsa2"), groups="MLKEM1024", ca=[f"{pki}/root-mldsa87.crt"])
        assert not r["ok"], r
        r = probe(_p(sockdir, "v1-cnsa2"), groups=HYBRID, ca=[f"{pki}/root-mldsa87.crt"])
        assert r["ok"] and r["group"] == HYBRID, r
    finally:
        sc.stop()


def _run_main(*args, pre="", env=None):
    code = (f"import sys, ssl\n{pre}\nfrom lattice_sidecar.__main__ import main\n"
            f"sys.exit(main({list(args)!r}))")
    e = {k: v for k, v in os.environ.items() if not k.startswith("LATTICE_SIDECAR_")}
    e.update(env or {})
    return subprocess.run([sys.executable, "-c", code], cwd=HERE.parent, env=e, capture_output=True, text=True,
                          timeout=30)


@pytest.mark.v1_change("S5", "a bad CLI flag exits 64, not argparse's 2 (ICD I-6)")
def test_v1_usage_error_exits_64():
    r = _run_main("--no-such-flag")
    assert r.returncode == 64, (r.returncode, r.stdout, r.stderr)


# A real OpenSSL 3.5.9 as Python reports it: on 3.x OPENSSL_VERSION_INFO is
# (major, minor, 0, patch, status) and the number is 0xMNN00PP0. All three are
# patched together so any correct reading of the version sees 3.5.9 (ICR-1-S7).
_FAKE_OPENSSL_3_5_9 = ("ssl.OPENSSL_VERSION_INFO = (3, 5, 0, 9, 0); "
                       "ssl.OPENSSL_VERSION_NUMBER = 0x30500090; "
                       "ssl.OPENSSL_VERSION = 'OpenSSL 3.5.9 29 Sep 2026'")


@pytest.mark.v1_change("S5", "OpenSSL below the 3.5.10 floor exits 3 (ICD I-2 rule 5, I-6; floor is S1's)")
def test_v1_openssl_below_floor_exits_3(tmp_path, pki):
    cfg = tmp_path / "c.toml"
    cfg.write_text(f'[[listener]]\nlisten = "unix:{tmp_path}/x.sock"\nupstream = "unix:{tmp_path}/a.sock"\n'
                   f'cert = "{pki}/server-mldsa87.crt"\nkey = "{pki}/server-mldsa87.key"\n')
    r = _run_main("--check", "--config", str(cfg), pre=_FAKE_OPENSSL_3_5_9)
    assert r.returncode == 3, (r.returncode, r.stdout, r.stderr)


def test_structured_logs_are_json(sidecar):
    recs = sidecar.logs()
    assert recs and all(r.get("event") != "raw" for r in recs), [r for r in recs if r.get("event") == "raw"]
    assert all({"ts", "level", "event"} <= r.keys() for r in recs)


def _tcp_loopback_ok() -> bool:
    try:
        l = socket.create_server(("127.0.0.1", 0))
        socket.create_connection(l.getsockname(), timeout=1).close()
        l.close()
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _tcp_loopback_ok(), reason="loopback TCP refused on this host (unix-socket tests cover it)")
def test_tcp_listener(pki, sockdir, app, tmp_path):
    from conftest import Sidecar
    l = socket.create_server(("127.0.0.1", 0))
    port = l.getsockname()[1]
    l.close()
    sc = Sidecar(f"""
[[listener]]
name = "tcp"
listen = "127.0.0.1:{port}"
upstream = "unix:{sockdir}/app.sock"
cert = "{pki}/server-mldsa87.crt"
key = "{pki}/server-mldsa87.key"
""", tmp_path)
    try:
        r = probe(f"127.0.0.1:{port}", groups=HYBRID, ca=[f"{pki}/root-mldsa87.crt"])
        assert r["ok"] and r["group"] == HYBRID, r
    finally:
        sc.stop()


# RC1 fix round 1 (RC1 review finding 1): the default fixture lifetime must sit
# above the largest FC9 threshold, or every process warns cert_expiring at
# start and the S4 smoke (no warn/error line) can never be green.
_DEFAULT_LEAVES = ("server-mldsa87", "server-mldsa65", "server-mldsa44", "server-p384", "server-p256",
                   "server-rsa2048", "server-slh-mldsa87", "client-known", "client-unknown",
                   "rot-a", "rot-b", "rot-c", "root-mldsa87", "root-p384", "root-slhdsa")


@pytest.mark.parametrize("name", _DEFAULT_LEAVES)
def test_default_make_pki_cert_outlives_expiry_thresholds(pki_v1, name):
    from lattice_sidecar.reload import EXPIRY_THRESHOLDS, cert_days_left
    left = cert_days_left(str(pki_v1[f"{name}.crt"]))
    assert left is not None
    assert left > 30 and left > max(EXPIRY_THRESHOLDS), (name, left)


@pytest.mark.parametrize("name", ("server-mldsa87", "server-p384", "client-known", "root-mldsa87"))
def test_default_demo_pki_cert_outlives_expiry_thresholds(pki, name):
    from lattice_sidecar.reload import EXPIRY_THRESHOLDS, cert_days_left
    left = cert_days_left(str(pki / f"{name}.crt"))
    assert left is not None
    assert left > 30 and left > max(EXPIRY_THRESHOLDS), (name, left)
