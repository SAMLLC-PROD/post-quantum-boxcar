"""cnsa2-v0compat golden test (ICD I-1 "v0 compatibility", acceptance item "a
v0 config reads unchanged"): v0's own demo configs (sidecar/demo/sidecar.toml
and client-sidecar.toml, paths and addresses rewritten to the test PKI and
unix sockets, nothing else) give IDENTICAL negotiated results under v1.

GOLDEN below was recorded by running this same file against the v0 data plane
(the tree at 4fffdab, before S1) with S1_GOLDEN_RECORD=<file>; see
results/s1/README.md for the command. The comparison is exact:
accepted or refused, group, server sigalg, server key algorithm, suite, HTTP
status, for every offer.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest

from conftest import SIDECAR, Sidecar
from lattice_sidecar.probe import probe

GROUP_OFFERS = ["SecP384r1MLKEM1024", "MLKEM1024", "secp384r1", "X25519MLKEM768", "SecP256r1MLKEM768",
                "MLKEM768", "x25519", "secp256r1", "secp521r1",
                "X25519MLKEM768:SecP384r1MLKEM1024:secp384r1", "secp384r1:SecP384r1MLKEM1024",
                "MLKEM1024:SecP384r1MLKEM1024", "x25519:secp384r1", "X25519MLKEM768:x25519"]
SIGALG_OFFERS = [None, "mldsa87", "ecdsa_secp384r1_sha384", "ecdsa_secp384r1_sha384:mldsa87",
                 "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256"]
CLIENTS = [None, "client-known", "client-unknown"]


def _rewrite(text: str, pki: Path, d: Path) -> str:
    """The demo configs with only their addresses and the /pki mount moved."""
    text = text.replace('"/pki/', f'"{pki}/')
    text = text.replace('"0.0.0.0:9901"', f'"unix:{d}/g-admin-{{who}}.sock"')
    text = text.replace('"0.0.0.0:8443"', f'"unix:{d}/g-public.sock"')
    text = text.replace('"0.0.0.0:9443"', f'"unix:{d}/g-pinned.sock"')
    text = text.replace('"0.0.0.0:18080"', f'"unix:{d}/g-out.sock"')
    text = text.replace('"127.0.0.1:8080"', f'"unix:{d}/app.sock"')
    text = text.replace('"sidecar:9443"', f'"unix:{d}/g-pinned.sock"')
    assert not re.search(r'"(0\.0\.0\.0|127\.0\.0\.1|sidecar):\d+"', text), text
    return text


@pytest.fixture(scope="module")
def golden_stack(pki, sockdir, app, tmp_path_factory):
    demo = SIDECAR / "demo"
    w = tmp_path_factory.mktemp("golden")
    srv = Sidecar(_rewrite((demo / "sidecar.toml").read_text(), pki, sockdir).replace("{who}", "srv"), w)
    cli = Sidecar(_rewrite((demo / "client-sidecar.toml").read_text(), pki, sockdir).replace("{who}", "cli"), w)
    yield srv, cli
    cli.stop()
    srv.stop()


def _observe(pki: Path, sockdir: Path) -> dict:
    out = {}
    for lname in ("public", "pinned"):
        for g in GROUP_OFFERS:
            for s in SIGALG_OFFERS:
                for c in (CLIENTS if lname == "pinned" else [None]):
                    kw = {"cert": f"{pki}/{c}.crt", "key": f"{pki}/{c}.key"} if c else {}
                    r = probe(f"unix:{sockdir}/g-{lname}.sock", groups=g, sigalgs=s, server_name="sidecar",
                              ca=[f"{pki}/root-mldsa87.crt", f"{pki}/root-p384.crt"], timeout=5, **kw)
                    out[f"{lname}|{g}|{s}|{c}"] = (
                        [True, r["group"], r["server_sigalg"], r["server_key_alg"], r["cipher"], r["status"]]
                        if r["ok"] else [False])
    r = probe(f"unix:{sockdir}/g-out.sock", plain=True, path="/golden-out", timeout=10)
    out["out|plain"] = [r["ok"], r.get("status")]
    return out


def test_v0_demo_configs_negotiate_exactly_as_in_v0(golden_stack, pki, sockdir):
    got = _observe(pki, sockdir)
    rec = os.environ.get("S1_GOLDEN_RECORD")
    if rec:
        Path(rec).write_text(json.dumps(got, indent=0, sort_keys=True))
        pytest.skip(f"recorded {len(got)} results to {rec}")
    assert len(got) == len(GOLDEN), (len(got), len(GOLDEN))
    diff = {k: (GOLDEN.get(k), v) for k, v in got.items() if GOLDEN.get(k) != v}
    assert not diff, diff


def test_v0_demo_outbound_leg_matches_v0(golden_stack, sockdir):
    """The outbound leg (client sidecar -> pinned listener): v0's group and sigalgs."""
    srv, cli = golden_stack
    r = probe(f"unix:{sockdir}/g-out.sock", plain=True, path="/golden-out-2", timeout=10)
    assert r["ok"] and r["status"] == 200, r
    ev = cli.wait_event("tls_connected", listener=0)
    assert (ev["group"], ev["server_sigalg"], ev["client_sigalg"]) == ("SecP384r1MLKEM1024", "mldsa87", "mldsa87")


def test_v0_demo_configs_are_read_as_v0(golden_stack):
    srv, cli = golden_stack
    for sc in (srv, cli):
        ev = sc.events("config_deprecated")
        if not ev:  # recording against the v0 tree: no such event there
            assert os.environ.get("S1_GOLDEN_RECORD"), sc.logs()[:3]
            continue
        assert len(ev) == 1 and ev[0]["what"] == "v0_file" and ev[0]["config_version"] == 0


# Recorded 2026-12-04 from the v0 data plane at 4fffdab (sidecar-test image, OpenSSL 3.5.10):
# key "listener|groups offered|sigalgs offered|client cert" -> [accepted, group, server sigalg,
# server key, suite, HTTP status] or [False]. Raw: results/s1/raw/golden-v0-4fffdab.json
GOLDEN: dict = {
    'out|plain': [True, 200],
    'pinned|MLKEM1024:SecP384r1MLKEM1024|None|None': [False],
    'pinned|MLKEM1024:SecP384r1MLKEM1024|None|client-known': [True, 'MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'pinned|MLKEM1024:SecP384r1MLKEM1024|None|client-unknown': [False],
    'pinned|MLKEM1024:SecP384r1MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'pinned|MLKEM1024:SecP384r1MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-known': [False],
    'pinned|MLKEM1024:SecP384r1MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-unknown': [False],
    'pinned|MLKEM1024:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'pinned|MLKEM1024:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|client-known': [True, 'MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'pinned|MLKEM1024:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|client-unknown': [False],
    'pinned|MLKEM1024:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384|None': [False],
    'pinned|MLKEM1024:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384|client-known': [False],
    'pinned|MLKEM1024:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384|client-unknown': [False],
    'pinned|MLKEM1024:SecP384r1MLKEM1024|mldsa87|None': [False],
    'pinned|MLKEM1024:SecP384r1MLKEM1024|mldsa87|client-known': [True, 'MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'pinned|MLKEM1024:SecP384r1MLKEM1024|mldsa87|client-unknown': [False],
    'pinned|MLKEM1024|None|None': [False],
    'pinned|MLKEM1024|None|client-known': [True, 'MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'pinned|MLKEM1024|None|client-unknown': [False],
    'pinned|MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'pinned|MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-known': [False],
    'pinned|MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-unknown': [False],
    'pinned|MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'pinned|MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|client-known': [True, 'MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'pinned|MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|client-unknown': [False],
    'pinned|MLKEM1024|ecdsa_secp384r1_sha384|None': [False],
    'pinned|MLKEM1024|ecdsa_secp384r1_sha384|client-known': [False],
    'pinned|MLKEM1024|ecdsa_secp384r1_sha384|client-unknown': [False],
    'pinned|MLKEM1024|mldsa87|None': [False],
    'pinned|MLKEM1024|mldsa87|client-known': [True, 'MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'pinned|MLKEM1024|mldsa87|client-unknown': [False],
    'pinned|MLKEM768|None|None': [False],
    'pinned|MLKEM768|None|client-known': [False],
    'pinned|MLKEM768|None|client-unknown': [False],
    'pinned|MLKEM768|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'pinned|MLKEM768|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-known': [False],
    'pinned|MLKEM768|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-unknown': [False],
    'pinned|MLKEM768|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'pinned|MLKEM768|ecdsa_secp384r1_sha384:mldsa87|client-known': [False],
    'pinned|MLKEM768|ecdsa_secp384r1_sha384:mldsa87|client-unknown': [False],
    'pinned|MLKEM768|ecdsa_secp384r1_sha384|None': [False],
    'pinned|MLKEM768|ecdsa_secp384r1_sha384|client-known': [False],
    'pinned|MLKEM768|ecdsa_secp384r1_sha384|client-unknown': [False],
    'pinned|MLKEM768|mldsa87|None': [False],
    'pinned|MLKEM768|mldsa87|client-known': [False],
    'pinned|MLKEM768|mldsa87|client-unknown': [False],
    'pinned|SecP256r1MLKEM768|None|None': [False],
    'pinned|SecP256r1MLKEM768|None|client-known': [False],
    'pinned|SecP256r1MLKEM768|None|client-unknown': [False],
    'pinned|SecP256r1MLKEM768|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'pinned|SecP256r1MLKEM768|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-known': [False],
    'pinned|SecP256r1MLKEM768|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-unknown': [False],
    'pinned|SecP256r1MLKEM768|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'pinned|SecP256r1MLKEM768|ecdsa_secp384r1_sha384:mldsa87|client-known': [False],
    'pinned|SecP256r1MLKEM768|ecdsa_secp384r1_sha384:mldsa87|client-unknown': [False],
    'pinned|SecP256r1MLKEM768|ecdsa_secp384r1_sha384|None': [False],
    'pinned|SecP256r1MLKEM768|ecdsa_secp384r1_sha384|client-known': [False],
    'pinned|SecP256r1MLKEM768|ecdsa_secp384r1_sha384|client-unknown': [False],
    'pinned|SecP256r1MLKEM768|mldsa87|None': [False],
    'pinned|SecP256r1MLKEM768|mldsa87|client-known': [False],
    'pinned|SecP256r1MLKEM768|mldsa87|client-unknown': [False],
    'pinned|SecP384r1MLKEM1024|None|None': [False],
    'pinned|SecP384r1MLKEM1024|None|client-known': [True, 'SecP384r1MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'pinned|SecP384r1MLKEM1024|None|client-unknown': [False],
    'pinned|SecP384r1MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'pinned|SecP384r1MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-known': [False],
    'pinned|SecP384r1MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-unknown': [False],
    'pinned|SecP384r1MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'pinned|SecP384r1MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|client-known': [True, 'SecP384r1MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'pinned|SecP384r1MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|client-unknown': [False],
    'pinned|SecP384r1MLKEM1024|ecdsa_secp384r1_sha384|None': [False],
    'pinned|SecP384r1MLKEM1024|ecdsa_secp384r1_sha384|client-known': [False],
    'pinned|SecP384r1MLKEM1024|ecdsa_secp384r1_sha384|client-unknown': [False],
    'pinned|SecP384r1MLKEM1024|mldsa87|None': [False],
    'pinned|SecP384r1MLKEM1024|mldsa87|client-known': [True, 'SecP384r1MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'pinned|SecP384r1MLKEM1024|mldsa87|client-unknown': [False],
    'pinned|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|None|None': [False],
    'pinned|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|None|client-known': [True, 'SecP384r1MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'pinned|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|None|client-unknown': [False],
    'pinned|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'pinned|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-known': [False],
    'pinned|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-unknown': [False],
    'pinned|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'pinned|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|ecdsa_secp384r1_sha384:mldsa87|client-known': [True, 'SecP384r1MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'pinned|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|ecdsa_secp384r1_sha384:mldsa87|client-unknown': [False],
    'pinned|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|ecdsa_secp384r1_sha384|None': [False],
    'pinned|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|ecdsa_secp384r1_sha384|client-known': [False],
    'pinned|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|ecdsa_secp384r1_sha384|client-unknown': [False],
    'pinned|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|mldsa87|None': [False],
    'pinned|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|mldsa87|client-known': [True, 'SecP384r1MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'pinned|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|mldsa87|client-unknown': [False],
    'pinned|X25519MLKEM768:x25519|None|None': [False],
    'pinned|X25519MLKEM768:x25519|None|client-known': [False],
    'pinned|X25519MLKEM768:x25519|None|client-unknown': [False],
    'pinned|X25519MLKEM768:x25519|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'pinned|X25519MLKEM768:x25519|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-known': [False],
    'pinned|X25519MLKEM768:x25519|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-unknown': [False],
    'pinned|X25519MLKEM768:x25519|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'pinned|X25519MLKEM768:x25519|ecdsa_secp384r1_sha384:mldsa87|client-known': [False],
    'pinned|X25519MLKEM768:x25519|ecdsa_secp384r1_sha384:mldsa87|client-unknown': [False],
    'pinned|X25519MLKEM768:x25519|ecdsa_secp384r1_sha384|None': [False],
    'pinned|X25519MLKEM768:x25519|ecdsa_secp384r1_sha384|client-known': [False],
    'pinned|X25519MLKEM768:x25519|ecdsa_secp384r1_sha384|client-unknown': [False],
    'pinned|X25519MLKEM768:x25519|mldsa87|None': [False],
    'pinned|X25519MLKEM768:x25519|mldsa87|client-known': [False],
    'pinned|X25519MLKEM768:x25519|mldsa87|client-unknown': [False],
    'pinned|X25519MLKEM768|None|None': [False],
    'pinned|X25519MLKEM768|None|client-known': [False],
    'pinned|X25519MLKEM768|None|client-unknown': [False],
    'pinned|X25519MLKEM768|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'pinned|X25519MLKEM768|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-known': [False],
    'pinned|X25519MLKEM768|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-unknown': [False],
    'pinned|X25519MLKEM768|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'pinned|X25519MLKEM768|ecdsa_secp384r1_sha384:mldsa87|client-known': [False],
    'pinned|X25519MLKEM768|ecdsa_secp384r1_sha384:mldsa87|client-unknown': [False],
    'pinned|X25519MLKEM768|ecdsa_secp384r1_sha384|None': [False],
    'pinned|X25519MLKEM768|ecdsa_secp384r1_sha384|client-known': [False],
    'pinned|X25519MLKEM768|ecdsa_secp384r1_sha384|client-unknown': [False],
    'pinned|X25519MLKEM768|mldsa87|None': [False],
    'pinned|X25519MLKEM768|mldsa87|client-known': [False],
    'pinned|X25519MLKEM768|mldsa87|client-unknown': [False],
    'pinned|secp256r1|None|None': [False],
    'pinned|secp256r1|None|client-known': [False],
    'pinned|secp256r1|None|client-unknown': [False],
    'pinned|secp256r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'pinned|secp256r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-known': [False],
    'pinned|secp256r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-unknown': [False],
    'pinned|secp256r1|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'pinned|secp256r1|ecdsa_secp384r1_sha384:mldsa87|client-known': [False],
    'pinned|secp256r1|ecdsa_secp384r1_sha384:mldsa87|client-unknown': [False],
    'pinned|secp256r1|ecdsa_secp384r1_sha384|None': [False],
    'pinned|secp256r1|ecdsa_secp384r1_sha384|client-known': [False],
    'pinned|secp256r1|ecdsa_secp384r1_sha384|client-unknown': [False],
    'pinned|secp256r1|mldsa87|None': [False],
    'pinned|secp256r1|mldsa87|client-known': [False],
    'pinned|secp256r1|mldsa87|client-unknown': [False],
    'pinned|secp384r1:SecP384r1MLKEM1024|None|None': [False],
    'pinned|secp384r1:SecP384r1MLKEM1024|None|client-known': [True, 'SecP384r1MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'pinned|secp384r1:SecP384r1MLKEM1024|None|client-unknown': [False],
    'pinned|secp384r1:SecP384r1MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'pinned|secp384r1:SecP384r1MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-known': [False],
    'pinned|secp384r1:SecP384r1MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-unknown': [False],
    'pinned|secp384r1:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'pinned|secp384r1:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|client-known': [True, 'SecP384r1MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'pinned|secp384r1:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|client-unknown': [False],
    'pinned|secp384r1:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384|None': [False],
    'pinned|secp384r1:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384|client-known': [False],
    'pinned|secp384r1:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384|client-unknown': [False],
    'pinned|secp384r1:SecP384r1MLKEM1024|mldsa87|None': [False],
    'pinned|secp384r1:SecP384r1MLKEM1024|mldsa87|client-known': [True, 'SecP384r1MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'pinned|secp384r1:SecP384r1MLKEM1024|mldsa87|client-unknown': [False],
    'pinned|secp384r1|None|None': [False],
    'pinned|secp384r1|None|client-known': [False],
    'pinned|secp384r1|None|client-unknown': [False],
    'pinned|secp384r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'pinned|secp384r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-known': [False],
    'pinned|secp384r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-unknown': [False],
    'pinned|secp384r1|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'pinned|secp384r1|ecdsa_secp384r1_sha384:mldsa87|client-known': [False],
    'pinned|secp384r1|ecdsa_secp384r1_sha384:mldsa87|client-unknown': [False],
    'pinned|secp384r1|ecdsa_secp384r1_sha384|None': [False],
    'pinned|secp384r1|ecdsa_secp384r1_sha384|client-known': [False],
    'pinned|secp384r1|ecdsa_secp384r1_sha384|client-unknown': [False],
    'pinned|secp384r1|mldsa87|None': [False],
    'pinned|secp384r1|mldsa87|client-known': [False],
    'pinned|secp384r1|mldsa87|client-unknown': [False],
    'pinned|secp521r1|None|None': [False],
    'pinned|secp521r1|None|client-known': [False],
    'pinned|secp521r1|None|client-unknown': [False],
    'pinned|secp521r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'pinned|secp521r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-known': [False],
    'pinned|secp521r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-unknown': [False],
    'pinned|secp521r1|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'pinned|secp521r1|ecdsa_secp384r1_sha384:mldsa87|client-known': [False],
    'pinned|secp521r1|ecdsa_secp384r1_sha384:mldsa87|client-unknown': [False],
    'pinned|secp521r1|ecdsa_secp384r1_sha384|None': [False],
    'pinned|secp521r1|ecdsa_secp384r1_sha384|client-known': [False],
    'pinned|secp521r1|ecdsa_secp384r1_sha384|client-unknown': [False],
    'pinned|secp521r1|mldsa87|None': [False],
    'pinned|secp521r1|mldsa87|client-known': [False],
    'pinned|secp521r1|mldsa87|client-unknown': [False],
    'pinned|x25519:secp384r1|None|None': [False],
    'pinned|x25519:secp384r1|None|client-known': [False],
    'pinned|x25519:secp384r1|None|client-unknown': [False],
    'pinned|x25519:secp384r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'pinned|x25519:secp384r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-known': [False],
    'pinned|x25519:secp384r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-unknown': [False],
    'pinned|x25519:secp384r1|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'pinned|x25519:secp384r1|ecdsa_secp384r1_sha384:mldsa87|client-known': [False],
    'pinned|x25519:secp384r1|ecdsa_secp384r1_sha384:mldsa87|client-unknown': [False],
    'pinned|x25519:secp384r1|ecdsa_secp384r1_sha384|None': [False],
    'pinned|x25519:secp384r1|ecdsa_secp384r1_sha384|client-known': [False],
    'pinned|x25519:secp384r1|ecdsa_secp384r1_sha384|client-unknown': [False],
    'pinned|x25519:secp384r1|mldsa87|None': [False],
    'pinned|x25519:secp384r1|mldsa87|client-known': [False],
    'pinned|x25519:secp384r1|mldsa87|client-unknown': [False],
    'pinned|x25519|None|None': [False],
    'pinned|x25519|None|client-known': [False],
    'pinned|x25519|None|client-unknown': [False],
    'pinned|x25519|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'pinned|x25519|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-known': [False],
    'pinned|x25519|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|client-unknown': [False],
    'pinned|x25519|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'pinned|x25519|ecdsa_secp384r1_sha384:mldsa87|client-known': [False],
    'pinned|x25519|ecdsa_secp384r1_sha384:mldsa87|client-unknown': [False],
    'pinned|x25519|ecdsa_secp384r1_sha384|None': [False],
    'pinned|x25519|ecdsa_secp384r1_sha384|client-known': [False],
    'pinned|x25519|ecdsa_secp384r1_sha384|client-unknown': [False],
    'pinned|x25519|mldsa87|None': [False],
    'pinned|x25519|mldsa87|client-known': [False],
    'pinned|x25519|mldsa87|client-unknown': [False],
    'public|MLKEM1024:SecP384r1MLKEM1024|None|None': [True, 'MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|MLKEM1024:SecP384r1MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'public|MLKEM1024:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|None': [True, 'MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|MLKEM1024:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384|None': [True, 'MLKEM1024', 'ecdsa_secp384r1_sha384', 'EC', 'TLS_AES_256_GCM_SHA384', 200],
    'public|MLKEM1024:SecP384r1MLKEM1024|mldsa87|None': [True, 'MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|MLKEM1024|None|None': [True, 'MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'public|MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|None': [True, 'MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|MLKEM1024|ecdsa_secp384r1_sha384|None': [True, 'MLKEM1024', 'ecdsa_secp384r1_sha384', 'EC', 'TLS_AES_256_GCM_SHA384', 200],
    'public|MLKEM1024|mldsa87|None': [True, 'MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|MLKEM768|None|None': [False],
    'public|MLKEM768|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'public|MLKEM768|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'public|MLKEM768|ecdsa_secp384r1_sha384|None': [False],
    'public|MLKEM768|mldsa87|None': [False],
    'public|SecP256r1MLKEM768|None|None': [False],
    'public|SecP256r1MLKEM768|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'public|SecP256r1MLKEM768|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'public|SecP256r1MLKEM768|ecdsa_secp384r1_sha384|None': [False],
    'public|SecP256r1MLKEM768|mldsa87|None': [False],
    'public|SecP384r1MLKEM1024|None|None': [True, 'SecP384r1MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|SecP384r1MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'public|SecP384r1MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|None': [True, 'SecP384r1MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|SecP384r1MLKEM1024|ecdsa_secp384r1_sha384|None': [True, 'SecP384r1MLKEM1024', 'ecdsa_secp384r1_sha384', 'EC', 'TLS_AES_256_GCM_SHA384', 200],
    'public|SecP384r1MLKEM1024|mldsa87|None': [True, 'SecP384r1MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|None|None': [True, 'SecP384r1MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'public|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|ecdsa_secp384r1_sha384:mldsa87|None': [True, 'SecP384r1MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|ecdsa_secp384r1_sha384|None': [True, 'SecP384r1MLKEM1024', 'ecdsa_secp384r1_sha384', 'EC', 'TLS_AES_256_GCM_SHA384', 200],
    'public|X25519MLKEM768:SecP384r1MLKEM1024:secp384r1|mldsa87|None': [True, 'SecP384r1MLKEM1024', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|X25519MLKEM768:x25519|None|None': [False],
    'public|X25519MLKEM768:x25519|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'public|X25519MLKEM768:x25519|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'public|X25519MLKEM768:x25519|ecdsa_secp384r1_sha384|None': [False],
    'public|X25519MLKEM768:x25519|mldsa87|None': [False],
    'public|X25519MLKEM768|None|None': [False],
    'public|X25519MLKEM768|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'public|X25519MLKEM768|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'public|X25519MLKEM768|ecdsa_secp384r1_sha384|None': [False],
    'public|X25519MLKEM768|mldsa87|None': [False],
    'public|secp256r1|None|None': [False],
    'public|secp256r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'public|secp256r1|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'public|secp256r1|ecdsa_secp384r1_sha384|None': [False],
    'public|secp256r1|mldsa87|None': [False],
    'public|secp384r1:SecP384r1MLKEM1024|None|None': [True, 'secp384r1', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|secp384r1:SecP384r1MLKEM1024|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'public|secp384r1:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384:mldsa87|None': [True, 'secp384r1', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|secp384r1:SecP384r1MLKEM1024|ecdsa_secp384r1_sha384|None': [True, 'secp384r1', 'ecdsa_secp384r1_sha384', 'EC', 'TLS_AES_256_GCM_SHA384', 200],
    'public|secp384r1:SecP384r1MLKEM1024|mldsa87|None': [True, 'secp384r1', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|secp384r1|None|None': [True, 'secp384r1', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|secp384r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'public|secp384r1|ecdsa_secp384r1_sha384:mldsa87|None': [True, 'secp384r1', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|secp384r1|ecdsa_secp384r1_sha384|None': [True, 'secp384r1', 'ecdsa_secp384r1_sha384', 'EC', 'TLS_AES_256_GCM_SHA384', 200],
    'public|secp384r1|mldsa87|None': [True, 'secp384r1', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|secp521r1|None|None': [False],
    'public|secp521r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'public|secp521r1|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'public|secp521r1|ecdsa_secp384r1_sha384|None': [False],
    'public|secp521r1|mldsa87|None': [False],
    'public|x25519:secp384r1|None|None': [True, 'secp384r1', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|x25519:secp384r1|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'public|x25519:secp384r1|ecdsa_secp384r1_sha384:mldsa87|None': [True, 'secp384r1', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|x25519:secp384r1|ecdsa_secp384r1_sha384|None': [True, 'secp384r1', 'ecdsa_secp384r1_sha384', 'EC', 'TLS_AES_256_GCM_SHA384', 200],
    'public|x25519:secp384r1|mldsa87|None': [True, 'secp384r1', 'mldsa87', 'ML-DSA-87', 'TLS_AES_256_GCM_SHA384', 200],
    'public|x25519|None|None': [False],
    'public|x25519|ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256|None': [False],
    'public|x25519|ecdsa_secp384r1_sha384:mldsa87|None': [False],
    'public|x25519|ecdsa_secp384r1_sha384|None': [False],
    'public|x25519|mldsa87|None': [False],
}
