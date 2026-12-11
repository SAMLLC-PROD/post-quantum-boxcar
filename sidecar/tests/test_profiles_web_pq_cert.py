"""The maintainer's ruling on ICR-1-S2 (2026-12-08): which server certificate a
web-compatible inbound listener serves.

Stock Chrome 158+ offers mldsa44/65/87 in signature_algorithms, so OpenSSL
picks the pq slot's ML-DSA certificate for it, and Chrome then refuses the
chain (no public CA issues ML-DSA certificates). So:

  * default: a web-compatible inbound listener serves its CLASSICAL
    certificate, also to a client that offers ML-DSA first; its pq slot
    (cert/key) is refused unless the listener opts in;
  * `web_pq_cert = true` (I-1, default false) opts in: the ML-DSA certificate
    is served to a client that offers ML-DSA, and the `starting` event warns;
  * cnsa2 is unchanged: ML-DSA-87 only (plus P-384 with fallback, as before);
  * the key exchange is unchanged: hybrid in every case.
"""
from __future__ import annotations

import subprocess

import pytest

from conftest import Sidecar
from lattice_sidecar import config
from lattice_sidecar.probe import probe

# What Chrome for Testing 158 sends (ICR-1-S2, from its NetLog), trimmed to names OpenSSL knows.
CHROME_SIGALGS = "mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:ecdsa_secp384r1_sha384"

LISTENERS = {
    # the default: classical certificate only
    "web-default": 'crypto_profile = "web-compatible"\n'
                   'classical_cert = "{p}/server-p256.crt"\nclassical_key = "{p}/server-p256.key"\n',
    # opted in: both slots served, OpenSSL picks by the client's sigalgs
    "web-optin": 'crypto_profile = "web-compatible"\nweb_pq_cert = true\n'
                 'cert = "{p}/server-mldsa87.crt"\nkey = "{p}/server-mldsa87.key"\n'
                 'classical_cert = "{p}/server-p256.crt"\nclassical_key = "{p}/server-p256.key"\n',
    "cnsa2": 'crypto_profile = "cnsa2"\ncert = "{p}/server-mldsa87.crt"\nkey = "{p}/server-mldsa87.key"\n',
    "cnsa2-fb": 'crypto_profile = "cnsa2"\nclassical_fallback = true\n'
                'cert = "{p}/server-mldsa87.crt"\nkey = "{p}/server-mldsa87.key"\n'
                'classical_cert = "{p}/server-p384.crt"\nclassical_key = "{p}/server-p384.key"\n',
}


def _config(pki, d) -> str:
    out = 'config_version = 1\n\n[admin]\nlisten = "off"\n'
    for name, lines in LISTENERS.items():
        out += (f'\n[[listener]]\nname = "{name}"\nmode = "inbound"\nlisten = "unix:{d}/w-{name}.sock"\n'
                f'upstream = "unix:{d}/app.sock"\n' + lines.format(p=pki.dir))
    return out


@pytest.fixture(scope="module")
def webcert(pki_v1, sockdir, app, tmp_path_factory):
    sc = Sidecar(_config(pki_v1, sockdir), tmp_path_factory.mktemp("webcert"))
    yield sc
    sc.stop()


def _cas(pki):
    return [str(pki[f"root-{a}.crt"]) for a in ("mldsa87", "p384")]


def _probe(pki, sockdir, lname, sigalgs, groups):
    return probe(f"unix:{sockdir}/w-{lname}.sock", groups=groups, sigalgs=sigalgs, ca=_cas(pki),
                 server_name="sidecar", timeout=5)


@pytest.mark.parametrize("lname,sigalgs,groups,ok,server_sigalg,key_alg", [
    # default: the Chrome-like offer (ML-DSA first) gets the classical certificate, over the hybrid group
    ("web-default", CHROME_SIGALGS, "X25519MLKEM768", True, "ecdsa_secp256r1_sha256", "EC"),
    ("web-default", "mldsa87:ecdsa_secp256r1_sha256", "X25519MLKEM768", True, "ecdsa_secp256r1_sha256", "EC"),
    # default: an ML-DSA-only client gets no certificate at all (nothing PQ is served by default)
    ("web-default", "mldsa87:mldsa65:mldsa44", "X25519MLKEM768", False, None, None),
    # opt-in: the same Chrome-like offer is served the ML-DSA certificate (what breaks stock Chrome)
    ("web-optin", CHROME_SIGALGS, "X25519MLKEM768", True, "mldsa87", "ML-DSA-87"),
    ("web-optin", "ecdsa_secp256r1_sha256", "X25519MLKEM768", True, "ecdsa_secp256r1_sha256", "EC"),
    # cnsa2 unaffected: ML-DSA-87 only, and with fallback the ML-DSA client still gets ML-DSA-87
    ("cnsa2", CHROME_SIGALGS, "SecP384r1MLKEM1024", True, "mldsa87", "ML-DSA-87"),
    ("cnsa2", "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384", "SecP384r1MLKEM1024", False, None, None),
    ("cnsa2-fb", CHROME_SIGALGS, "SecP384r1MLKEM1024", True, "mldsa87", "ML-DSA-87"),
    ("cnsa2-fb", "ecdsa_secp384r1_sha384", "secp384r1", True, "ecdsa_secp384r1_sha384", "EC"),
])
def test_server_certificate_choice(webcert, pki_v1, sockdir, lname, sigalgs, groups, ok, server_sigalg, key_alg):
    r = _probe(pki_v1, sockdir, lname, sigalgs, groups)
    assert r["ok"] == ok, (lname, sigalgs, r)
    if ok:
        assert r["server_sigalg"] == server_sigalg and r["server_key_alg"] == key_alg, (lname, sigalgs, r)
        assert r["group"] == groups, r  # the key exchange is what was offered: unchanged by the ruling


def test_key_exchange_stays_hybrid_by_default(webcert, pki_v1, sockdir):
    """The ruling changes the certificate only: a browser-like client that offers
    X25519MLKEM768 + x25519 still negotiates the hybrid, with the classical cert."""
    r = _probe(pki_v1, sockdir, "web-default", CHROME_SIGALGS, "X25519MLKEM768:x25519")
    assert r["ok"] and r["group"] == "X25519MLKEM768" and r["server_sigalg"] == "ecdsa_secp256r1_sha256", r
    idx = list(LISTENERS).index("web-default")
    ev = webcert.wait_event("tls_accepted", listener=idx, group="X25519MLKEM768")
    assert ev["kex"] == "pqc-hybrid" and ev["server_sigalg"] == "ecdsa_secp256r1_sha256", ev


def test_s_client_chrome_like_offer(webcert, pki_v1, sockdir):
    """The stock OpenSSL s_client with Chrome's sigalg order: default listener
    signs with ECDSA, the opted-in one with ML-DSA-87."""
    if not pki_v1.openssl:
        pytest.skip("no OpenSSL CLI")
    ca = pki_v1.dir / "webcert-cas.pem"
    ca.write_text("".join(pki_v1[f"root-{a}.crt"].read_text() for a in ("mldsa87", "p384")))
    for lname, want in (("web-default", "ecdsa_secp256r1_sha256"), ("web-optin", "mldsa87")):
        r = subprocess.run([pki_v1.openssl, "s_client", "-unix", f"{sockdir}/w-{lname}.sock", "-groups",
                            "X25519MLKEM768", "-sigalgs", CHROME_SIGALGS, "-CAfile", str(ca), "-verify_return_error",
                            "-verify_hostname", "sidecar", "-servername", "sidecar", "-brief"],
                           input="", capture_output=True, text=True, timeout=20)
        out = r.stdout + r.stderr
        assert "CONNECTION ESTABLISHED" in out and f"Signature type: {want}" in out, (lname, out[-600:])


def test_starting_event_warns_for_the_opt_in(webcert):
    ev = webcert.wait_event("starting")
    idx = list(LISTENERS).index("web-optin")
    assert len(ev["warnings"]) == 1, ev
    w = ev["warnings"][0]
    assert w.startswith(f"listener[{idx}]: web_pq_cert = true") and "Chrome" in w and "rejects" in w, w
    s = webcert.wait_event("listener_started", listener=idx)
    assert s["web_pq_cert"] is True
    assert webcert.wait_event("listener_started", listener=0)["web_pq_cert"] is False


# ------------------------------------------------------------ config validation (I-1)

BASE = ('config_version = 1\n[admin]\nlisten = "off"\n[[listener]]\nmode = "{mode}"\n'
        'listen = "127.0.0.1:9443"\nupstream = "127.0.0.1:5432"\n')
PQ = 'cert = "/pki/s.crt"\nkey = "/pki/s.key"\n'
CL = 'classical_cert = "/pki/c.crt"\nclassical_key = "/pki/c.key"\n'
OUT = 'trust = ["/pki/root.crt"]\nserver_name = "a.example"\n'


def _load(tmp_path, text, env=None):
    p = tmp_path / "c.toml"
    p.write_text(text)
    return config.load(str(p), env=env or {})


@pytest.mark.parametrize("mode,body,msg", [
    ("inbound", 'crypto_profile = "web-compatible"\n' + PQ + CL,
     r"listener\[0\]\.cert \(line 9\): the pq identity slot of a web-compatible inbound listener is opt-in: "
     r"set web_pq_cert = true"),
    ("inbound", 'crypto_profile = "web-compatible"\nweb_pq_cert = true\n' + CL,
     r"listener\[0\]\.web_pq_cert \(line 9\): true needs the pq identity slot \(cert/key\)"),
    ("outbound", 'crypto_profile = "web-compatible"\nweb_pq_cert = true\n' + OUT,
     r"listener\[0\]\.web_pq_cert \(line 9\): applies to inbound listeners only"),
    ("inbound", 'crypto_profile = "cnsa2"\nweb_pq_cert = true\n' + PQ,
     r"listener\[0\]\.web_pq_cert \(line 9\): only for web-compatible .*profile cnsa2"),
    ("inbound", 'crypto_profile = "cnsa2"\nweb_pq_cert = false\n' + PQ, None),  # explicit false is harmless
    ("inbound", 'crypto_profile = "web-compatible"\nweb_pq_cert = "maybe"\n' + PQ + CL,
     r"listener\[0\]\.web_pq_cert \(line 9\): expected a boolean"),
    ("inbound", 'crypto_profile = "web-compatible"\nweb_pq_cert = 1\n' + PQ + CL,
     r"listener\[0\]\.web_pq_cert \(line 9\): expected a boolean or on/off"),
    # a custom profile based on web-compatible follows the same rule
    ("inbound", 'crypto_profile = "custom:w"\n' + PQ + CL + '[profile.w]\nbase = "web-compatible"\n',
     r"listener\[0\]\.cert \(line 9\): the pq identity slot of a custom\[0\] inbound listener is opt-in"),
    ("inbound", 'crypto_profile = "custom:w"\nweb_pq_cert = true\n' + PQ + CL + '[profile.w]\nbase = "web-compatible"\n',
     None),
    ("inbound", 'crypto_profile = "custom:c"\nweb_pq_cert = true\n' + PQ + '[profile.c]\nbase = "cnsa2"\n',
     r"web_pq_cert \(line 9\): only for web-compatible"),
    # outbound web-compatible: the client certificate is not the server certificate; unchanged
    ("outbound", 'crypto_profile = "web-compatible"\n' + PQ + OUT, None),
])
def test_web_pq_cert_validation(tmp_path, mode, body, msg):
    text = BASE.format(mode=mode) + body
    if msg is None:
        _load(tmp_path, text)
    else:
        with pytest.raises(config.ConfigError, match=msg):
            _load(tmp_path, text)


def test_web_pq_cert_default_off_and_in_summary(tmp_path):
    c = _load(tmp_path, BASE.format(mode="inbound") + 'crypto_profile = "web-compatible"\n' + CL)
    assert c.listeners[0].web_pq_cert is False and c.listeners[0].summary()["web_pq_cert"] is False
    assert c.warnings() == []
    c = _load(tmp_path, BASE.format(mode="inbound") + 'crypto_profile = "web-compatible"\nweb_pq_cert = true\n' + PQ + CL)
    assert c.listeners[0].summary()["web_pq_cert"] is True
    assert len(c.warnings()) == 1 and c.warnings()[0].startswith("listener[0]: web_pq_cert = true")


def test_web_pq_cert_registry_and_env(tmp_path):
    spec = config.FIELD_REGISTRY["listener.web_pq_cert"]
    assert spec == config.FieldSpec("bool", True, "LATTICE_SIDECAR_WEB_PQ_CERT")
    env = {"LATTICE_SIDECAR_LISTEN": "127.0.0.1:9443", "LATTICE_SIDECAR_UPSTREAM": "127.0.0.1:1",
           "LATTICE_SIDECAR_CRYPTO_PROFILE": "web-compatible", "LATTICE_SIDECAR_CERT": "/pki/s.crt",
           "LATTICE_SIDECAR_KEY": "/pki/s.key", "LATTICE_SIDECAR_CLASSICAL_CERT": "/pki/c.crt",
           "LATTICE_SIDECAR_CLASSICAL_KEY": "/pki/c.key"}
    with pytest.raises(config.ConfigError, match=r"LATTICE_SIDECAR_CERT.*opt-in: set web_pq_cert = true"):
        config.load(None, env=env)
    c = config.load(None, env={**env, "LATTICE_SIDECAR_WEB_PQ_CERT": "on"})
    assert c.version == 1 and c.listeners[0].web_pq_cert is True
    # a v1 variable: with a v0 env listener it is a version clash, not silently dropped
    with pytest.raises(config.ConfigError, match=r"v0 variables .* and v1 variables .*WEB_PQ_CERT"):
        config.load(None, env={**env, "LATTICE_SIDECAR_WEB_PQ_CERT": "on", "LATTICE_SIDECAR_PROFILE": "hybrid"})


def test_web_pq_cert_is_a_v1_key(tmp_path):
    p = tmp_path / "v0.toml"
    p.write_text('[[listener]]\nlisten = "127.0.0.1:9443"\nupstream = "127.0.0.1:1"\ncert = "/a"\nkey = "/b"\n'
                 'web_pq_cert = true\n')
    with pytest.raises(config.ConfigError, match=r"web_pq_cert \(line 6\): a v1 key"):
        config.load(str(p), env={})
