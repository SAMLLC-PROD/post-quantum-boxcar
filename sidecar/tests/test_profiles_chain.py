"""Certificate chains per profile (ICD I-2 rules 3b and 7, I-3 trust).

  * A Web-PKI-shaped chain (local fixture: RSA root -> RSA intermediate ->
    leaf, every signature sha256WithRSAEncryption = rsa_pkcs1_sha256, as public
    chains are signed today) verifies outbound under web-compatible, and is
    refused under cnsa2, also when the leaf and the handshake signature are
    ones cnsa2 allows: the chain list is enforced on its own.
  * OpenSSL 3.5 alone does NOT refuse that chain under cnsa2's handshake lists
    (it has no signature_algorithms_cert setting and does not judge chain
    signatures): shown here, so the sidecar's check is what does it.
  * trust = "system" with a local fake root (SSL_CERT_FILE), the bundle parse
    check, and the hostname check that cannot be turned off (FC10). The live
    public-site proof is S2's.
  * Rule 3b: does OpenSSL 3.5 verify an SLH-DSA root over an ML-DSA-87 leaf in
    a TLS 1.3 handshake under cnsa2's lists? Recorded as found, with the
    OpenSSL error if any. The sidecar's built-in cnsa2 chain list is
    ML-DSA-87 only (SLH-DSA is not CNSA 2.0), so the sidecar refuses it.
"""
from __future__ import annotations

import json
import socket
import ssl
import threading
from pathlib import Path

import pytest

from conftest import Sidecar
from lattice_sidecar import config, der, profile as prof, tlsctx
from lattice_sidecar.probe import probe


@pytest.fixture(scope="module")
def webpki(pki_v1):
    """RSA-4096 root -> RSA-2048 intermediate -> leaves (EC P-256, EC P-384,
    ML-DSA-87), all rsa_pkcs1_sha256, plus fullchain files (leaf + intermediate)."""
    p = pki_v1
    if (p.dir / "web-root.crt").exists():
        return p
    ca = p.dir / "ca-keys"
    p._run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096", "-out", str(ca / "web-root.key"))
    p._run("req", "-x509", "-new", "-key", str(ca / "web-root.key"), "-sha256", "-out", "web-root.crt", "-days", "30",
           "-subj", "/O=Sidecar TEST/CN=TEST public-style root (RSA)",
           "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    p._run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(ca / "web-int.key"))
    p._run("req", "-new", "-key", str(ca / "web-int.key"), "-out", "web-int.csr", "-subj",
           "/O=Sidecar TEST/CN=TEST public-style intermediate (RSA)")
    (p.dir / "web-int.ext").write_text("basicConstraints=critical,CA:TRUE,pathlen:0\n"
                                       "keyUsage=critical,keyCertSign,cRLSign\n")
    p._run("x509", "-req", "-in", "web-int.csr", "-CA", "web-root.crt", "-CAkey", str(ca / "web-root.key"),
           "-sha256", "-set_serial", "11", "-out", "web-int.crt", "-extfile", "web-int.ext", "-days", "30")
    for name, alg in (("web-ec256", "p256"), ("web-ec384", "p384"), ("web-mldsa87", "mldsa87"),
                      ("web-client-mldsa87", "mldsa87")):
        p.key(name, alg)
        p._run("req", "-new", "-key", f"{name}.key", "-out", f"{name}.csr", "-subj", "/O=Sidecar TEST/CN=sidecar")
        eku = "clientAuth" if "client" in name else "serverAuth\nsubjectAltName=DNS:sidecar"
        (p.dir / f"{name}.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                           f"extendedKeyUsage={eku}\n")
        p._run("x509", "-req", "-in", f"{name}.csr", "-CA", "web-int.crt", "-CAkey", str(ca / "web-int.key"),
               "-sha256", "-set_serial", str(abs(hash(name)) % 10**9), "-out", f"{name}.crt", "-extfile",
               f"{name}.ext", "-days", "30")
        (p.dir / f"{name}-full.crt").write_text((p.dir / f"{name}.crt").read_text() + (p.dir / "web-int.crt").read_text())
    (p.dir / "web-bundle.pem").write_text((p.dir / "web-root.crt").read_text())
    (p.dir / "empty-bundle.pem").write_text("")
    return p


def _der(path: Path) -> bytes:
    return ssl.PEM_cert_to_DER_cert(path.read_text().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n")


def test_fixture_chain_is_web_pki_shaped(webpki):
    p = webpki
    leaf, inter, root = _der(p["web-ec256.crt"]), _der(p["web-int.crt"]), _der(p["web-root.crt"])
    assert der.chain_sigalgs([leaf, inter, root]) == ["rsa_pkcs1_sha256", "rsa_pkcs1_sha256"]
    assert der.key_type(root) == ("RSA", 4096) and der.key_type(inter) == ("RSA", 2048)
    assert der.key_type(leaf) == ("EC-P256", None)
    assert der.cert_sigalg(_der(p["server-mldsa87.crt"]), _der(p["root-mldsa87.crt"])) == "mldsa87"
    # the fixture's P-384 root signs with SHA-256 (openssl's default): not CNSA 1.0's P-384 + SHA-384
    assert der.cert_sigalg(_der(p["server-p384.crt"]), _der(p["root-p384.crt"])) == "ecdsa_secp256r1_sha256"
    assert der.cert_sigalg(_der(p["server-slh-mldsa87.crt"]), _der(p["root-slhdsa.crt"])) == "slhdsa_shake_256s"


# --------------------------------------------- the sidecar, inbound + outbound

def _cfg(p, d) -> str:
    def inb(name, prof_lines):
        return (f'\n[[listener]]\nname = "{name}"\nlisten = "unix:{d}/c-{name}.sock"\nupstream = "unix:{d}/app.sock"\n'
                + prof_lines)

    def out(name, target, lines, server_name="sidecar"):
        return (f'\n[[listener]]\nname = "{name}"\nmode = "outbound"\nlisten = "unix:{d}/c-{name}.sock"\n'
                f'upstream = "unix:{d}/c-{target}.sock"\nserver_name = "{server_name}"\n' + lines)
    rsa = f'trust = ["{p.dir}/web-root.crt"]\n'
    return ('config_version = 1\n[admin]\nlisten = "off"\n'
            + inb("pub-web", f'crypto_profile = "web-compatible"\nclassical_cert = "{p.dir}/web-ec256-full.crt"\n'
                             f'classical_key = "{p.dir}/web-ec256.key"\n')
            + inb("pub-web-p384", f'crypto_profile = "web-compatible"\nclassical_cert = "{p.dir}/web-ec384-full.crt"\n'
                                  f'classical_key = "{p.dir}/web-ec384.key"\n')
            + inb("pub-mldsa-rsa", f'cert = "{p.dir}/web-mldsa87-full.crt"\nkey = "{p.dir}/web-mldsa87.key"\n')
            + inb("slh", f'cert = "{p.dir}/server-slh-mldsa87.crt"\nkey = "{p.dir}/server-slh-mldsa87.key"\n')
            + out("o-web", "pub-web", 'crypto_profile = "web-compatible"\n' + rsa)
            + out("o-web-system", "pub-web", 'crypto_profile = "web-compatible"\ntrust = "system"\n')
            + out("o-web-system-wronghost", "pub-web", 'crypto_profile = "web-compatible"\ntrust = "system"\n',
                  server_name="www.wrong.example")
            + out("o-cnsa2-fb-p256", "pub-web", 'classical_fallback = true\n' + rsa)
            + out("o-cnsa2-fb-p384", "pub-web-p384", 'classical_fallback = true\n' + rsa)
            + out("o-cnsa2-mldsa", "pub-mldsa-rsa", rsa)
            + out("o-web-mldsa", "pub-mldsa-rsa", 'crypto_profile = "web-compatible"\n' + rsa)
            + out("o-cnsa2-slh", "slh", f'trust = ["{p.dir}/root-slhdsa.crt"]\n')
            # inbound: the peer's (client) chain is checked the same way
            + inb("in-cnsa2-mtls", f'cert = "{p.dir}/server-mldsa87.crt"\nkey = "{p.dir}/server-mldsa87.key"\n' + rsa)
            + inb("in-web-mtls", f'crypto_profile = "web-compatible"\nweb_pq_cert = true\ncert = "{p.dir}/server-mldsa87.crt"\n'
                                 f'key = "{p.dir}/server-mldsa87.key"\nclassical_cert = "{p.dir}/server-p256.crt"\n'
                                 f'classical_key = "{p.dir}/server-p256.key"\n' + rsa))


@pytest.fixture(scope="module")
def chains(webpki, sockdir, app, tmp_path_factory):
    sc = Sidecar(_cfg(webpki, sockdir), tmp_path_factory.mktemp("chains"),
                 env={"SSL_CERT_FILE": str(webpki["web-bundle.pem"]), "SSL_CERT_DIR": "/nonexistent"})
    yield sc
    sc.stop()


NAMES = ["pub-web", "pub-web-p384", "pub-mldsa-rsa", "slh", "o-web", "o-web-system", "o-web-system-wronghost",
         "o-cnsa2-fb-p256", "o-cnsa2-fb-p384", "o-cnsa2-mldsa", "o-web-mldsa", "o-cnsa2-slh", "in-cnsa2-mtls",
         "in-web-mtls"]


def _via(sockdir, app, name):
    n = len(app.requests)
    r = probe(f"unix:{sockdir}/c-{name}.sock", plain=True, path=f"/chain/{name}", timeout=10)
    return r, app.requests[n:]


def _failure(sc, name) -> str:
    return sc.wait_event("upstream_tls_failed", listener=NAMES.index(name))["error"]


@pytest.mark.parametrize("name", ["o-web", "o-web-system", "o-web-mldsa"])
def test_web_compatible_outbound_verifies_rsa_rooted_chain(chains, sockdir, app, name):
    r, hits = _via(sockdir, app, name)
    assert r["ok"] and r["status"] == 200 and hits == [f"/chain/{name}"], r
    ev = chains.wait_event("tls_connected", listener=NAMES.index(name))
    # pub-mldsa-rsa is a cnsa2 listener: the common group is its hybrid
    assert ev["tls_version"] == "TLSv1.3" and ev["group"] == ("SecP384r1MLKEM1024" if name == "o-web-mldsa"
                                                                else "X25519MLKEM768")


@pytest.mark.parametrize("name,why", [
    ("o-cnsa2-fb-p256", "handshake"),                                         # P-256 leaf: no common handshake sigalg
    ("o-cnsa2-fb-p384", "ProfileViolation: [SIDECAR: CHAIN_SIGALG_NOT_IN_PROFILE]"),  # leaf + sigalg OK, chain not
    ("o-cnsa2-mldsa", "ProfileViolation: [SIDECAR: CHAIN_SIGALG_NOT_IN_PROFILE]"),    # ML-DSA-87 leaf, RSA chain
])
def test_same_chain_refused_under_cnsa2(chains, sockdir, app, name, why):
    r, hits = _via(sockdir, app, name)
    assert not r.get("status") and hits == [], r
    err = _failure(chains, name)
    if why == "handshake":  # the server aborts: no ECDSA P-384 / ML-DSA-87 identity to sign with
        assert err.startswith(("SSLError: [SSL:", "ConnectionResetError")), err
    else:
        assert err == why, err


def test_trust_system_keeps_hostname_check(chains, sockdir, app):
    """FC10: with trust = "system" the hostname is always checked."""
    r, hits = _via(sockdir, app, "o-web-system-wronghost")
    assert not r.get("status") and hits == []
    assert _failure(chains, "o-web-system-wronghost").startswith("SSLCertVerificationError: verify code")


def test_slhdsa_chain_refused_by_builtin_cnsa2_policy(chains, sockdir, app):
    """I-2 rule 3b, the sidecar side: an SLH-DSA-signed CA over an ML-DSA-87
    leaf is refused by the built-in cnsa2 chain list (ML-DSA-87 only)."""
    r, hits = _via(sockdir, app, "o-cnsa2-slh")
    assert not r.get("status") and hits == []
    assert _failure(chains, "o-cnsa2-slh") == "ProfileViolation: [SIDECAR: CHAIN_SIGALG_NOT_IN_PROFILE]"


@pytest.mark.parametrize("name,accepted", [("in-cnsa2-mtls", False), ("in-web-mtls", True)])
def test_inbound_client_chain_checked(chains, webpki, sockdir, app, name, accepted):
    """An ML-DSA-87 client certificate under the RSA chain: web-compatible
    accepts it; cnsa2 refuses it after OpenSSL verified it, before the app."""
    p = webpki
    n = len(app.requests)
    r = probe(f"unix:{sockdir}/c-{name}.sock", groups="SecP384r1MLKEM1024", server_name="sidecar", timeout=5,
              ca=[str(p["root-mldsa87.crt"])], cert=str(p["web-client-mldsa87-full.crt"]),
              key=str(p["web-client-mldsa87.key"]), path=f"/chain/{name}")
    assert bool(r["ok"] and r.get("status") == 200) == accepted, r
    assert (app.requests[n:] == [f"/chain/{name}"]) == accepted
    if not accepted:
        ev = chains.wait_event("tls_handshake_failed", listener=NAMES.index(name))
        assert ev["error"] == "ProfileViolation: [SIDECAR: CHAIN_SIGALG_NOT_IN_PROFILE]", ev


# ---------------------------------------------- OpenSSL alone (no sidecar check)

def _pair(server_ctx: ssl.SSLContext, client_ctx: ssl.SSLContext) -> dict:
    a, b = socket.socketpair()
    res: dict = {}

    def srv():
        try:
            with server_ctx.wrap_socket(a, server_side=True) as t:
                t.recv(1)
        except (OSError, ssl.SSLError):
            pass

    th = threading.Thread(target=srv)
    th.start()
    try:
        with client_ctx.wrap_socket(b, server_hostname="sidecar") as t:
            res.update(ok=True, group=t.group(), sigalg=t.server_sigalg(),
                       chain=der.chain_sigalgs([bytes(c) for c in t.get_verified_chain()]))
            t.send(b"x")
    except ssl.SSLError as e:
        res.update(ok=False, error=f"{type(e).__name__}: [{e.library}: {e.reason}] verify_code="
                                   f"{getattr(e, 'verify_code', None)} {getattr(e, 'verify_message', '')}")
    th.join(5)
    return res


def _plain_cnsa2(server: bool, cert=None, key=None, ca=None) -> ssl.SSLContext:
    """cnsa2's handshake lists in a PLAIN SSLContext: OpenSSL's verdict only."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_groups("SecP384r1MLKEM1024")
    ctx.set_server_sigalgs("mldsa87")
    ctx.set_client_sigalgs("mldsa87")
    ctx.set_ciphersuites("TLS_AES_256_GCM_SHA384")
    if cert:
        ctx.load_cert_chain(cert, key)
    if ca:
        ctx.load_verify_locations(ca)
    return ctx


def test_openssl_alone_accepts_an_rsa_chain_under_cnsa2_lists(webpki):
    """Why the sidecar checks chains itself: OpenSSL 3.5, given only cnsa2's
    handshake lists, completes the handshake over an RSA-signed chain."""
    p = webpki
    r = _pair(_plain_cnsa2(True, p["web-mldsa87-full.crt"], p["web-mldsa87.key"]),
              _plain_cnsa2(False, ca=p["web-root.crt"]))
    assert r["ok"] and r["chain"] == ["rsa_pkcs1_sha256", "rsa_pkcs1_sha256"], r


def test_rule_3b_openssl_verifies_slhdsa_root_over_mldsa87_leaf(pki_v1, capsys):
    """I-2 rule 3b, OpenSSL's verdict (recorded either way; results/s1/ holds
    the s_client line). Under cnsa2's handshake lists, does OpenSSL 3.5 verify
    an SLH-DSA-SHAKE-256s root over an ML-DSA-87 leaf?"""
    p = pki_v1
    r = _pair(_plain_cnsa2(True, p["server-slh-mldsa87.crt"], p["server-slh-mldsa87.key"]),
              _plain_cnsa2(False, ca=p["root-slhdsa.crt"]))
    print(json.dumps({"check": "rule-3b-slhdsa-root-mldsa87-leaf", "openssl": ssl.OPENSSL_VERSION, **r}))
    # Found on OpenSSL 3.5.10 (2026-12-04): PASS. If a later OpenSSL fails, this
    # assertion fails with OpenSSL's error in the message: record it, do not work around it.
    assert r["ok"] and r["group"] == "SecP384r1MLKEM1024" and r["sigalg"] == "mldsa87", r
    assert r["chain"] == ["slhdsa_shake_256s"], r


# -------------------------------------------------- trust = "system" checks

def _sys_listener(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text('config_version = 1\n[admin]\nlisten = "off"\n[[listener]]\nmode = "outbound"\n'
                 'listen = "127.0.0.1:1"\nupstream = "www.example.org:443"\ncrypto_profile = "web-compatible"\n'
                 'trust = "system"\n')
    return config.load(str(p), env={}).listeners[0]


def test_trust_system_parses_the_image_bundle(tmp_path, monkeypatch):
    """The bundle parse check on the reference image's real CA bundle
    (ca-certificates, /etc/ssl/cert.pem): it loads and holds CAs."""
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    ctx = tlsctx.build(_sys_listener(tmp_path), 1)
    n = ctx.cert_store_stats()["x509_ca"]
    print(json.dumps({"check": "trust-system-bundle", "cafile": ssl.get_default_verify_paths().cafile, "x509_ca": n}))
    assert n >= 50 and ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED


def test_trust_system_empty_bundle_is_a_config_error(tmp_path, webpki, monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", str(webpki["empty-bundle.pem"]))
    monkeypatch.setenv("SSL_CERT_DIR", "/nonexistent")
    with pytest.raises(config.ConfigError, match=r'listener\[0\]\.trust \(line 9\) \("system"\): (cannot load the '
                                                  r"system CA bundle \(X509: |the system CA bundle holds no CA)"):
        tlsctx.build(_sys_listener(tmp_path), 1)


def test_trust_system_local_fake_root(tmp_path, webpki, monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", str(webpki["web-bundle.pem"]))
    ctx = tlsctx.build(_sys_listener(tmp_path), 1)
    assert ctx.cert_store_stats()["x509_ca"] == 1
    assert [c["subject"] for c in ctx.get_ca_certs()][0][-1][0][1] == "TEST public-style root (RSA)"
