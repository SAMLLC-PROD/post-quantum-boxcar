"""The profile table (ICD I-2) as data: pinned here to the ICD I-2 table,
written out independently of profiles/builtin.toml, so an edit to the table
without an ICD change fails. Plus the OpenSSL floor, name validation and the
exact lists that reach OpenSSL (the silent-downgrade risk)."""
from __future__ import annotations

import re
import ssl

import pytest

from lattice_sidecar import config, profile as prof, tlsctx

# ICD I-2 table, copied by hand (2026-12-03 freeze).
ICD = {
    "cnsa2": dict(
        profile_version=1, groups=("SecP384r1MLKEM1024",), fallback_groups=("secp384r1",),
        sigalgs=("mldsa87",), fallback_sigalgs=("ecdsa_secp384r1_sha384",),
        ciphersuites=("TLS_AES_256_GCM_SHA384",), pq_slot=("ML-DSA-87",), classical_slot=("EC-P384",),
        classical_slot_needs_fallback=True, inbound_requires="pq", trust_system=False, allow_pure_pq=False),
    "web-compatible": dict(
        profile_version=1, groups=("X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768"),
        fallback_groups=("x25519", "secp256r1", "secp384r1"),
        sigalgs=("mldsa87", "mldsa65", "mldsa44", "ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384",
                 "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512"),
        fallback_sigalgs=(),
        ciphersuites=("TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"),
        pq_slot=("ML-DSA-87", "ML-DSA-65", "ML-DSA-44"), classical_slot=("EC-P256", "EC-P384", "RSA"),
        rsa_min_bits=2048, classical_slot_needs_fallback=False, inbound_requires="classical", trust_system=True,
        allow_pure_pq=False),
}


@pytest.mark.parametrize("name", sorted(ICD))
def test_builtin_matches_icd_table(name):
    p = prof.builtin(name)
    for k, v in ICD[name].items():
        assert getattr(p, k) == v, (name, k)
    assert not p.internal and p.kem_mode_768_refuses == (name == "cnsa2")


def test_selectable_builtins_are_exactly_the_icd_two():
    assert prof.BUILTINS == ("cnsa2", "web-compatible")
    assert set(prof.builtin_table()) == {"cnsa2", "web-compatible", "cnsa2-v0compat"}


def test_v0compat_is_cnsa2_plus_pure_mlkem1024():
    v0, c = prof.builtin(prof.V0COMPAT), prof.builtin("cnsa2")
    assert v0.internal and v0.allow_pure_pq
    assert v0.groups == c.groups + ("MLKEM1024",) and v0.fallback_groups == c.fallback_groups
    assert v0.sigalgs == c.sigalgs and v0.ciphersuites == c.ciphersuites
    assert v0.sigalgs_cert == ("*",) and v0.pq_slot == ("*",)  # v0 had no chain or slot checks


def test_chain_sigalgs_per_profile():
    """I-2 rule 7: chain lists are set per profile, separately from handshake sigalgs."""
    assert prof.builtin("cnsa2").sigalgs_cert == ("mldsa87",)
    assert prof.builtin("cnsa2").fallback_sigalgs_cert == ("ecdsa_secp384r1_sha384",)
    wc = prof.builtin("web-compatible").sigalgs_cert
    assert {"rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "ecdsa_secp256r1_sha256", "mldsa87"} <= set(wc)
    assert not any(s.startswith("rsa_pkcs1") for s in prof.builtin("cnsa2").sigalgs_cert)


def test_hybrid_first_in_every_builtin():
    for name, p in prof.builtin_table().items():
        assert prof.group_kind(p.groups[0]) == "hybrid", name
        assert all(prof.group_kind(g) == "classical" for g in p.fallback_groups), name
        assert all(prof.group_kind(g) != "classical" for g in p.groups), name
        pure = [g for g in p.groups if prof.group_kind(g) == "pure-pq"]
        assert not pure or p.allow_pure_pq, name


def test_every_builtin_name_is_known_to_this_openssl():
    for name, p in prof.builtin_table().items():
        assert prof.validate(p) == p, name  # canonical already, nothing unknown


def test_no_list_syntax_reaches_openssl():
    """Every name in every effective list is one plain name OpenSSL knows."""
    plain = re.compile(r"^[A-Za-z0-9_]+$")
    for name in prof.builtin_table():
        for fb in (False, True):
            for mode in ("inbound", "outbound"):
                c = prof.effective(prof.builtin(name), fallback=fb, mode=mode, classical_identity=True, env={})
                for lst in (c.groups, c.sigalgs, c.ciphersuites, c.sigalgs_cert or ()):
                    assert lst is not c.sigalgs_cert or lst  # chain list never empty when restricted
                    assert all(plain.match(x) and x.upper() != "DEFAULT" for x in lst), (name, lst)
                assert c.groups and c.sigalgs and c.ciphersuites


@pytest.mark.parametrize("bad", ["?secp384r1", "*X25519MLKEM768", "X25519MLKEM768/secp384r1", "DEFAULT",
                                 "secp384r1:x25519", "-x25519", "P-384", "", " x25519", "x25519 "])
def test_canonical_group_refuses_list_syntax(bad):
    assert prof.canonical_group(bad) is None


def test_canonical_names():
    assert prof.canonical_group("SECP384R1") == "secp384r1"
    assert prof.canonical_group("x25519mlkem768") == "X25519MLKEM768"
    assert prof.canonical_group("X448MLKEM1024") is None  # no such TLS group in 3.5 (ICD F6)
    assert prof.canonical_sigalg("MLDSA87") == "mldsa87"
    assert prof.canonical_sigalg("ECDSA+SHA384") is None and prof.canonical_sigalg("?mldsa87") is None
    assert prof.canonical_sigalg("slhdsa_shake_256s") is None  # no SLH-DSA TLS sigalg in 3.5 (F6)
    assert prof.canonical_ciphersuite("TLS_AES_256_GCM_SHA384") == "TLS_AES_256_GCM_SHA384"
    assert prof.canonical_ciphersuite("TLS_AES_256_GCM_SHA512") is None  # OpenSSL would skip it silently


@pytest.mark.parametrize("fb,mode,classical,want", [
    (False, "inbound", False, ("mldsa87",)),
    (False, "inbound", True, ("mldsa87",)),
    (True, "inbound", False, ("mldsa87",)),
    (True, "inbound", True, ("mldsa87", "ecdsa_secp384r1_sha384")),
    (True, "outbound", False, ("mldsa87", "ecdsa_secp384r1_sha384")),
])
def test_cnsa2_handshake_sigalg_rule(fb, mode, classical, want):
    c = prof.effective(prof.builtin("cnsa2"), fallback=fb, mode=mode, classical_identity=classical, env={})
    assert c.sigalgs == want
    assert c.groups == (("SecP384r1MLKEM1024", "secp384r1") if fb else ("SecP384r1MLKEM1024",))
    assert c.sigalgs_cert == (("mldsa87", "ecdsa_secp384r1_sha384") if fb else ("mldsa87",))
    assert c.classical_slot == (("EC-P384",) if fb else ())


def test_openssl_version_parsing_and_floor(monkeypatch):
    assert prof.openssl_version((3, 5, 0, 10, 0)) == (3, 5, 10)
    assert prof.openssl_version((3, 5, 0, 9, 0)) == (3, 5, 9)
    assert prof.openssl_version((3, 5, 9, 0, 0)) == (3, 5, 9)   # the 3-field form tests use
    assert prof.openssl_version((1, 1, 1, 23, 15)) == (1, 1, 1)
    prof.check_openssl()  # the reference image is 3.5.10
    monkeypatch.setattr(ssl, "OPENSSL_VERSION_INFO", (3, 5, 0, 9, 0))
    with pytest.raises(prof.ProfileError, match=r"OpenSSL >= 3\.5\.10 required, have 3\.5\.9"):
        prof.check_openssl()


def test_kex_class():
    assert [prof.kex_class(g) for g in ("SecP384r1MLKEM1024", "X25519MLKEM768", "SecP256r1MLKEM768",
                                       "MLKEM1024", "secp384r1", "x25519", None)] == \
        ["pqc-hybrid", "pqc-hybrid", "pqc-hybrid", "pqc", "classical", "classical", "classical"]


def _listener(tmp_path, text):
    p = tmp_path / "c.toml"
    p.write_text(text)
    return config.load(str(p), env={}).listeners


def test_describe_is_printable_and_complete(tmp_path):
    (l,) = _listener(tmp_path, 'config_version = 1\n[admin]\nlisten = "off"\n[[listener]]\nlisten = "127.0.0.1:1"\n'
                               'upstream = "127.0.0.1:2"\ncrypto_profile = "web-compatible"\n'
                               'classical_cert = "/a"\nclassical_key = "/b"\n')
    d = prof.describe(l)
    assert set(d) == {"profile", "profile_version", "tls", "kem", "groups", "sigalgs", "sigalgs_cert",
                      "ciphersuites", "classical_fallback", "allow_pure_pq", "slots"}
    assert d["profile"] == "web-compatible" and d["profile_version"] == 1 and d["kem"] == "ML-KEM-768"
    assert d["groups"] == ["X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768"]
    assert d["slots"] == {"pq": ["ML-DSA-87", "ML-DSA-65", "ML-DSA-44"], "classical": ["EC-P256", "EC-P384", "RSA"]}
    assert l.summary()["crypto"] == d


def test_exact_lists_reach_openssl(tmp_path, monkeypatch):
    """What set_groups / set_*_sigalgs / set_ciphersuites receive is exactly the
    effective lists joined with ':' (no ?, no DEFAULT, nothing appended)."""
    seen = []
    for meth in ("set_groups", "set_server_sigalgs", "set_client_sigalgs", "set_ciphersuites"):
        orig = getattr(ssl.SSLContext, meth)
        monkeypatch.setattr(tlsctx.ProfileContext, meth,
                            lambda self, s, _m=meth, _o=orig: (seen.append((_m, s)), _o(self, s))[1])
    for text, fb in (("", False), ("classical_fallback = true\n", True)):
        (l,) = _listener(tmp_path, 'config_version = 1\n[admin]\nlisten = "off"\n[[listener]]\nmode = "outbound"\n'
                                   'listen = "127.0.0.1:1"\nupstream = "127.0.0.1:2"\ntrust = "/x"\n' + text)
        seen.clear()
        with pytest.raises(config.ConfigError):  # the CA file is missing; the lists were set before that
            tlsctx.build(l, 1)
        d = dict(seen)
        # two preference tiers with fallback: a client offering the hybrid always gets it
        assert d["set_groups"] == ("SecP384r1MLKEM1024/secp384r1" if fb else "SecP384r1MLKEM1024")
        assert d["set_server_sigalgs"] == d["set_client_sigalgs"] == (
            "mldsa87:ecdsa_secp384r1_sha384" if fb else "mldsa87")
        assert d["set_ciphersuites"] == "TLS_AES_256_GCM_SHA384"


def test_group_tiers():
    """v1 profiles: PQ tier / classical tier. v0-compat: v0's one flat list."""
    eff = lambda n, fb: prof.effective(prof.builtin(n), fallback=fb, mode="inbound", classical_identity=True, env={})
    assert eff("cnsa2", False).openssl_groups() == "SecP384r1MLKEM1024"
    assert eff("cnsa2", True).openssl_groups() == "SecP384r1MLKEM1024/secp384r1"
    assert eff("web-compatible", True).openssl_groups() == \
        "X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768/x25519:secp256r1:secp384r1"
    assert eff("web-compatible", False).openssl_groups() == "X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768"
    assert eff(prof.V0COMPAT, True).openssl_groups() == "SecP384r1MLKEM1024:MLKEM1024:secp384r1"
    for n in prof.builtin_table():
        for fb in (False, True):
            c = eff(n, fb)
            assert tuple(g for t in c.group_tiers for g in t) == c.groups
            assert re.fullmatch(r"[A-Za-z0-9_]+([:/][A-Za-z0-9_]+)*", c.openssl_groups())
            assert c.openssl_groups().count("/") == (1 if fb and n != prof.V0COMPAT else 0)
