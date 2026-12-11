"""What each interop case SHOULD do, written from the ICD (I-2 table, F5, F8),
not read from the sidecar's code. Stdlib only; runs on the host or in the lab.

A case is a peer (what it offers) against a sidecar variant (profile x fallback,
inbound or outbound). The model:

  group   OpenSSL 3.5 server selection over preference tiers: the first server
          tier that shares a group with the client's offer wins; inside that
          tier the client's key share decides (no HelloRetryRequest), else the
          server's first shared group (with an HRR). One flat list = one tier.
          The sidecar's v1 built-ins put the classical fallback groups in a
          second tier (ICR-2-S1 item 1, PROPOSED); cnsa2-v0compat (the v0 path)
          is one flat tier. Outbound, the sidecar is the client and the peer
          server's tiers apply.
  sigalg  the server's identity: the PQ slot when the client offers its
          ML-DSA sigalg and the profile allows it, else the classical slot if
          there is one, else no common identity (refused).

result: PASS when what happened matches the expectation, refusals included
(a refusal the profile requires is a PASS); FAIL otherwise.
"""
from __future__ import annotations

# --- groups (OpenSSL 3.5 names; F1, F4) -----------------------------------
PQ_HYBRID = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
PURE_PQ = ("MLKEM512", "MLKEM768", "MLKEM1024")
CLASSICAL = ("x25519", "secp256r1", "secp384r1", "secp521r1", "x448")
ALL_GROUPS = PQ_HYBRID + PURE_PQ + CLASSICAL
# A single-group offer for each of these, one at a time (packet Do 1, "each client group offer").
OFFERS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024",
          "x25519", "secp256r1", "secp384r1", "secp521r1")

# --- the sidecar's profiles, as the ICD I-2 table states them --------------
# tiers: tuple of tuples, in server preference order.
PROFILES = {
    # ICD I-2 "cnsa2"
    ("cnsa2", False): {"tiers": (("SecP384r1MLKEM1024",),), "pq_sig": "mldsa87",
                       "classical_sig": None},
    ("cnsa2", True): {"tiers": (("SecP384r1MLKEM1024",), ("secp384r1",)), "pq_sig": "mldsa87",
                      "classical_sig": "ecdsa_secp384r1_sha384"},
    # ICD I-2 "web-compatible" (PQ slot: we load ML-DSA-44, F9's recommendation;
    # classical slot: ECDSA P-256, what browsers and Cloudflare verify today)
    ("web-compatible", False): {"tiers": (("X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768"),),
                                "pq_sig": "mldsa44", "classical_sig": "ecdsa_secp256r1_sha256"},
    ("web-compatible", True): {"tiers": (("X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768"),
                                         ("x25519", "secp256r1", "secp384r1")),
                               "pq_sig": "mldsa44", "classical_sig": "ecdsa_secp256r1_sha256"},
    # ICD I-1 v0 compatibility: profile=hybrid|pqc-only -> cnsa2-v0compat
    # (cnsa2 + allow_pure_pq), v0's flat group list kept exactly.
    ("cnsa2-v0compat", False): {"tiers": (("SecP384r1MLKEM1024", "MLKEM1024"),), "pq_sig": "mldsa87",
                                "classical_sig": None},
    ("cnsa2-v0compat", True): {"tiers": (("SecP384r1MLKEM1024", "MLKEM1024", "secp384r1"),),
                               "pq_sig": "mldsa87", "classical_sig": "ecdsa_secp384r1_sha384"},
}

# --- peers' default offers -------------------------------------------------
# OpenSSL 3.5 DEFAULT (F4/F5): observed on 3.5.10 as s_server's "Supported groups" for a
# default s_client (results/s2/README.md); key shares X25519MLKEM768 + X25519 (F5).
OPENSSL_DEFAULT = {"offer": ("X25519MLKEM768", "x25519", "secp256r1", "x448", "secp384r1", "secp521r1",
                             "ffdhe2048", "ffdhe3072"),
                   "keyshares": ("X25519MLKEM768", "x25519"), "sigalgs_pq": True}
# Browsers: what Chrome/Chromium and Firefox are documented to offer by default
# (X25519MLKEM768 first with an X25519 share). Assumed, not read from the
# browser; the sidecar's tls_accepted is the observation that counts.
CHROMIUM_DEFAULT = {"offer": ("X25519MLKEM768", "x25519", "secp256r1", "secp384r1"),
                    "keyshares": ("X25519MLKEM768", "x25519"), "sigalgs_pq": False}
FIREFOX_DEFAULT = {"offer": ("X25519MLKEM768", "x25519", "secp256r1", "secp384r1", "secp521r1",
                             "ffdhe2048", "ffdhe3072"),
                   "keyshares": ("X25519MLKEM768", "x25519"), "sigalgs_pq": False}
# Open Quantum Safe curl image (OpenSSL 3.4.0 + oqsprovider 0.9.0): its openssl.cnf
# DEFAULT_GROUPS, one key share (the first group). OQS names, upper-cased where they are ours.
OQS_DEFAULT = {"offer": ("x25519", "x448", "MLKEM512", "p256_mlkem512", "MLKEM768", "p384_mlkem768", "MLKEM1024",
                         "p521_mlkem1024"), "keyshares": ("x25519",), "sigalgs_pq": True}
# OpenSSL 3.5 s_server DEFAULT tiers, as a peer SERVER (outbound cases):
# "?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?ffdhe2048:?ffdhe3072" (F4).
OPENSSL_DEFAULT_SERVER_TIERS = (("X25519MLKEM768",), ("x25519", "secp256r1"), ("x448", "secp384r1", "secp521r1"),
                                ("ffdhe2048", "ffdhe3072"))


def single(group: str, sigalgs_pq: bool = True) -> dict:
    return {"offer": (group,), "keyshares": (group,), "sigalgs_pq": sigalgs_pq}


def select_group(server_tiers, offer, keyshares):
    """OpenSSL 3.5 TLS 1.3 server group choice (see module doc). None = no common group."""
    for tier in server_tiers:
        shared = [g for g in tier if g in offer]
        if not shared:
            continue
        for ks in keyshares:
            if ks in shared:
                return ks
        return shared[0]
    return None


def inbound(profile: str, fallback: bool, peer: dict) -> dict:
    """Peer = client, sidecar = server."""
    p = PROFILES[(profile, fallback)]
    g = select_group(p["tiers"], peer["offer"], peer["keyshares"])
    sig = p["pq_sig"] if peer.get("sigalgs_pq") else p["classical_sig"]
    if g is None:
        return {"outcome": "refused", "group": None, "sigalg": None, "why": "no common group"}
    if sig is None:
        return {"outcome": "refused", "group": None, "sigalg": None, "why": "no common identity (sigalg)"}
    return {"outcome": "connected", "group": g, "sigalg": sig}


def outbound(profile: str, fallback: bool, server_tiers, server_sig: str) -> dict:
    """Sidecar = client, peer = server with SERVER_TIERS presenting SERVER_SIG."""
    p = PROFILES[(profile, fallback)]
    offer = tuple(g for t in p["tiers"] for g in t)
    g = select_group(server_tiers, offer, offer[:1])
    allowed = {p["pq_sig"]}
    if fallback or profile.startswith("web"):
        allowed |= {p["classical_sig"]} if p["classical_sig"] else set()
    if profile.startswith("web"):  # I-2: web-compatible accepts ECDSA P-256/384 and RSA-PSS from servers
        allowed |= {"mldsa87", "mldsa65", "mldsa44", "ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384",
                    "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512"}
    if g is None:
        return {"outcome": "refused", "group": None, "sigalg": None, "why": "no common group"}
    if server_sig not in allowed:
        return {"outcome": "refused", "group": None, "sigalg": None, "why": "server sigalg not in profile"}
    return {"outcome": "connected", "group": g, "sigalg": server_sig}


def kex_class(group: str | None) -> str | None:
    if group is None:
        return None
    return "pqc-hybrid" if group in PQ_HYBRID else "pqc" if group in PURE_PQ else "classical"


# Cloudflare Automatic Key Exchange (F8): probes each offer exactly one group,
# "post-quantum hybrids (X25519MLKEM768) first, falling back to the fastest
# classical algorithm accepted by the origin (X25519, P-256, P-384, or P-521)".
CF_PROBES = ("X25519MLKEM768", "x25519", "secp256r1", "secp384r1", "secp521r1")
# Cloudflare edges present classical certs to origins today (F9: ML-DSA only
# for AOP client certs); the probe offers classical sigalgs only. ASSUMED.
CF_SIGALGS = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512"


def cf_ake(accepted: dict) -> str | None:
    """The group Cloudflare's AKE would settle on, given {probe group: connected?}."""
    for g in CF_PROBES:
        if accepted.get(g):
            return g
    return None


if __name__ == "__main__":  # self-check of the model against hand-worked ICD cases
    D = OPENSSL_DEFAULT
    assert inbound("cnsa2", False, D)["outcome"] == "refused"          # OpenSSL default lacks SecP384r1MLKEM1024
    assert inbound("cnsa2", True, D)["group"] == "secp384r1"           # lands classical (v0 proof a')
    assert inbound("web-compatible", False, D)["group"] == "X25519MLKEM768"
    assert inbound("web-compatible", True, CHROMIUM_DEFAULT)["group"] == "X25519MLKEM768"  # F5/F8
    assert inbound("web-compatible", True, CHROMIUM_DEFAULT)["sigalg"] == "ecdsa_secp256r1_sha256"
    assert inbound("cnsa2", True, CHROMIUM_DEFAULT)["group"] == "secp384r1"
    assert inbound("cnsa2", False, CHROMIUM_DEFAULT)["outcome"] == "refused"
    assert inbound("cnsa2-v0compat", False, single("MLKEM1024"))["group"] == "MLKEM1024"
    assert inbound("cnsa2", False, single("MLKEM1024"))["outcome"] == "refused"   # I-2 rule 1
    # flat v0 tier: a classical key share wins inside the tier; v1 tiers: the hybrid wins
    both = {"offer": ("secp384r1", "SecP384r1MLKEM1024"), "keyshares": ("secp384r1",), "sigalgs_pq": True}
    assert inbound("cnsa2-v0compat", True, both)["group"] == "secp384r1"
    assert inbound("cnsa2", True, both)["group"] == "SecP384r1MLKEM1024"
    assert outbound("cnsa2", True, OPENSSL_DEFAULT_SERVER_TIERS, "mldsa87")["group"] == "secp384r1"
    assert outbound("web-compatible", False, OPENSSL_DEFAULT_SERVER_TIERS, "ecdsa_secp256r1_sha256")["group"] == "X25519MLKEM768"
    assert outbound("cnsa2", False, (("x25519",),), "mldsa87")["outcome"] == "refused"
    assert cf_ake({"X25519MLKEM768": False, "x25519": True, "secp384r1": True}) == "x25519"
    print("expect.py self-check: ok")
