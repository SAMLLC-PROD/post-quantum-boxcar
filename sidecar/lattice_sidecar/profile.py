"""Named crypto profiles and crypto agility (ICD I-2). Owner: S1.

Profiles are DATA: the built-ins live in profiles/builtin.toml (cnsa2,
web-compatible, and the internal cnsa2-v0compat a v0 file maps to), and an
operator adds custom ones as [profile.<name>] tables (config.py parses them,
custom() here turns them into a Profile). A listener picks one profile plus
classical_fallback; effective() turns that into the exact lists one listener
negotiates (a Crypto), and tlsctx.build() puts those lists into OpenSSL.

The sidecar keeps its own algorithm table and reads nothing from
validators/crypto.py at run time (I-2 rule 4). tests/test_profiles_crypto_agree.py
checks the two still agree when the monorepo copy is present.

Downgrade defence (the packet's named risk): every name is matched against the
RUNNING OpenSSL as one plain name (no `?` `*` `/` `-` `:` or DEFAULT), lists are
never empty, and an unknown name is a startup refusal (ProfileError, exit 3 in
I-6), never dropped. tlsctx also re-checks the negotiated group on every
handshake.

Printable: every name this module returns is a built-in profile name,
`custom[i]`, or an algorithm name OpenSSL accepted (I-4 printable exceptions).
A custom profile's own name is never printed.
"""
from __future__ import annotations

import os
import re
import ssl
import tomllib
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace

from .errors import SafeError


class ProfileError(SafeError, RuntimeError):
    """Environment cannot run this profile (OpenSSL floor, an algorithm the
    running OpenSSL lacks, LATTICE_KEM_MODE). Code-owned text only. I-6 exit 3."""


TABLE = Path(__file__).resolve().parent / "profiles" / "builtin.toml"
BUILTINS = ("cnsa2", "web-compatible")   # selectable by name (crypto_profile)
V0COMPAT = "cnsa2-v0compat"              # internal: what a v0 file maps to (I-1)
OPENSSL_FLOOR = (3, 5, 10)               # I-2 rule 5, I-11
ANY = "*"                                # in sigalgs_cert / slot lists: not restricted (v0 behaviour)
_PLAIN = re.compile(r"^[A-Za-z0-9_]{1,64}$")  # one name, no OpenSSL list syntax


# ------------------------------------------------------------------ OpenSSL

def openssl_version(info: tuple | None = None) -> tuple[int, int, int]:
    """(major, minor, patch) of the linked OpenSSL. From 3.0 on the patch is in
    the 4th field of ssl.OPENSSL_VERSION_INFO (3.5.10 is (3, 5, 0, 10, 0));
    a 3-field tuple (a test override) is read as (major, minor, patch)."""
    v = tuple(ssl.OPENSSL_VERSION_INFO if info is None else info)
    if v[0] >= 3 and len(v) >= 4 and v[2] == 0:
        return v[0], v[1], v[3]
    return v[0], v[1], v[2]


def check_openssl() -> None:
    """The environment floor (I-2 rule 5): OpenSSL >= 3.5.10 and a Python with
    ssl.SSLContext.set_groups. ProfileError = I-6 exit 3."""
    have = openssl_version()
    if have < OPENSSL_FLOOR:
        raise ProfileError(f"OpenSSL >= {'.'.join(map(str, OPENSSL_FLOOR))} required, have "
                           f"{'.'.join(map(str, have))}")
    if not hasattr(ssl.SSLContext, "set_groups"):
        raise ProfileError("Python >= 3.15 required (ssl.SSLContext.set_groups / SSLObject.group)")


@lru_cache(maxsize=1)
def _known_groups() -> dict[str, str]:
    """lower-case name -> OpenSSL's canonical TLS group name (aliases excluded)."""
    return {g.lower(): g for g in ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).get_groups()}


def canonical_group(name: str) -> str | None:
    if not isinstance(name, str) or not _PLAIN.match(name):
        return None
    return _known_groups().get(name.lower())


def canonical_sigalg(name: str) -> str | None:
    """OpenSSL's name for one TLS signature algorithm, or None. The running
    OpenSSL decides: the name must be accepted ALONE by SSL_CTX_set1_sigalgs_list."""
    if not isinstance(name, str) or not _PLAIN.match(name):
        return None
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).set_server_sigalgs(name)
    except ssl.SSLError:
        return None
    known = {s.lower(): s for s in (*ssl.get_sigalgs(), "mldsa44", "mldsa65", "mldsa87")}
    return known.get(name.lower(), name.lower())


def canonical_ciphersuite(name: str) -> str | None:
    """A TLS 1.3 suite the running OpenSSL enables when given exactly this name
    (OpenSSL silently skips unknown suite names, so the result is read back)."""
    if not isinstance(name, str) or not _PLAIN.match(name):
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        ctx.set_ciphersuites(name)
    except ssl.SSLError:
        return None
    got = [c["name"] for c in ctx.get_ciphers() if c.get("protocol") == "TLSv1.3"]
    return name if got == [name] else None


def group_kind(g: str) -> str:
    """'hybrid' (RFC 10024 PQ/T), 'pure-pq' (MLKEM*, a draft, F3) or 'classical'."""
    u = g.upper()
    if u.startswith("MLKEM"):
        return "pure-pq"
    return "hybrid" if "MLKEM" in u else "classical"


def kex_class(group: str | None) -> str:
    """The `kex` value of tls_accepted / tls_connected (I-5)."""
    if not group:
        return "classical"
    return {"hybrid": "pqc-hybrid", "pure-pq": "pqc", "classical": "classical"}[group_kind(group)]


def mlkem_of(group: str) -> str | None:
    m = re.search(r"MLKEM(\d+)", group, re.IGNORECASE)
    return f"ML-KEM-{m.group(1)}" if m else None


# ----------------------------------------------------------- LATTICE_KEM_MODE

def kem_mode(env=None) -> str | None:
    """LATTICE_KEM_MODE (the network-wide variable, I-2 rule 4): None when unset
    (no effect), else 768 | dual | 1024. Read here, not from validators/crypto.py."""
    env = os.environ if env is None else env
    raw = env.get("LATTICE_KEM_MODE")
    if raw is None or not raw.strip():
        return None
    mode = raw.strip().lower()
    if mode not in ("768", "dual", "1024"):
        raise ProfileError("LATTICE_KEM_MODE: invalid (expected 768|dual|1024)")  # never echo the value
    return mode


# -------------------------------------------------------------------- tables

@dataclass(frozen=True)
class Profile:
    """One crypto profile: a built-in from builtin.toml, or a custom one."""
    name: str                       # printable: built-in name or custom[i]
    base: str                       # the built-in it derives from (itself for a built-in)
    profile_version: int | None     # None for a custom profile
    groups: tuple
    fallback_groups: tuple
    fallback_tier: bool             # fallback groups in a second OpenSSL preference tier
    sigalgs: tuple
    fallback_sigalgs: tuple
    fallback_sigalgs_need_classical_cert: bool
    sigalgs_cert: tuple             # (ANY,) = not restricted
    fallback_sigalgs_cert: tuple
    ciphersuites: tuple
    pq_slot: tuple                  # (ANY,) = not checked
    classical_slot: tuple
    rsa_min_bits: int
    classical_slot_needs_fallback: bool
    inbound_requires: str           # "pq" | "classical"
    trust_system: bool
    allow_pure_pq: bool
    kem_mode_768_refuses: bool
    inbound_pq_cert_opt_in: bool = False   # ICR-1-S2 ruling: pq slot inbound only with web_pq_cert = true
    internal: bool = False
    custom: bool = False


_LIST_KEYS = ("groups", "fallback_groups", "sigalgs", "fallback_sigalgs", "sigalgs_cert", "fallback_sigalgs_cert",
              "ciphersuites", "pq_slot", "classical_slot")


@lru_cache(maxsize=1)
def _table() -> dict[str, Profile]:
    data = tomllib.loads(TABLE.read_text())
    out = {}
    for name, d in data.items():
        out[name] = Profile(name=name, base=name, profile_version=d["profile_version"],
                            **{k: tuple(d[k]) for k in _LIST_KEYS}, rsa_min_bits=d.get("rsa_min_bits", 2048),
                            **{k: d[k] for k in ("fallback_tier", "fallback_sigalgs_need_classical_cert",
                                                 "classical_slot_needs_fallback",
                                                 "inbound_requires", "trust_system", "allow_pure_pq",
                                                 "kem_mode_768_refuses", "inbound_pq_cert_opt_in",
                                                 "internal")})
    return out


def builtin(name: str) -> Profile:
    return _table()[name]


def builtin_table() -> dict[str, Profile]:
    return dict(_table())


# Built-in profile name -> profile_version, for RELEASE-MANIFEST.json (ICD I-10,
# ICR-2-S6 item 2). The selectable built-ins only (cnsa2-v0compat is internal).
PROFILE_VERSIONS: dict[str, int] = {n: _table()[n].profile_version for n in BUILTINS}


# Key algorithm (identity slot name, der.key_type) -> the TLS 1.3 handshake
# sigalg(s) that key signs with. A custom profile's slots allow exactly the
# key algorithms its sigalgs can use.
KEY_SIGALGS = {
    "ML-DSA-87": ("mldsa87",), "ML-DSA-65": ("mldsa65",), "ML-DSA-44": ("mldsa44",),
    "EC-P256": ("ecdsa_secp256r1_sha256",), "EC-P384": ("ecdsa_secp384r1_sha384",),
    "EC-P521": ("ecdsa_secp521r1_sha512",),
    "RSA": ("rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512"),
    "Ed25519": ("ed25519",), "Ed448": ("ed448",),
}
PQ_KEYS = ("ML-DSA-87", "ML-DSA-65", "ML-DSA-44")


class ProfileSpecError(SafeError, ValueError):
    """A custom profile is malformed (a config error, exit 2). The message is
    relative to the profile table; config.py prefixes the field label."""

    def __init__(self, key: str, index: int | None, msg: str):
        super().__init__(msg)
        self.key, self.index, self.msg = key, index, msg


def _check_names(kind: str, names, canon, *, allow_any: bool = False) -> tuple:
    """Canonical names, or ProfileSpecError (list syntax) / ProfileError (unknown
    to this OpenSSL). Never echoes a name: an unknown one is a config value."""
    out = []
    for i, n in enumerate(names):
        if allow_any and n == ANY:
            out.append(ANY)
            continue
        if not isinstance(n, str) or not _PLAIN.match(n) or n.upper() == "DEFAULT":
            raise ProfileSpecError(kind, i, "not one plain algorithm name (OpenSSL list syntax "
                                            "? * / - : and DEFAULT are refused)")
        c = canon(n)
        if c is None:
            raise ProfileError(f"{kind}[{i}]: not a {kind[:-1] if kind != 'ciphersuites' else 'TLS 1.3 suite'} "
                               f"name this OpenSSL ({ssl.OPENSSL_VERSION.split()[1]}) supports")
        if c in out:
            raise ProfileSpecError(kind, i, "listed twice")
        out.append(c)
    return tuple(out)


def validate(p: Profile) -> Profile:
    """Check every algorithm name of P against the running OpenSSL and return
    P with canonical names. ProfileError (exit 3) for an unknown name,
    ProfileSpecError for a rule a custom profile breaks (I-2 rule 1, 2)."""
    q = replace(p,
                groups=_check_names("groups", p.groups, canonical_group),
                fallback_groups=_check_names("fallback_groups", p.fallback_groups, canonical_group),
                sigalgs=_check_names("sigalgs", p.sigalgs, canonical_sigalg),
                fallback_sigalgs=_check_names("fallback_sigalgs", p.fallback_sigalgs, canonical_sigalg),
                sigalgs_cert=_check_names("sigalgs_cert", p.sigalgs_cert, canonical_sigalg, allow_any=True),
                fallback_sigalgs_cert=_check_names("fallback_sigalgs_cert", p.fallback_sigalgs_cert, canonical_sigalg),
                ciphersuites=_check_names("ciphersuites", p.ciphersuites, canonical_ciphersuite))
    for key in ("groups", "sigalgs", "ciphersuites"):
        if not getattr(q, key):
            raise ProfileSpecError(key, None, "is empty (an empty list would let OpenSSL defaults in)")
    if group_kind(q.groups[0]) != "hybrid":
        raise ProfileSpecError("groups", 0, "must be an RFC 10024 hybrid group: hybrid first, always (I-2 rule 1)")
    for i, g in enumerate(q.groups):
        k = group_kind(g)
        if k == "pure-pq" and not q.allow_pure_pq:
            raise ProfileSpecError("groups", i, "pure ML-KEM needs allow_pure_pq = true (I-2 rule 1)")
        if k == "classical":
            raise ProfileSpecError("groups", i, "classical groups come only from classical_fallback (I-1)")
    if any(group_kind(g) != "classical" for g in q.fallback_groups):
        raise ProfileSpecError("fallback_groups", None, "must be classical groups")
    return q


def custom(index: int, spec: dict) -> Profile:
    """A [profile.<name>] table (already type-checked by config.py) -> Profile
    named custom[INDEX]. Lists not given are the base's. The slots allow exactly
    the key algorithms the profile's handshake sigalgs can sign with."""
    base_name = spec["base"]
    if base_name not in BUILTINS:
        raise ProfileSpecError("base", None, f"must be one of {'|'.join(BUILTINS)}")
    base = builtin(base_name)
    sigalgs = tuple(spec.get("sigalgs", base.sigalgs))
    groups = tuple(spec.get("groups", base.groups))
    p = replace(base, name=f"custom[{index}]", base=base_name, profile_version=None, groups=groups,
                sigalgs=sigalgs, ciphersuites=tuple(spec.get("ciphersuites", base.ciphersuites)),
                allow_pure_pq=bool(spec.get("allow_pure_pq", False)), internal=False, custom=True)
    p = validate(p)
    if "sigalgs" in spec:
        # Slots follow the swapped sigalgs; fallback sigalgs only add the classical key of the base.
        signable = set(p.sigalgs) | set(p.fallback_sigalgs)
        ok = tuple(k for k, s in KEY_SIGALGS.items() if signable & set(s))
        p = replace(p, pq_slot=tuple(k for k in ok if k in PQ_KEYS),
                    classical_slot=tuple(k for k in ok if k not in PQ_KEYS))
        # A swapped list is the chain list too, unless the base leaves the chain unrestricted.
        if ANY not in p.sigalgs_cert:
            p = replace(p, sigalgs_cert=tuple(dict.fromkeys(p.sigalgs_cert + p.sigalgs)))
    return p


# ------------------------------------------------------------ per listener

@dataclass(frozen=True)
class Crypto:
    """Exactly what one listener negotiates. Immutable: a reload (S5) builds a
    new one and a new context; nothing here changes under a live connection."""
    profile: Profile
    fallback: bool
    groups: tuple                   # every group the listener accepts, preference order
    group_tiers: tuple              # the same groups as OpenSSL preference tiers (see openssl_groups)
    sigalgs: tuple
    sigalgs_cert: tuple | None      # None = chain signatures not restricted (v0 compat)
    ciphersuites: tuple
    pq_slot: tuple | None           # None = not checked
    classical_slot: tuple | None

    @property
    def name(self) -> str:
        return self.profile.name

    def openssl_groups(self) -> str:
        """The string for SSL_CTX_set1_groups_list: validated names joined by
        ':' within a tier and '/' between tiers. Nothing else."""
        return "/".join(":".join(t) for t in self.group_tiers)


def effective(p: Profile, *, fallback: bool, mode: str, classical_identity: bool, env=None) -> Crypto:
    """The lists one listener uses (I-2 table + rules). Raises ProfileError if
    LATTICE_KEM_MODE=768 refuses a cnsa2* profile (I-2 rule 4)."""
    p = validate(p)
    if p.kem_mode_768_refuses and kem_mode(env) == "768":
        raise ProfileError(f"profile {p.name} needs ML-KEM-1024; LATTICE_KEM_MODE=768 refuses it")
    groups = p.groups + (p.fallback_groups if fallback else ())
    if fallback and p.fallback_tier and p.fallback_groups:
        tiers = (p.groups, p.fallback_groups)
    else:
        tiers = (groups,)
    add_sig = fallback and (not p.fallback_sigalgs_need_classical_cert or classical_identity or mode == "outbound")
    sigalgs = tuple(dict.fromkeys(p.sigalgs + (p.fallback_sigalgs if add_sig else ())))
    if ANY in p.sigalgs_cert:
        chain = None
    else:
        chain = tuple(dict.fromkeys(p.sigalgs_cert + (p.fallback_sigalgs_cert if fallback else ())))
    classical = () if (p.classical_slot_needs_fallback and not fallback) else p.classical_slot
    return Crypto(profile=p, fallback=fallback, groups=groups, group_tiers=tiers, sigalgs=sigalgs, sigalgs_cert=chain,
                  ciphersuites=p.ciphersuites,
                  pq_slot=None if ANY in p.pq_slot else p.pq_slot,
                  classical_slot=None if ANY in classical else classical)


class ProfileName(str):
    """A listener's printable profile name that also carries its Crypto.

    Listener.profile is one of these: it compares and prints as the name
    (v0 `hybrid` / `pqc-only` for a v0 file, else `cnsa2`, `web-compatible`,
    `custom[i]`), and v0-era callers such as `profile.groups(lst.profile)` in
    proxy.py (S5) get the listener's real list through it."""
    crypto: Crypto


def named(text: str, crypto: Crypto) -> ProfileName:
    n = ProfileName(text)
    n.crypto = crypto
    return n


def describe(listener) -> dict:
    """I-2 rule 8: printable values only: the profile (built-in name or
    custom[i]), profile_version, groups, sigalgs, chain sigalgs, ciphersuites,
    fallback, and the slot algorithms the profile allows. `kem` (the ML-KEM set
    of the preferred group) stays for v0 readers of /about."""
    c: Crypto = listener.crypto
    return {
        "profile": c.name,
        "profile_version": c.profile.profile_version,
        "tls": "TLS 1.3 only",
        "kem": mlkem_of(c.groups[0]),
        "groups": list(c.groups),
        "sigalgs": list(c.sigalgs),
        "sigalgs_cert": "any" if c.sigalgs_cert is None else list(c.sigalgs_cert),
        "ciphersuites": list(c.ciphersuites),
        "classical_fallback": c.fallback,
        "allow_pure_pq": c.profile.allow_pure_pq,
        "slots": {"pq": "any" if c.pq_slot is None else list(c.pq_slot),
                  "classical": "any" if c.classical_slot is None else list(c.classical_slot)},
    }


def state_profiles(listeners) -> list[str]:
    """The `profiles` value of the shared state / `starting` event (I-5): each
    effective profile once, in listener order (built-in names or custom[i])."""
    return list(dict.fromkeys(l.crypto.name for l in listeners))


# ------------------------------------------------- v0-era callers (transitional)
# proxy.py and __main__.py (S5) and admin.py (S0) still call these v0 names.
# They hold no algorithm list of their own: everything comes from the table.
# S5 / S0 drop them at rebase (S1 notes, "after the merges").

HYBRID_GROUP = builtin("cnsa2").groups[0]
PQC_GROUPS = frozenset(g for p in _table().values() for g in p.groups if group_kind(g) != "classical")
PROFILES = ("hybrid", "pqc-only")  # the v0 `profile` key's values


def _v0(name: str) -> Crypto:
    if name not in PROFILES:
        raise ProfileError(f"profile must be one of {'|'.join(PROFILES)}")
    return effective(builtin(V0COMPAT), fallback=name == "hybrid", mode="inbound", classical_identity=False)


def groups(profile) -> list[str]:
    c = getattr(profile, "crypto", None) or _v0(profile)
    return list(c.groups)


def sigalgs(profile) -> list[str]:
    c = getattr(profile, "crypto", None) or _v0(profile)
    return list(c.sigalgs)


def kem() -> str:
    """v0 called this before loading the config. v1 refuses per listener
    (effective()); here only the variable's syntax is checked."""
    kem_mode()
    return "ML-KEM-1024"


# `prof.lcrypto.KEM_1024` (__main__ --version) and `prof.lcrypto.kem_mode()`
# (admin /about, only when LATTICE_KEM_MODE is set): no import of crypto.py.
lcrypto = SimpleNamespace(KEM_1024="ML-KEM-1024", kem_mode=lambda: kem_mode() or "dual")
