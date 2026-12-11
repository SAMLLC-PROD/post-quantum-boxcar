"""OpenSSL contexts for a listener, from its resolved crypto profile (ICD I-2, I-3).

    build(listener, generation) -> ssl.SSLContext      the fixed signature S5 calls

build() is pure apart from reading the files the listener names; it raises
ConfigError (field names only) or ProfileError, and it is safe to call while
connections are live: every call returns a NEW context, nothing is shared.

What goes into OpenSSL: TLS 1.3 only, no tickets, and the listener's exact
group / sigalg / ciphersuite lists, joined from validated names only (never
empty, so no OpenSSL default can leak in). The only list syntax is the '/'
that profile.Crypto.openssl_groups() puts between the PQ tier and the
classical fallback tier, so a peer that offers a hybrid always gets one.

What OpenSSL cannot do, enforced here per handshake (ProfileContext):
  * Chain signature algorithms (I-2 rule 7). OpenSSL 3.5 has no setting for
    the signature_algorithms_cert extension and never sends it (s_client has no
    option; a -trace of its ClientHello shows no extension 50; results/s1/), and
    it does not judge the signatures inside a peer's chain. So once the chain
    has verified, the signature on each certificate below the trust anchor is
    matched against the profile's chain list. A miss fails the handshake
    (ProfileViolation) before any byte is relayed.
  * The negotiated group, suite and version are re-checked against the
    listener's lists (defence in depth against the silent-downgrade risk).
"""
from __future__ import annotations

import re
import ssl

from . import der
from . import profile as prof
from .config import ConfigError, Listener
from .errors import os_reason

_PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----")


class ProfileViolation(ssl.SSLError):
    """A completed handshake that the listener's profile does not allow. Prints
    as `ProfileViolation: [SIDECAR: <REASON>]` through errors.safe_reason."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.library = "SIDECAR"
        self.reason = reason


def _check_session(obj: ssl.SSLObject, crypto: prof.Crypto) -> None:
    if obj.version() != "TLSv1.3":
        raise ProfileViolation("VERSION_NOT_TLS13")
    if obj.group() not in crypto.groups:
        raise ProfileViolation("GROUP_NOT_IN_PROFILE")
    if (obj.cipher() or ("",))[0] not in crypto.ciphersuites:
        raise ProfileViolation("CIPHERSUITE_NOT_IN_PROFILE")
    if crypto.sigalgs_cert is not None:
        chain = obj.get_verified_chain() or []
        try:
            algs = der.chain_sigalgs([bytes(c) for c in chain])
        except (ValueError, IndexError):
            raise ProfileViolation("CHAIN_NOT_PARSEABLE") from None
        if any(a not in crypto.sigalgs_cert for a in algs):
            raise ProfileViolation("CHAIN_SIGALG_NOT_IN_PROFILE")


class CheckedSSLObject(ssl.SSLObject):
    """The SSLObject asyncio drives (via SSLContext.wrap_bio). Once OpenSSL
    reports the handshake complete (peer chain verified), the profile check
    runs; a violation raises from do_handshake, so the handshake fails."""

    def do_handshake(self):
        super().do_handshake()
        _check_session(self, self.context.sidecar_crypto)


class ProfileContext(ssl.SSLContext):
    """An SSLContext that knows its listener's Crypto and generation."""
    sslobject_class = CheckedSSLObject
    sidecar_crypto: prof.Crypto
    sidecar_generation: int


def _no_password() -> bytes:
    raise ConfigError("encrypted private keys are not supported: mount an unencrypted key file")


def _load(lst: Listener, fields: tuple, fn, *args, sub: str = "", slot: str | None = None, **kw) -> None:
    """Run a cert/key/CA load; on failure name the listener index, the slot and
    FIELDS only. OSError's str() embeds the path, and a 'path' that came from a
    misplaced secret is the secret, so the value never goes into the message."""
    where = lst.where(*fields) + sub
    try:
        fn(*args, **kw)
    except ConfigError as e:
        raise ConfigError(f"{where}: {e}") from None
    except ssl.SSLError as e:
        reason = e.reason or "load failed"
        if reason == "KEY_VALUES_MISMATCH":
            raise ConfigError(f"{where}: the key does not match the certificate ({slot} identity slot)") from None
        raise ConfigError(f"{where}: cannot load ({e.library or 'SSL'}: {reason})") from None
    except OSError as e:
        raise ConfigError(f"{where}: cannot load ({os_reason(e)})") from None


def _first_cert_der(lst: Listener, field_: str, path: str, slot: str) -> bytes:
    where = f"{lst.where(field_)} ({slot} slot)"
    try:
        text = open(path, "rb").read().decode("ascii", "replace")
    except OSError as e:
        raise ConfigError(f"{where}: cannot read ({os_reason(e)})") from None
    m = _PEM_CERT.search(text)
    if not m:
        raise ConfigError(f"{where}: no PEM certificate in the file")
    import base64
    import binascii
    try:
        return base64.b64decode("".join(m.group(1).split()), validate=True)
    except (binascii.Error, ValueError):
        raise ConfigError(f"{where}: not a PEM certificate") from None


def check_slot(lst: Listener, slot: str) -> str:
    """The I-3 slot-algorithm check: the cert's key algorithm must be one the
    listener's profile allows in SLOT ("pq" | "classical"). Returns the
    algorithm (a code-owned name, printable)."""
    c = lst.crypto
    field_ = "cert" if slot == "pq" else "classical_cert"
    allowed = c.pq_slot if slot == "pq" else c.classical_slot
    cert = _first_cert_der(lst, field_, lst.cert if slot == "pq" else lst.classical_cert, slot)
    try:
        alg, bits = der.key_type(cert)
    except (ValueError, IndexError):
        raise ConfigError(f"{lst.where(field_)} ({slot} slot): not a parseable X.509 certificate") from None
    if allowed is None:
        return alg
    if alg not in allowed:
        raise ConfigError(f"{lst.where(field_)} ({slot} slot): key algorithm {alg} is not allowed under profile "
                          f"{c.name} (allowed: {', '.join(allowed)})")
    if alg == "RSA" and bits < c.profile.rsa_min_bits:
        raise ConfigError(f"{lst.where(field_)} ({slot} slot): RSA key of {bits} bits; profile {c.name} needs "
                          f">= {c.profile.rsa_min_bits}")
    return alg


def _trust_system(ctx: ssl.SSLContext, lst: Listener) -> None:
    """trust = "system": the image's CA bundle (web-compatible outbound only,
    I-3). The default verify paths honour SSL_CERT_FILE / SSL_CERT_DIR. The
    bundle must parse to at least one CA: an empty or missing bundle would
    otherwise fail every handshake far from its cause."""
    paths = ssl.get_default_verify_paths()
    where = lst.where("trust") + ' ("system")'
    try:
        if paths.cafile:
            ctx.load_verify_locations(cafile=paths.cafile)
        elif paths.capath:
            ctx.load_verify_locations(capath=paths.capath)
    except ssl.SSLError as e:
        raise ConfigError(f"{where}: cannot load the system CA bundle ({e.library or 'SSL'}: "
                          f"{e.reason or 'error'})") from None
    except OSError as e:
        raise ConfigError(f"{where}: cannot load the system CA bundle ({os_reason(e)})") from None
    if ctx.cert_store_stats().get("x509_ca", 0) < 1:
        raise ConfigError(f"{where}: the system CA bundle holds no CA certificate")


def _base(purpose: int, lst: Listener, generation: int) -> ProfileContext:
    c: prof.Crypto = lst.crypto
    for what, names in (("groups", c.groups), ("sigalgs", c.sigalgs), ("ciphersuites", c.ciphersuites)):
        if not names:  # validated in profile.py too; an empty list must never reach OpenSSL
            raise prof.ProfileError(f"{lst.label}: profile {c.name} has no {what}")
    ctx = ProfileContext(purpose)
    ctx.sidecar_crypto = c
    ctx.sidecar_generation = generation
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    try:
        ctx.set_ciphersuites(":".join(c.ciphersuites))
        ctx.set_groups(c.openssl_groups())
        sig = ":".join(c.sigalgs)
        # set_server_sigalgs = what we accept/use for the server's CertificateVerify,
        # set_client_sigalgs = what is accepted/used for client-certificate auth.
        ctx.set_server_sigalgs(sig)
        ctx.set_client_sigalgs(sig)
    except ssl.SSLError as e:
        raise prof.ProfileError(f"{lst.label}: this OpenSSL refuses profile {c.name} "
                                f"({e.library or 'SSL'}: {e.reason or 'error'})") from None
    ctx.options |= ssl.OP_NO_TICKET  # no resumption: every connection re-proves identity and pins
    if lst.trust_system:
        _trust_system(ctx, lst)
    for i, ca in enumerate(lst.trust):
        _load(lst, ("trust",), ctx.load_verify_locations, cafile=ca, sub=f" [{i}]")
    return ctx


def _identities(ctx: ssl.SSLContext, lst: Listener) -> None:
    """Load the pq and classical slots. The slot-algorithm check (v1 profiles)
    runs before OpenSSL loads the pair, so a wrong algorithm is reported as the
    profile's rule; the v0-compat path has no slot lists and keeps v0's load
    errors word for word."""
    c = lst.crypto
    if lst.cert:
        if c.pq_slot is not None:
            check_slot(lst, "pq")
        _load(lst, ("cert", "key"), ctx.load_cert_chain, lst.cert, lst.key, password=_no_password, slot="pq")
    if lst.classical_cert:
        # Second cert slot: OpenSSL picks it only for peers that do not offer the pq sigalg.
        if c.classical_slot is not None:
            check_slot(lst, "classical")
        _load(lst, ("classical_cert", "classical_key"), ctx.load_cert_chain, lst.classical_cert,
              lst.classical_key, password=_no_password, slot="classical")


def build(listener: Listener, generation: int) -> ssl.SSLContext:
    """The context for LISTENER's direction (inbound = server, outbound =
    client), generation GENERATION (S5's reload counter, kept on the context)."""
    lst = listener
    if lst.crypto is None:
        raise prof.ProfileError(f"{lst.label}: no crypto profile resolved")
    if lst.mode == "inbound":
        ctx = _base(ssl.PROTOCOL_TLS_SERVER, lst, generation)
        ctx.num_tickets = 0
        _identities(ctx, lst)
        ctx.verify_mode = ssl.CERT_REQUIRED if lst.require_peer_cert else ssl.CERT_NONE
        return ctx
    ctx = _base(ssl.PROTOCOL_TLS_CLIENT, lst, generation)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True  # always, and always with trust = "system" (FC10)
    _identities(ctx, lst)
    return ctx


def server_context(lst: Listener) -> ssl.SSLContext:
    """v0 entry point (proxy.py / __main__.py until S5 rebases on build())."""
    return build(lst, 1)


def client_context(lst: Listener) -> ssl.SSLContext:
    """v0 entry point (proxy.py / __main__.py until S5 rebases on build())."""
    return build(lst, 1)


def peer_facts(sslobj: ssl.SSLObject, lst: Listener, accepted: bool) -> dict:
    """The printable handshake facts for tls_accepted / tls_connected (accepted)
    or peer_rejected (I-3, I-5): no CN or SAN ever; an accepted peer is named by
    peer_pin_index, a rejected one by peer_pin (by definition not a config value)."""
    group = sslobj.group()
    info = {"tls_version": sslobj.version(), "cipher": (sslobj.cipher() or ("",))[0], "group": group,
            "kex": prof.kex_class(group), "server_sigalg": sslobj.server_sigalg(),
            "client_sigalg": sslobj.client_sigalg(), "crypto_profile": lst.crypto.name}
    peer = sslobj.getpeercert(binary_form=True)
    pin = der.spki_pin(peer) if peer else None
    if peer:
        info["peer_key_alg"] = der.spki_algorithm(peer)
    if not accepted:
        return {"peer_pin": pin, "peer_key_alg": info.get("peer_key_alg")}
    info["peer_pin_index"] = lst.peer_pin_index(pin)
    return info
