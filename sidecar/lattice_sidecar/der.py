"""Just enough DER to read what the sidecar checks in an X.509 certificate.

  spki_der / spki_pin     the SubjectPublicKeyInfo and its SHA-384 pin (ICD I-3)
  spki_algorithm          the key algorithm, as printed in peer_key_alg
  key_type                the key algorithm the identity-slot check uses
                          (ML-DSA-87, EC-P384, RSA, ...) plus the RSA size
  chain_sigalgs           the TLS 1.3 name of the signature on each
                          certificate of a verified chain (ICD I-2 rule 7)

The `cryptography` release in use cannot parse ML-DSA keys, and the checks only
need a few fields, so a small walker beats a new dependency. Every name this
module returns is code-owned text (a table entry or a dotted OID), never bytes
from the certificate.
"""
from __future__ import annotations

import hashlib

OID_NAMES = {
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
# FIPS 205 SLH-DSA parameter sets (2.16.840.1.101.3.4.3.20 .. .31): key and signature OIDs are the same.
_SLH = ("sha2_128s", "sha2_128f", "sha2_192s", "sha2_192f", "sha2_256s", "sha2_256f",
        "shake_128s", "shake_128f", "shake_192s", "shake_192f", "shake_256s", "shake_256f")
for _i, _n in enumerate(_SLH):
    OID_NAMES[f"2.16.840.1.101.3.4.3.{20 + _i}"] = "SLH-DSA-" + _n.upper().replace("_", "-")

CURVES = {  # namedCurve OID -> (slot name suffix, TLS curve name)
    "1.2.840.10045.3.1.7": ("P256", "secp256r1"),
    "1.3.132.0.34": ("P384", "secp384r1"),
    "1.3.132.0.35": ("P521", "secp521r1"),
}

# Certificate signatureAlgorithm OID -> TLS 1.3 SignatureScheme name. ECDSA and
# RSA-PSS need the issuer's key (curve; rsae vs pss) and are handled in code.
_SIG_FIXED = {
    "2.16.840.1.101.3.4.3.17": "mldsa44",
    "2.16.840.1.101.3.4.3.18": "mldsa65",
    "2.16.840.1.101.3.4.3.19": "mldsa87",
    "1.2.840.113549.1.1.11": "rsa_pkcs1_sha256",
    "1.2.840.113549.1.1.12": "rsa_pkcs1_sha384",
    "1.2.840.113549.1.1.13": "rsa_pkcs1_sha512",
    "1.2.840.113549.1.1.14": "rsa_pkcs1_sha224",
    "1.2.840.113549.1.1.5": "rsa_pkcs1_sha1",
    "1.3.101.112": "ed25519",
    "1.3.101.113": "ed448",
}
for _i, _n in enumerate(_SLH):
    _SIG_FIXED[f"2.16.840.1.101.3.4.3.{20 + _i}"] = "slhdsa_" + _n
_ECDSA_HASH = {"1.2.840.10045.4.3.1": "sha224", "1.2.840.10045.4.3.2": "sha256",
               "1.2.840.10045.4.3.3": "sha384", "1.2.840.10045.4.3.4": "sha512", "1.2.840.10045.4.1": "sha1"}
_ECDSA_BY_HASH = {"sha256": "ecdsa_secp256r1_sha256", "sha384": "ecdsa_secp384r1_sha384",
                  "sha512": "ecdsa_secp521r1_sha512", "sha224": "ecdsa_sha224", "sha1": "ecdsa_sha1"}
_HASH_OID = {"2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384",
             "2.16.840.1.101.3.4.2.3": "sha512", "1.3.14.3.2.26": "sha1"}
_PSS = "1.2.840.113549.1.1.10"


def _tlv(buf: bytes, i: int) -> tuple[int, int, int]:
    """(tag, content_start, content_end) of the element at i."""
    if i + 2 > len(buf):
        raise ValueError("truncated DER")
    tag = buf[i]
    n = buf[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4:
            raise ValueError("unsupported DER length")
        n = int.from_bytes(buf[i:i + k], "big")
        i += k
    if i + n > len(buf):
        raise ValueError("truncated DER")
    return tag, i, i + n


def _children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    """(tag, element_start, element_end) for each child of a constructed element."""
    out, i = [], start
    while i < end:
        tag, cs, ce = _tlv(buf, i)
        out.append((tag, i, ce))
        i = ce
    return out


def _cert_parts(cert_der: bytes) -> tuple[list, list]:
    """(top-level children of Certificate, TBSCertificate fields without [0] version)."""
    tag, cs, ce = _tlv(cert_der, 0)
    if tag != 0x30:
        raise ValueError("not a certificate")
    top = _children(cert_der, cs, ce)
    if len(top) != 3:
        raise ValueError("not a certificate")
    _, ts, te = _tlv(cert_der, top[0][1])
    fields = _children(cert_der, ts, te)
    if fields and fields[0][0] == 0xA0:  # [0] version
        fields = fields[1:]
    if len(fields) < 6:
        raise ValueError("not a certificate")
    return top, fields


def spki_der(cert_der: bytes) -> bytes:
    _, fields = _cert_parts(cert_der)
    # serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    _, s, e = fields[5]
    return cert_der[s:e]


def _oid(body: bytes) -> str:
    if not body:
        raise ValueError("empty OID")
    parts = [min(body[0] // 40, 2), body[0] - 40 * min(body[0] // 40, 2)]
    v = 0
    for b in body[1:]:
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def _alg_id(buf: bytes, start: int) -> tuple[str, bytes]:
    """AlgorithmIdentifier at START -> (OID, raw parameters element or b'')."""
    _, cs, ce = _tlv(buf, start)
    kids = _children(buf, cs, ce)
    _, os_, _ = kids[0]
    _, ocs, oce = _tlv(buf, os_)
    params = buf[kids[1][1]:kids[1][2]] if len(kids) > 1 else b""
    return _oid(buf[ocs:oce]), params


def _spki_parts(spki: bytes) -> tuple[str, bytes, bytes]:
    """(algorithm OID, parameters element, subjectPublicKey BIT STRING content)."""
    _, cs, ce = _tlv(spki, 0)
    kids = _children(spki, cs, ce)
    oid, params = _alg_id(spki, kids[0][1])
    _, bs, be = _tlv(spki, kids[1][1])
    return oid, params, spki[bs:be]


def spki_algorithm(cert_der: bytes) -> str:
    oid, _, _ = _spki_parts(spki_der(cert_der))
    return OID_NAMES.get(oid, oid)


def key_type(cert_der: bytes) -> tuple[str, int | None]:
    """The identity-slot algorithm of a certificate's key (ICD I-3):
    ("ML-DSA-87" | "ML-DSA-65" | "ML-DSA-44" | "EC-P256" | "EC-P384" | "EC-P521" |
     "RSA" | "Ed25519" | ... | the dotted OID, RSA modulus bits or None)."""
    oid, params, key = _spki_parts(spki_der(cert_der))
    name = OID_NAMES.get(oid, oid)
    if name == "EC":
        curve = None
        if params and params[0] == 0x06:
            _, a, b = _tlv(params, 0)
            curve = CURVES.get(_oid(params[a:b]))
        return ("EC-" + curve[0]) if curve else "EC-other", None
    if name in ("RSA", "RSA-PSS"):
        # BIT STRING content = unused-bits byte + RSAPublicKey SEQUENCE { modulus, exponent }
        _, cs, ce = _tlv(key, 1)
        _, ms, me = _tlv(key, _children(key, cs, ce)[0][1])
        modulus = key[ms:me].lstrip(b"\x00")
        return name, ((len(modulus) - 1) * 8 + modulus[0].bit_length()) if modulus else 0
    return name, None


def _pss_hash(params: bytes) -> str:
    """hashAlgorithm of RSASSA-PSS-params ([0] AlgorithmIdentifier, default SHA-1)."""
    if not params:
        return "sha1"
    _, cs, ce = _tlv(params, 0)
    for tag, s, _ in _children(params, cs, ce):
        if tag == 0xA0:
            _, ics, _ = _tlv(params, s)
            oid, _ = _alg_id(params, ics)
            return _HASH_OID.get(oid, oid)
    return "sha1"


def cert_sigalg(cert_der: bytes, issuer_der: bytes) -> str:
    """TLS 1.3 SignatureScheme name of the signature on CERT_DER made with the
    key in ISSUER_DER (as signature_algorithms_cert would name it), or the
    dotted OID when no scheme matches."""
    top, _ = _cert_parts(cert_der)
    oid, params = _alg_id(cert_der, top[1][1])
    if oid in _SIG_FIXED:
        return _SIG_FIXED[oid]
    if oid in _ECDSA_HASH:
        # A certificate's ECDSA signature is named by its hash, as the TLS 1.2
        # codepoints did and as OpenSSL matches certificate signatures (0x0403 =
        # ECDSA + SHA-256, ...). The issuer's curve is not part of it: a P-384
        # CA signing with SHA-256 is ecdsa_secp256r1_sha256, which cnsa2 refuses.
        return _ECDSA_BY_HASH[_ECDSA_HASH[oid]]
    issuer_key_oid, _, _ = _spki_parts(spki_der(issuer_der))
    if oid == _PSS:
        kind = "pss" if issuer_key_oid == _PSS else "rsae"
        return f"rsa_pss_{kind}_{_pss_hash(params)}"
    return oid


def chain_sigalgs(chain_der: list[bytes]) -> list[str]:
    """Signature scheme of every certificate in a VERIFIED chain (leaf first)
    except the trust anchor's own self-signature, which TLS does not judge."""
    return [cert_sigalg(chain_der[i], chain_der[i + 1]) for i in range(len(chain_der) - 1)]


def spki_pin(cert_der: bytes) -> str:
    """SHA-384 (hex) of the DER SubjectPublicKeyInfo: survives re-issuance of
    the cert, changes when the key changes. Same value `openssl pkey -pubin
    -outform DER | openssl dgst -sha384` prints."""
    return hashlib.sha384(spki_der(cert_der)).hexdigest()
