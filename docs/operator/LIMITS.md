# post-quantum-boxcar: limits

Read this before you rely on post-quantum-boxcar. Each limit below is a fact about the product, not a
roadmap promise. If a later release removes one, the CHANGELOG says so.

## Assurance

1. **CNSA 2.0 algorithm alignment, not certification.** The `cnsa2` profile uses the CNSA 2.0
   algorithms (ML-KEM-1024 in the `SecP384r1MLKEM1024` hybrid, ML-DSA-87, AES-256-GCM, SHA-384).
   Nothing here is NSA-approved, and nothing is certified for National Security Systems.
2. **Not a FIPS 140-3 validated module.** post-quantum-boxcar uses OpenSSL's default provider. We do not
   claim, and did not check, the validation status of any OpenSSL FIPS provider.
3. **No outside audit yet.** The reviews so far are internal, including AI-assisted reviews by a
   second model family. An external audit is planned before 1.0 (README, "Roadmap to 1.0").

## What a connection gets

4. **Classical-fallback peers get no quantum resistance.** With `classical_fallback = true`, a peer
   that offers only classical groups connects over classical ECDH. It is logged as `"kex":"classical"`
   so that you can find it. `classical_fallback` is off by default in v1 config files.
5. **`web-compatible` is post-quantum hybrid but not CNSA 2.0.** Its groups include ML-KEM-768 and
   X25519, which CNSA 2.0 does not list. A PQC readiness scanner (`pqc-scan`, a separate tool, not yet published) grades it "not approved", by design.
6. **Browser-facing authentication is classical.** No public CA issues ML-DSA web certificates, so
   an inbound `web-compatible` listener presents its ECDSA or RSA certificate by default. Serving an
   ML-DSA certificate as well needs `web_pq_cert = true`. **Stock Chrome then fails to connect:**
   In the local interop harness (`sidecar/interop/`), Chrome for Testing 158 offers ML-DSA signature
   algorithms, is served the ML-DSA certificate, and refuses it with `ERR_CERT_AUTHORITY_INVALID`.
   Firefox 159 offers no ML-DSA and gets the classical certificate. Without the opt-in, Chrome for
   Testing 158 connected with `X25519MLKEM768` and `ecdsa_secp256r1_sha256` (a one-off diagnostic run;
   a regular harness row for that default is still to be added). The key exchange is post-quantum hybrid either way. Merkle Tree Certificates are not supported (tracked, not in v1).
7. **No hash-based TLS signature.** OpenSSL 3.5 has no SLH-DSA, LMS or XMSS TLS signature algorithm,
   so no handshake is signed with one. Where SLH-DSA is used (release signatures, an optional CA
   test), it is not in CNSA 2.0; CNSA 2.0's hash-based option is LMS/XMSS, for firmware signing.

## Lifecycle

8. **A trust-anchor change does not re-verify live links.** A reload that changes `trust` applies to
   new handshakes only. If you need old links to re-verify, set `max_connection_age`.
9. **Outbound wrong-pin: the remote side may already have acted.** When post-quantum-boxcar refuses a
   remote server's pin, that server may already have opened its own upstream connection. That is the
   remote side's behaviour; post-quantum-boxcar sends it no application byte.

## Cost and operations

10. **The proxy costs something.** It is a Python proxy. Published cost figures (handshake time, bytes
    on the wire, throughput, memory, CPU, per architecture) are not in this preview; the benchmark
    harness is `sidecar/bench/`. With `SecP384r1MLKEM1024` each key share is 1665 bytes (RFC 10024).
11. **Keys are files.** There is no HSM or PKCS#11 support in v1.
12. **Last-resort redaction can rewrite a legitimate string.** As a safety net, the logger and
    `/about` replace any string of 8 or more characters that the config supplied. A legitimate output
    string that happens to equal a config value is printed as `[redacted: ...]`.
13. **Container only.** There is no native (non-container) install in v1: it needs Python 3.15 or later
    with OpenSSL 3.5.10 or later, which stock distributions do not ship.

## Interop not yet tested

Interop with third-party post-quantum TLS endpoints outside the local harness (CDN origin pulls, public
test servers) has not been run for this preview. It is on the roadmap to 1.0.
