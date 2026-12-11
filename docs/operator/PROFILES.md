# post-quantum-boxcar: crypto profiles

A profile is chosen per listener with `crypto_profile`. Every profile is TLS 1.3 only, with no session
tickets, and every built-in group list starts with a post-quantum hybrid. Pure ML-KEM groups are not
in the `cnsa2` or `web-compatible` lists (`allow_pure_pq = false`); a custom profile admits them with
`allow_pure_pq`, and a v0 file keeps v0's pure `MLKEM1024` through `cnsa2-v0compat` (below).

## Built-in profiles

| | `cnsa2` | `web-compatible` |
|---|---|---|
| use it for | site-to-site and on-prem links where you want the CNSA 2.0 algorithms | browsers and other public clients |
| key exchange | `SecP384r1MLKEM1024` | `X25519MLKEM768`, `SecP384r1MLKEM1024`, `SecP256r1MLKEM768` |
| with `classical_fallback = true` | adds `secp384r1` | adds `x25519`, `secp256r1`, `secp384r1` |
| handshake signatures | `mldsa87` (plus ECDSA P-384 with fallback and a classical identity) | ML-DSA-87/65/44, ECDSA P-256/P-384, RSA-PSS |
| certificate chain signatures | `mldsa87` (plus ECDSA P-384 with fallback) | ML-DSA-87/65/44, ECDSA P-256/P-384/P-521, RSA-PSS, RSA PKCS#1 v1.5 |
| cipher suites | `TLS_AES_256_GCM_SHA384` | `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256` |
| identity | ML-DSA-87 certificate required | classical certificate required inbound and served by default; an ML-DSA certificate inbound only with `web_pq_cert = true` (below); outbound, ML-DSA optional |
| `trust = "system"` | refused | allowed, outbound only |
| `profile_version` | 1 | 1 |
| what a PQC readiness scanner (`pqc-scan`) grades it | CNSA 2.0 with fallback off (accepted groups: `SecP384r1MLKEM1024` only); CNSA 1.0 (interim) with fallback on, because `secp384r1` is accepted. Measured with the legacy-app matrix (`sidecar/legacy/`) in front of postgres, mysql, redis, an HTTP app and mqtt. | not CNSA 2.0, by design (LIMITS.md item 5) |

With fallback on, both built-ins give OpenSSL the groups as two preference tiers, post-quantum first:
a client that offers any group of the first tier gets one, even when its first key share is classical.

### `cnsa2-v0compat` (v0 files only)

A v0 config file (no `config_version`) is read with this internal built-in, which keeps v0's lists:
groups `SecP384r1MLKEM1024`, `MLKEM1024` (plus `secp384r1` with fallback, which v0's `hybrid` turns on),
in one flat preference list as in v0; `mldsa87` (plus ECDSA P-384 with fallback);
`TLS_AES_256_GCM_SHA384`; no restriction on chain signatures and no check of the certificate's key
algorithm, as in v0. So a v0 peer that offers pure `MLKEM1024` still connects. You cannot select it by
name in a config. The listener keeps its v0 name (`hybrid` or `pqc-only`) in `starting`, `/about` and
the handshake events; `/about`'s algorithm description for the listener shows
`"profile":"cnsa2-v0compat"`. See UPGRADE.md.

## Server certificate on web-compatible

A `web-compatible` inbound listener serves its **classical** certificate (ECDSA P-256/P-384 or RSA). The
key exchange stays a post-quantum hybrid (`X25519MLKEM768` first). Serving an ML-DSA certificate as well
is opt-in, with `web_pq_cert = true`. Without the opt-in, `cert`/`key` on such a listener is a config
error. It is never ignored without a message.

Why: stock Chrome (158 and later) offers ML-DSA signature algorithms. When a listener has an ML-DSA
certificate, OpenSSL picks it for Chrome, and Chrome then refuses it, because no public CA issues
ML-DSA certificates (`ERR_CERT_AUTHORITY_INVALID`). Firefox 159 offers no ML-DSA and gets the classical
certificate. **Warning:** with `web_pq_cert = true`, stock Chrome cannot connect to that listener
today. Only clients that trust your own ML-DSA CA can. The `starting` event names each listener that
opted in. Use the opt-in only for clients you control.

`cnsa2` is unchanged: it serves ML-DSA-87 (and P-384 only with `classical_fallback = true`).

## Which one to use

- **You control both ends** (site-to-site, service-to-service, on-prem): `cnsa2` with
  `classical_fallback = false` (the default).
- **The other end is a browser or another public client** you do not control: `web-compatible`. Its
  first group is `X25519MLKEM768`, which current browsers and OpenSSL 3.5 offer by default.
- **You are moving classical peers over**: turn `classical_fallback` on only for that period, and watch
  the log for `"kex":"classical"` to find the peers that still need to move.

## Custom profiles

`[profile.<name>]` tables with a `base` and optional `groups`, `sigalgs`, `ciphersuites`,
`allow_pure_pq`. A custom profile's name is never printed: it shows as `custom[i]`. Every algorithm name
is checked against the running OpenSSL at startup and at reload; an unknown name stops startup (exit 3).
It is never dropped silently.

Rules, checked at startup and at reload:

- `base` is `cnsa2` or `web-compatible`. A list you leave out is the base's.
- No list may be empty (an empty list would let OpenSSL's defaults in).
- The first group must be an RFC 10024 hybrid group. Classical groups are refused in `groups`: they
  come only from `classical_fallback`. Pure ML-KEM groups need `allow_pure_pq = true`.
- If you set `sigalgs`, the certificate slots accept exactly the key types those signature algorithms
  can sign with.

```toml
[profile.strict]
base = "cnsa2"
groups = ["SecP384r1MLKEM1024"]
sigalgs = ["mldsa87"]
ciphersuites = ["TLS_AES_256_GCM_SHA384"]

[[listener]]
crypto_profile = "strict"
# ...
```

## Hash-based signatures

See LIMITS.md item 7.
