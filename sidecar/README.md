# The sidecar: technical README

For what this project is, its status and the roadmap, start with the [top-level README](../README.md).

The product and image name is one constant, `PRODUCT_NAME` in
[`lattice_sidecar/product.py`](lattice_sidecar/product.py). Shell commands below read it with
`sh sidecar/product-name.sh`.

Post-quantum TLS 1.3 in front of, or behind, an **unmodified** app: no change to the app.

```
inbound   peer ==PQC/hybrid TLS 1.3==> sidecar --plaintext (localhost)--> app
outbound  app --plaintext (localhost)--> sidecar ==PQC/hybrid TLS 1.3==> peer
```

## Limits (read first)

The full list, each with its source, is [LIMITS.md](../docs/operator/LIMITS.md). In short:

- The `cnsa2` profile uses the CNSA 2.0 algorithms. That is algorithm alignment only:
  nothing here is NSA-approved or certified for National Security Systems.
- It is not a FIPS 140-3 validated module. It uses OpenSSL's default provider.
- There has been no outside audit yet; reviews so far are internal (including AI-assisted reviews).
- A peer that connects over classical fallback gets no quantum resistance. It is logged as
  `"kex":"classical"`.
- `web-compatible` is post-quantum hybrid but not CNSA 2.0, and browser-facing authentication is
  classical.
- It is a Python proxy, and it costs something; published cost figures are not in this preview.

## Quick start (v1)

No image is published yet (preview). Build it from the repository root, then follow
[INSTALL.md](../docs/operator/INSTALL.md) from step 3 (write the config, `--check`, run):

```sh
N=$(sh sidecar/product-name.sh)
V=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' sidecar/lattice_sidecar/__init__.py)
docker build -f sidecar/Dockerfile --target sidecar --build-arg PRODUCT_NAME=$N --build-arg VERSION=$V -t $N:$V .
```

## Profiles (v1)

`cnsa2` for links you control at both ends, `web-compatible` for browsers and other public clients, or
a custom profile. See [PROFILES.md](../docs/operator/PROFILES.md).

| profile | key exchange | signatures | use it for |
|---|---|---|---|
| `cnsa2` | `SecP384r1MLKEM1024` | ML-DSA-87 | links you control at both ends |
| `web-compatible` | `X25519MLKEM768` first, then `SecP384r1MLKEM1024`, `SecP256r1MLKEM768` | classical certificate by default | browsers and public clients |

`classical_fallback` is off by default in a v1 config.

## Documentation

| | |
|---|---|
| [INSTALL.md](../docs/operator/INSTALL.md) | install, verify, run |
| [CONFIG-REFERENCE.md](../docs/operator/CONFIG-REFERENCE.md) | every key and env variable |
| [PROFILES.md](../docs/operator/PROFILES.md) | the crypto profiles |
| [UPGRADE.md](../docs/operator/UPGRADE.md) | upgrade, rollback, v0 configs |
| [TROUBLESHOOTING.md](../docs/operator/TROUBLESHOOTING.md) | log events and exit codes |
| [SECURITY.md](../docs/operator/SECURITY.md) | threat model, logging, reporting |
| [LIMITS.md](../docs/operator/LIMITS.md) | what it does not do |


## Try it locally (v0)

The rest of this page describes the v0 config format and the demo, which uses a v0 config file. The
merged code reads a v0 file through the v0-compat path: it logs `config_deprecated` and runs v0's
algorithm lists as the internal profile `cnsa2-v0compat` (operator docs, CONFIG-REFERENCE.md). The algorithm
table is `lattice_sidecar/profiles/builtin.toml`.

### One-command demo

From the repo root (needs Docker with compose v2):

```sh
sh sidecar/demo/compose.sh run --rm --build demo
sh sidecar/demo/verify-tcp.sh       # optional: independent TCP checks against the running demo
sh sidecar/demo/compose.sh down -v   # also deletes the demo keys
```

`certgen` creates a throwaway demo PKI in the `pki` volume. `app` is stock `traefik/whoami` serving
plain HTTP. `sidecar` shares the app's network namespace and fronts it. `client-sidecar` is an
outbound sidecar. `demo` runs [`demo/run-proofs.sh`](demo/run-proofs.sh), prints one JSON line per
proof plus `ALL PROOFS PASSED`, and its exit code becomes the exit code of the whole command.
(Use `run`, not `up --exit-code-from demo`: that implies `--abort-on-container-exit`, and the one-shot
`certgen` exiting 0 then stops the whole stack.) [`demo/verify-tcp.sh`](demo/verify-tcp.sh) re-checks
the running demo with clients that are not the sidecar's probe: stock `openssl s_client` 3.5, the
host's own OpenSSL/curl, and `tcpdump` on the app's loopback to count connections that reach it.
Verified under Docker 29.

| proof | client offers | expected |
|---|---|---|
| unmodified app over PQC/hybrid | `SecP384r1MLKEM1024` | group `SecP384r1MLKEM1024`, sigalg `mldsa87`, HTTP 200 |
| pure PQC | `MLKEM1024` | group `MLKEM1024`, `mldsa87`, 200 |
| classical-only client still connects | `secp384r1` + ECDSA only | group `secp384r1`, `ecdsa_secp384r1_sha384`, 200 |
| pinned peer accepted | mTLS with `client-known` (pinned) | 200 |
| **pinned-peer reject** | mTLS with `client-unknown` (same CA, not pinned) | refused, app never reached |
| PQC-only listener refuses classical | `secp384r1` on `:9443` | handshake fails |
| outbound mode | plain HTTP to `client-sidecar:18080` | 200 via PQC-only, pinned in both directions |

### Crypto profile (`/about` shows it) (v0)

| | |
|---|---|
| TLS | 1.3 only, `TLS_AES_256_GCM_SHA384` only (AES-256, SHA-384), no session tickets |
| key exchange, `profile=hybrid` | `SecP384r1MLKEM1024` (P-384 ECDH + ML-KEM-1024) > `MLKEM1024` > `secp384r1` |
| key exchange, `profile=pqc-only` | `SecP384r1MLKEM1024` > `MLKEM1024`; classical peers are refused |
| identity | ML-DSA-87 cert. Under `hybrid`, an optional second P-384 ECDSA cert serves only peers that don't offer `mldsa87` |
| peer pinning | SHA-384 of the peer cert's DER SubjectPublicKeyInfo (`openssl pkey -pubin -outform DER \| openssl dgst -sha384`) |
| PQC provider | OpenSSL ≥ 3.5, which implements FIPS 203/204 natively (no liboqs/oqs-provider needed). Runtime: Python ≥ 3.15 (`ssl.set_groups`, `SSLObject.group()`) |

The hybrid group is the P-384 + ML-KEM-1024 hybrid of RFC 10024 (was draft-ietf-tls-ecdhe-mlkem).

**What backwards compatibility really means.** A classical-only peer connects over plain P-384 ECDH
with an ECDSA cert, so it gets **no quantum resistance**. It is logged as `"kex":"classical"` so you
can see these connections and track them down. Only peers that offer the hybrid or ML-KEM group are
protected. TLS 1.3 signs the handshake transcript, so an attacker can't strip a PQC peer down to
classical. Use `profile = "pqc-only"` once every peer has moved.

**Browser/curl default caveat.** OpenSSL 3.5, Chrome, and Firefox offer `X25519MLKEM768` by default,
not `SecP384r1MLKEM1024`. ML-KEM-768 isn't CNSA 2.0, so a v0 or `cnsa2` listener doesn't accept it
(`web-compatible` does). Unless those
clients are configured with the CNSA group (`curl --curves SecP384r1MLKEM1024:secp384r1`,
`openssl s_client -groups SecP384r1MLKEM1024`), they land on **classical** `secp384r1` against a
`hybrid` listener.

### Config (v0)

Mount a TOML file at `/etc/lattice-sidecar/sidecar.toml` (or set `$LATTICE_SIDECAR_CONFIG`). The
schema is in [`lattice_sidecar/config.py`](lattice_sidecar/config.py), and
[`demo/sidecar.toml`](demo/sidecar.toml) is a worked example. One sidecar can run several
listeners. Each listener sets `mode` (`inbound|outbound`), `listen` and `upstream` (`host:port` or
`unix:/path`), `profile` (`hybrid|pqc-only`), `cert`/`key`, `classical_cert`/`classical_key`,
`trust` (CA files for verifying peers), `allowed_peers` (a pin file or list), and `server_name`.

- With env only, a single listener comes from `LATTICE_SIDECAR_LISTEN`, `_UPSTREAM`, `_MODE`,
  `_PROFILE` (or `_HYBRID=on|off`), `_CERT`, `_KEY`, `_CLASSICAL_CERT`, `_CLASSICAL_KEY`, `_TRUST`,
  `_ALLOWED_PEERS`, `_SERVER_NAME`. `LATTICE_SIDECAR_ADMIN=host:port|off` sets the admin listener.
  `${VAR}` is expanded inside the file.
- Config holds **paths only**. Inline PEM is rejected, both as written and after `${VAR}`
  expansion (so `key = "${SECRET}"` holding a PEM is refused). An empty pin allowlist is an error: a pin
  file with no pins, `allowed_peers = []`, and `LATTICE_SIDECAR_ALLOWED_PEERS` set but empty are all
  refused (leave the key out for no pinning). The image contains no keys. `LATTICE_KEM_MODE=768`
  refuses a v0 (or `cnsa2`) listener: startup stops with exit 3.
- **Hosts, paths, names, `server_name` and unknown key names are not printed**: not in a log line,
  an error, `--check` output, `/about` or `/health`. That covers every such value, not just key-shaped
  ones, because a secret without PEM armor looks like any other string. What is printed: the
  listener summary (mode, profile, ports, counts); on an accepted or connected handshake the index of
  the `allowed_peers` entry that matched (`peer_pin_index`), never the entry; and on `peer_rejected`
  the refused peer's full SPKI pin (`peer_pin`), which matched none of your entries. The peer CN is
  not logged, and an unknown command-line argument is not echoed (usage error, exit 64). See
  [SECURITY.md](../docs/operator/SECURITY.md), "What is logged". What you get instead
  of values:
  - errors name the listener index, the field, its TOML line and the expected type, e.g.
    `listener[1].upstream (line 14): must be host:port (port 1-65535) or unix:/path`, or
    `listener[0] LATTICE_SIDECAR_KEY: ...` for the env listener;
  - unknown keys are reported by count and line (`listener[0]: 1 unknown key at line 9 (names not
    shown; known keys: ...)`);
  - TOML syntax errors give line and column only (the parser's own message can quote key names);
  - cert/key/CA load failures give the field, line and OS/OpenSSL reason, never the path;
  - runtime errors are the exception type plus errno text or OpenSSL reason code (a certificate
    verify failure logs its verify code, because OpenSSL's message names the expected host).
- Listeners are identified by **index** (file order; the env listener comes last) in every log line
  and in `/about`. `name` is only used to catch duplicates. Addresses are printed as transport and port
  (`{"transport":"tcp","port":8443}` or `{"transport":"unix"}`); host, socket path, cert paths and
  `server_name` are not printed.
- As a last resort, the logger and `/about` replace any PEM block, and any string the config supplied
  (8+ characters), with `[redacted: ...]`. Tests run with that safety net switched off, so they pass
  only if the allow-lists themselves keep values out.
- `python -m lattice_sidecar --check` validates the config and loads every cert and key, then exits.
- Admin endpoints are plain HTTP: `/health` (process up), `/ready` (every listener bound; 503
  otherwise), `/about` (an allow-list: name, version, OpenSSL, the profile names in use, per listener
  index, mode, profile, transport/port, counts and crypto description, the counters, generation, last
  reload, cert expiry; plus `kem_mode` only when `LATTICE_KEM_MODE` is set).
- Logs are JSON lines on stdout: `tls_accepted` / `tls_connected` (with group, kex, sigalgs,
  `crypto_profile`, the peer's key alg and `peer_pin_index`), `tls_handshake_failed`, `peer_rejected`,
  `upstream_failed`, `upstream_tls_failed`, `conn_error`, `conn_closed` (`bytes_in`, `bytes_out`,
  `duration_ms`, `closed_by`), and the reload and expiry events. `peer_rejected` carries the refused
  peer's `peer_pin`. Every event is in
  [TROUBLESHOOTING.md](../docs/operator/TROUBLESHOOTING.md).

**Pinning semantics.** Peers are checked against the `trust` CA during the handshake, and their SPKI
pin is checked right after it, before the sidecar relays any byte. In TLS 1.3 the client finishes
its side of the handshake before the server judges the client cert. So a refused client sees the
connection open and then close with no data. It never reaches the app.

### Tests

The simplest way is the reference test image (Python 3.15, OpenSSL 3.5.10, pytest, cryptography),
from the repository root, with the network off; this is what CI runs:

```sh
docker build -t sidecar-test:local sidecar/tests/fixtures/test-image
docker run --rm --network none -v "$PWD:/src:ro" --tmpfs /w:exec sidecar-test:local \
  sh /src/sidecar/tests/fixtures/test-image/run.sh
```

On a host that has Python 3.15 and OpenSSL 3.5.10 or later:

```sh
cd sidecar
LATTICE_TEST_OPENSSL=/path/to/openssl-3.5 python3.15 -m pytest      # needs cryptography + pytest
```

The tests run a real sidecar subprocess against the stdlib echo app (`tests/echo_app.py`, a stock
`BaseHTTPRequestHandler`) over **unix sockets**, so they also run on hosts that firewall loopback
TCP. A TCP test runs when loopback TCP is allowed. `test_real_legacy_openssl_client_connects` runs
the system `python3` when it links OpenSSL < 3.5, i.e. a client with no PQC support at all
(override with `LATTICE_LEGACY_PYTHON`).

### Out of scope for v0

Base image, SDK, hosted CA, and production deployment. Also not built yet:
- signed, distributed pin lists (there is no offline root or transparency log here). The demo root's
  key is deleted right after issuing.
- a hardened distroless image

Hot reload of pins and certs, out of scope for v0, is in the merged code: SIGHUP or the file watch
([CONFIG-REFERENCE.md](../docs/operator/CONFIG-REFERENCE.md), "Reload").
