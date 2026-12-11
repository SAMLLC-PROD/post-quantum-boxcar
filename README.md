# Post-Quantum Boxcar

> **Preview (1.0.0-rc1). Not 1.0, not externally audited, not for production yet. Feedback and bug
> reports wanted.**

Post-Quantum Boxcar ("Boxcar") is a TLS 1.3 sidecar that puts post-quantum hybrid key exchange in front
of, or behind, an **unmodified** application. You run it next to your app; the app keeps speaking
plaintext on localhost or a unix socket, and Boxcar speaks post-quantum TLS to the network.

```
inbound   peer ==PQ hybrid TLS 1.3==> Boxcar --plaintext (localhost)--> app
outbound  app --plaintext (localhost)--> Boxcar ==PQ hybrid TLS 1.3==> peer
```

## What it is

- **CNSA 2.0 algorithms for TLS 1.3.** The `cnsa2` profile uses the hybrid group `SecP384r1MLKEM1024`
  (P-384 ECDH + ML-KEM-1024, RFC 10024), ML-DSA-87 certificates, `TLS_AES_256_GCM_SHA384` and SHA-384.
  That is algorithm alignment only: nothing here is NSA-approved or certified (see [Limits](#limits)).
- **Two built-in profiles**, chosen per listener:
  - `cnsa2` for links you control at both ends;
  - `web-compatible` for browsers and other public clients: `X25519MLKEM768` first (what current
    browsers and OpenSSL 3.5 offer), with a classical server certificate by default.

  Custom profiles derive from one of these, and every one starts with a post-quantum hybrid group.
- **Classical fallback is off by default.** A peer that offers no post-quantum group is refused unless
  you turn `classical_fallback` on, and then every such connection is logged as `"kex":"classical"`.
- **Peer pinning before relay.** Peers are checked against your CA and, optionally, a SHA-384 SPKI pin
  list. Both checks finish before a single byte reaches the app or the remote side.
- **Fails closed, and keeps secrets out of its output.** Config holds paths only. Hosts, paths, names
  and key material are never printed in logs, errors, `--check` output or the admin endpoints. A test
  plants a secret in every config field to check this.
- **Operations:** JSON logs; `/health`, `/ready` and `/about` on a loopback admin port; SIGHUP reloads
  certificates, keys, trust and pins without dropping live connections; a read-only container that runs
  as uid 10001; Docker, Compose and systemd install paths; upgrade and rollback scripts.
- **Stack:** Python 3.15 standard library on OpenSSL 3.5.10 or later. OpenSSL implements ML-KEM and
  ML-DSA natively, so there is no liboqs and no oqs-provider. It is shipped only as a container image.

## Quick start

Needs Docker with the compose v2 plugin. From the repository root, a one-command demo with a throwaway
PKI: an inbound and an outbound sidecar in front of a stock HTTP app, with seven proofs (post-quantum
hybrid, pinned peer accepted, unpinned peer refused, and more):

```sh
sh sidecar/demo/compose.sh run --rm --build demo   # prints one JSON line per proof, then ALL PROOFS PASSED
sh sidecar/demo/compose.sh down -v                 # removes the demo and its keys
```

No image is published yet. To build one and run it with your own config, follow
[the sidecar README](sidecar/README.md#quick-start-v1) and [INSTALL.md](docs/operator/INSTALL.md).
A minimal inbound `cnsa2` listener:

```toml
config_version = 1

[[listener]]
mode = "inbound"
listen = "0.0.0.0:9443"
upstream = "127.0.0.1:5432"
crypto_profile = "cnsa2"
cert = "/etc/lattice-sidecar/pki/server-mldsa87.crt"
key  = "/etc/lattice-sidecar/pki/server-mldsa87.key"
trust = ["/etc/lattice-sidecar/pki/root-mldsa87.crt"]
allowed_peers = "/etc/lattice-sidecar/pki/pins.txt"
```

`--check` validates a config and loads every key before you run it. Every key is in
[CONFIG-REFERENCE.md](docs/operator/CONFIG-REFERENCE.md).

Some interface identifiers still carry the prototype's name: the env prefix `LATTICE_SIDECAR_*`, the
config directory `/etc/lattice-sidecar/` and the Python package `lattice_sidecar`. They are kept so that
a v0 config keeps working unchanged.

## Threat model

**Protects** the confidentiality and integrity of traffic between two Boxcar endpoints, or between
Boxcar and a post-quantum TLS 1.3 peer, against an attacker who records traffic now and has a quantum
computer later ("harvest now, decrypt later"). This holds only when a hybrid group was negotiated (`kex`
is not `classical` in the log). TLS 1.3 signs the handshake transcript, so an active attacker cannot
strip a post-quantum peer down to classical.

**Peer identity:** chain verification against your `trust` anchors, then the SPKI pin, both before any
byte is relayed.

**Does not protect:** the plaintext hop between Boxcar and the app (keep it on localhost or a unix
socket); a host that is already compromised; peers that connect over classical fallback.

Details: [docs/operator/SECURITY.md](docs/operator/SECURITY.md).

## Limits

Read [LIMITS.md](docs/operator/LIMITS.md) before you rely on Boxcar. In short:

- **Algorithm alignment, not certification.** Nothing is NSA-approved or certified for National Security
  Systems, and it is not a FIPS 140-3 validated module (it uses OpenSSL's default provider).
- **No external audit yet.** Reviews so far are internal, including AI-assisted reviews.
- **`web-compatible` is hybrid but not CNSA 2.0**, and browser-facing authentication is classical: no
  public CA issues ML-DSA web certificates yet.
- **No hash-based TLS signatures** (OpenSSL 3.5 has none).
- **It is a Python proxy and costs something.** Published cost figures are not in this preview.
- **Keys are files.** No HSM or PKCS#11 in v1. Container only: no native install.

## Roadmap to 1.0

| item | status |
|---|---|
| External interop: CDN origin pulls in both directions, public post-quantum test servers, more clients | not run yet (local interop with OpenSSL, OQS builds, curl, Chrome and Firefox is in `sidecar/interop/`) |
| Native ARM64 performance numbers, published cost figures | in progress (`sidecar/bench/`) |
| A second full review of the whole release | planned |
| Signed release: ML-DSA-87 + SLH-DSA signatures over the release manifest, keys held offline, public keys and fingerprints published | tooling in tree (`sidecar/packaging/release/`); first signed release at 1.0 |
| Published image on GHCR, pinned by digest | planned |
| Reproducible image builds, SLSA provenance, signed SPDX SBOM | planned (today the release build writes an SPDX SBOM, and the signed manifest carries its digest) |
| Continuous fuzzing of config parsing, the pin reader and the TLS front door; OSS-Fuzz application | planned |
| OpenSSF Best Practices badge and Scorecard | planned |
| External audit: an application to OSTIF (Open Source Technology Improvement Fund) for a funded audit by a cryptography/TLS specialist firm, with the report published and every finding fixed or listed in LIMITS.md | planned at publication |

FIPS 140-3 validation of Boxcar itself and Common Criteria are not planned.

## Documentation

| | |
|---|---|
| [INSTALL.md](docs/operator/INSTALL.md) | build or verify, configure, run under Docker, Compose or systemd |
| [CONFIG-REFERENCE.md](docs/operator/CONFIG-REFERENCE.md) | every key and env variable |
| [PROFILES.md](docs/operator/PROFILES.md) | `cnsa2`, `web-compatible`, custom profiles |
| [UPGRADE.md](docs/operator/UPGRADE.md) | upgrade, rollback, v0 configs |
| [TROUBLESHOOTING.md](docs/operator/TROUBLESHOOTING.md) | log events and exit codes |
| [SECURITY.md](docs/operator/SECURITY.md) | threat model, what is logged |
| [LIMITS.md](docs/operator/LIMITS.md) | what it does not do |
| [sidecar/README.md](sidecar/README.md) | technical README: the demo, the config format, tests |
| [CHANGELOG.md](sidecar/CHANGELOG.md) | changes, including from v0 |

## Tests

The full suite (about 750 tests) runs with the network off in a reference image with Python 3.15 and
OpenSSL 3.5.10. CI runs the same commands on every pull request:

```sh
docker build -t sidecar-test:local sidecar/tests/fixtures/test-image
docker run --rm --network none -v "$PWD:/src:ro" --tmpfs /w:exec sidecar-test:local \
  sh /src/sidecar/tests/fixtures/test-image/run.sh
```

## Contributing, security, licence

- Bugs, questions and ideas: issues and Discussions are open. See [CONTRIBUTING.md](CONTRIBUTING.md).
- **Vulnerabilities: do not open a public issue.** Use GitHub private vulnerability reporting; see
  [SECURITY.md](SECURITY.md).
- [Code of conduct](CODE_OF_CONDUCT.md).
- Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Space Automation Machines LLC. See
  [NOTICE](NOTICE).
