# post-quantum-boxcar: security

## Reporting a vulnerability

Do not open a public issue. Use GitHub's private vulnerability reporting: the repository's
**Security** tab, **Report a vulnerability**. See [SECURITY.md](../../SECURITY.md) at the repository root.

## Threat model


- **Protects:** the confidentiality and integrity of traffic between two post-quantum-boxcar endpoints, or
  between post-quantum-boxcar and a post-quantum TLS 1.3 peer, against a recorder who will later have a
  quantum computer ("harvest now, decrypt later"), provided the hybrid or post-quantum group was
  negotiated (`kex` is not `classical`).
- **Peer identity:** chain verification against `trust`, then the SPKI pin, both before any byte reaches
  the app or the remote side.
- **Fails closed:** a handshake that fails, a chain that does not verify, a pin that does not match, an
  algorithm the running OpenSSL lacks, or a config that does not load stops the connection or the
  process. Nothing is relayed on a failure, and nothing falls back to plaintext. A reload that fails
  keeps the previous configuration serving. The tests under `sidecar/tests/test_lifecycle_failclosed.py`
  exercise these paths.
- **Does not protect:** the plaintext hop between post-quantum-boxcar and the app (keep it on localhost or
  a unix socket); a host that is already compromised; classical-fallback peers (LIMITS.md item 4).

## What is logged, and what never is

**What is logged:**

- Event names, listener indexes, the socket address of the connection (`peer`), TLS facts (version,
  cipher, group, `kex`, signature algorithms), the profile in use (`crypto_profile`), the peer key
  algorithm, byte counts, `duration_ms` and `closed_by`. `starting` carries the version, the OpenSSL
  version and the profiles in use.
- Each listener's public summary (`listener_started`, `config_ok`, `/about`): index, mode, profile
  name (a built-in name, `custom[i]`, or `hybrid` / `pqc-only` for a v0 file), transport and port of
  `listen` and `upstream`, the number of trust anchors and of pins, where the pins came from (`file`
  or `inline`), the timeouts; and in `/about` the listener's algorithm lists. These are config values
  too, of the kinds that may be printed (CONFIG-REFERENCE.md, "Field reference").
- **An accepted peer is logged by pin index, not by pin.** With pinning on, `tls_accepted` and
  `tls_connected` carry `peer_pin_index`, the 1-based position of the `allowed_peers` entry that
  matched; `peer_revoked` carries the index the closed link had (`peer_pin_index_was`). Your
  allowlist entries are not printed, from a pin file or inline.
- **A refused peer's full SPKI pin** is logged on `peer_rejected` (`peer_pin`), so that you can add
  it if the peer is expected. It matched none of your entries. A SHA-384 SPKI pin is a hash of a
  public key, not a secret.
- Reload events name the fields that changed (for example `listener[0].allowed_peers`), never their
  values.
- Not logged: the peer certificate's CN and SAN, and a bad command-line argument (the usage error
  says the argument is not shown, exit 64).
- Kept out of every log line, error, `--check` output and `/about` by allow-lists, and tested (a planted secret in every config field, last-resort redaction switched off): hosts, socket paths, cert,
  key, CA and pin file paths, listener names, `server_name`, unknown key names,
  and the contents of cert, key and CA files. Private key material and application payload are never
  logged. The I-4 test plants a value that is not the peer's pin. That an accepted peer's real pin
  stays out of the log (pin file and inline, redaction on and off) is checked with a live sidecar by
  `sidecar/tests/test_docs_logging.py`.

The planted-secret gate is `sidecar/tests/conformance/test_no_secrets.py`.

## Release integrity

Releases are to be signed with ML-DSA-87 and SLH-DSA, by keys the maintainer holds offline. No signed
release exists yet (preview). See INSTALL.md step 2.
