# post-quantum-boxcar: troubleshooting

Logs are JSON lines on stdout, one object per line, with `ts`, `level` and `event` plus the event's
fields. Listeners are named by index (file order; the env listener is last). Errors name the field
and the line, not the value, and hosts, paths, names and `server_name` are kept out of the log. What
is printed is listed in SECURITY.md, "What is logged". In short: each listener's summary (mode,
profile, ports, counts); the TLS facts of each handshake and the profile in use; on accept or connect
the index of the `allowed_peers` entry that matched (`peer_pin_index`), never the entry. The full
SPKI pin (`peer_pin`) is logged only for a refused peer (`peer_rejected`). The peer certificate's CN is
not logged, and a bad command-line argument is not echoed.

## Log events

The level column is the level the event is logged at. `python_log` takes the level of the library
record it wraps.

| event | level | what it means | what to do |
|---|---|---|---|
| `starting` | info | The config was read, every listener's TLS context built, and the listeners are about to start; reports `version`, `openssl` (the OpenSSL version) and `profiles` (each profile in use once: a built-in name, `custom[i]`, or `hybrid` / `pqc-only` for a v0 file). | Check the OpenSSL version is 3.5.10 or later. |
| `config_ok` | info | `--check` passed: config read, every cert and key loaded, every TLS context built. | Nothing. |
| `config_error` | error | The config was refused, at `--check` or at startup: a parse or validation error, or a cert, key or CA file that does not load (exit 2); or the environment cannot do what the config asks (exit 3, see "Exit codes"). `error` names the listener, field and line. | Fix the named field. [TBD-S1: common causes from notes/s1.md] |
| `config_deprecated` | warn | A v0 config file (`what`: `v0_file`) or a v0 env listener (`v0_env`) was read through the v0-compat path; `config_version` is 0. Logged each time the config is read (startup, `--check`, every reload). | Plan the move to a v1 file; see UPGRADE.md. |
| `admin_started` | info | The admin HTTP listener is up (transport and port). | Nothing. |
| `listener_started` | info | A listener is bound; its public summary and groups. | Check the groups match the profile you meant. |
| `ready` | info | Every listener is bound; `/ready` now returns 200. Carries the listener count and `generation`. | Nothing. |
| `stopping` | info | SIGTERM or SIGINT received: the listeners stop accepting, live connections get up to 10 seconds to end, the rest are closed (`conn_closed` with `closed_by` `shutdown`), then exit 0. | Nothing. |
| `fatal` | error | An error after `starting` (exit 1), for example a bind failure. A cert, key or CA file that does not load is refused before `starting`, as `config_error`. | Read `error`; check ports and permissions. |
| `tls_accepted` | info | An inbound handshake completed and the pin check passed: `tls_version`, `cipher`, `group`, `kex`, `server_sigalg`, `client_sigalg`, `crypto_profile` (the profile in use) and, when the client sent a certificate, `peer_key_alg`; with pinning on, `peer_pin_index` (the 1-based position of the `allowed_peers` entry that matched). The pin itself and the CN are not logged. `kex` is `pqc-hybrid` for every hybrid group (`SecP384r1MLKEM1024`, and `web-compatible`'s `X25519MLKEM768` and `SecP256r1MLKEM768`), `pqc` for a pure ML-KEM group, `classical` otherwise. | If `kex` is `classical`, that peer has no quantum resistance (LIMITS.md). |
| `tls_connected` | info | An outbound handshake completed and the pin check passed; same fields, about the remote server's certificate. | As above. |
| `tls_handshake_failed` | warn | An inbound handshake failed (chain did not verify, no common group, timeout). | Read `error`: it is the OpenSSL reason code (for a chain that did not verify, its verify code), or a profile check such as `GROUP_NOT_IN_PROFILE` or `CHAIN_SIGALG_NOT_IN_PROFILE`. |
| `peer_rejected` | warn | The peer's pin is not in `allowed_peers`; closed before any relay. Carries `reason`, `peer_pin` (the refused peer's full SPKI pin, which matched none of your entries) and `peer_key_alg`; no TLS facts, no CN. | Add the pin printed in `peer_pin` if this peer is expected. |
| `upstream_failed` | error | The upstream could not be reached; the client connection was closed. | Check the app is up and `upstream` is right. |
| `upstream_tls_failed` | warn | An outbound TLS connection to the remote side failed (dial, handshake or timeout). | Read `error`. |
| `conn_error` | error | A relayed connection ended with an error. | Read `error`. |
| `conn_closed` | info | A relayed connection ended: `bytes_in`, `bytes_out`, `duration_ms`, and `closed_by` (`peer`, `upstream`, `reload_revoked`, `max_age` or `shutdown`). | Nothing. |
| `reload_started` | info | A reload began: `trigger` is `sighup` or `watch`; `generation` is the number the new one would get. | Nothing. |
| `reload_ok` | info | The new generation serves new handshakes; live connections keep the one they were accepted under. `changed` lists the fields that changed (`listener[i].<field>`, `profiles`, `reload`), never their values. | Nothing. |
| `reload_failed` | error | The reload was refused as a whole; the previous generation (`generation`) keeps serving. | Fix the field named in `error`, run `--check`, then reload again. |
| `reload_requires_restart` | warn | The change touches a restart-only field (`listen`, `upstream`, `mode`, `server_name`, `crypto_profile`, `classical_fallback`; in a v0 file `profile`, `hybrid`), adds or removes a listener, or changes `admin`. Nothing was applied; the previous generation keeps serving. `changed` names the fields. | Restart to apply. |
| `peer_revoked` | warn | A reload removed a pin; each live connection that pin admitted is closed (`peer_pin_index_was`: the index it had; its `conn_closed` has `closed_by` `reload_revoked`). | Nothing, if intended. |
| `cert_expiring` | warn | An own certificate (`slot` `pq` or `classical`) has 30, 7 or 1 days or less left (`days_left`); once per threshold and certificate, checked at startup, after each reload and hourly. | Rotate the certificate and reload. |
| `log_field_refused` | error | A log call used an unregistered event or field; it was dropped. | Report it: it is a bug. |
| `python_log` | mapped | A message from a library (for example asyncio), at `warning` or above, with the library's level name (`warning`, `error`, `critical`); the first line of the message only, and an exception as its type. | Read `message`. |

## Exit codes

| code | meaning | what to do |
|---|---|---|
| 0 | Clean stop (SIGTERM/SIGINT), `--check` passed, `--version`, `--help`. | Nothing. |
| 1 | Fatal runtime error after start (for example a bind failure). See the `fatal` event. | Fix the cause; systemd restarts on this code. |
| 2 | Config error, at `--check` or at startup, including a cert, key or CA file that does not load. See the `config_error` event. | Fix the config; systemd does not restart on this code. |
| 3 | Environment unsupported: OpenSSL below 3.5.10 or a Python without `set_groups`, a profile algorithm the running OpenSSL lacks, or `LATTICE_KEM_MODE=768` with a profile that refuses it. Logged as `config_error`. | Use the released image. |
| 64 | Usage error (a bad command-line flag). The usage line goes to stderr; the argument itself is not shown. | Fix the command line. |

## Signals

SIGTERM and SIGINT stop accepting, give live connections up to 10 seconds (`SHUTDOWN_GRACE`, fixed in
v1, not a config key) to end, close the rest (`closed_by` `shutdown`) and exit 0. With no live
connection the exit is immediate.

SIGHUP reloads the config (CONFIG-REFERENCE.md, "Reload"); `systemctl reload` sends it. With
`reload.on_sighup = false` it is ignored. A SIGHUP that arrives before the listeners are up is
ignored, not fatal.

## Common problems

**A browser or curl lands on classical (`"kex":"classical"`), or is refused.** Browsers and curl
offer `X25519MLKEM768` (plus classical groups) by default, not `SecP384r1MLKEM1024`. Against `cnsa2`
with fallback off they share no group and are refused ("no common group"). With
`classical_fallback = true` they land on `secp384r1`. The local interop harness (`sidecar/interop/`)
shows both for curl and Firefox. For browsers and curl use `web-compatible`, whose
first group is `X25519MLKEM768`. If Chrome reports `ERR_CERT_AUTHORITY_INVALID` on a `web-compatible`
listener, check `web_pq_cert` (PROFILES.md, "Server certificate on web-compatible").
**A peer is refused with `CHAIN_SIGALG_NOT_IN_PROFILE`.** After the chain verifies, every signature in
it is checked against the profile's chain list. Under `cnsa2` that is `mldsa87` (plus ECDSA P-384 with
`classical_fallback = true`), so a chain with, say, an RSA or ECDSA P-256 intermediate is refused. Issue
the peer's chain with ML-DSA-87 throughout, or use a profile whose chain list allows it.

**A reload is refused, or a rotated certificate does not show up.** `reload_failed` names the field that
failed; `reload_requires_restart` names restart-only fields (restart to apply). The file watch covers
the certificate, key and trust files and the pin set of a pin file; inline lists and the rest of the
config file are not watched, so send SIGHUP after editing them. `/ready` and `/about` show the
`generation`: it goes up by one on every applied reload. Live connections keep the generation they were
accepted under.

**The container exits at once.** Read the last log line: `config_error` with exit 2 (a config, cert,
key or CA problem) or exit 3 (environment unsupported). Run the same image with `--check` to see it
without starting. Key files must be readable by uid/gid 10001.

**The HEALTHCHECK fails.** It asks `/ready` on the configured admin address. `/ready` is 503 until every
listener is bound: look for a `fatal` or `config_error` line. With admin `off` the check
passes without asking.
