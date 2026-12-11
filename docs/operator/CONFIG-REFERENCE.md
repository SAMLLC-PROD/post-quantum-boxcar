# post-quantum-boxcar: configuration reference

A config is one TOML file, or a single listener from environment variables, or both (the env listener
comes after the file's listeners). Values are **paths, never inline key material**: an inline PEM is
refused before and after `${VAR}` expansion. Unknown keys are refused by count and line, without their
names. One bad listener stops startup: no listener starts (exit 2).

Default file: `/etc/lattice-sidecar/sidecar.toml`, or the path in `LATTICE_SIDECAR_CONFIG`.
Validate any change with `--check` before you apply it.

## Schema versions

- `config_version = 1` marks a v1 file. A file without it is read as a **v0 file**, unchanged, and
  logs a `config_deprecated` event each time it is read (`what`: `v0_file`; a v0 env listener:
  `v0_env`). See UPGRADE.md.
- v0's `profile = "hybrid"` (or no profile) is read with the internal built-in `cnsa2-v0compat` (v0's
  lists, including pure `MLKEM1024`) with fallback on; `profile = "pqc-only"` with fallback off. So v0's
  pure `MLKEM1024` acceptance is kept for v0 files only (PROFILES.md). The listener keeps its v0 name:
  `starting`, `/about` (`profiles` and the listener's `profile`) and the handshake events'
  `crypto_profile` show `hybrid` or `pqc-only`; the listener's algorithm description in `/about`
  (`crypto`) shows `"profile":"cnsa2-v0compat"`.

## Field reference

Kinds: `enum`, `bool`, `int_range` (these may be printed in logs and `/about`), and `string`, `path`,
`path_list`, `pin_list`, `addr` (these are not printed as config values). An `allowed_peers` entry is
not printed: an accepted peer is logged by the index of its entry (`peer_pin_index`, SECURITY.md,
"What is logged"). Of an `addr`, the transport and port are printed, not the host or path.
`crypto_profile` is a `string`: a custom profile's name is never printed (it shows as `custom[i]`); a
built-in profile's name is reported in `starting`, in `/about` and in the handshake events
(`crypto_profile`) as the profile in use, not as the config value. The kind column is checked against
the field registry by the doc test. "Reload" says whether a change applies on reload (SIGHUP, or the
file watch) without a restart (yes), or is refused with `reload_requires_restart` (restart).

| key | kind | env variable | default | reload | notes |
|---|---|---|---|---|---|
| `config_version` | int_range | - | none (missing = v0 file) | restart | v1 files: `1`. |
| `admin.listen` | addr | `LATTICE_SIDECAR_ADMIN` | `127.0.0.1:9901` in v1 files | restart | `host:port`, or `off`. |
| `reload.on_sighup` | bool | - | `true` | yes | |
| `reload.watch_files` | bool | `LATTICE_SIDECAR_RELOAD_WATCH` | `false` | yes | Polls the content hash of the `cert`, `key`, `classical_cert`, `classical_key` and `trust` files. For a listener whose `allowed_peers` is a pin file it compares the loaded pin set, not the file's hash: an edit that leaves the pin set the same (a comment, a reordering) does not reload. Inline `allowed_peers` lists in the TOML file are not watched: send SIGHUP or restart. See "Reload" below. |
| `reload.watch_interval` | int_range | - | `30` | yes | Seconds, 5..3600. |
| `listener.name` | string | `LATTICE_SIDECAR_NAME` | none | yes | Duplicate check only; never printed. |
| `listener.mode` | enum | `LATTICE_SIDECAR_MODE` | `inbound` | restart | `inbound` or `outbound`. |
| `listener.listen` | addr | `LATTICE_SIDECAR_LISTEN` | required | restart | `host:port` or `unix:/path`. |
| `listener.upstream` | addr | `LATTICE_SIDECAR_UPSTREAM` | required | restart | `host:port` or `unix:/path`. |
| `listener.crypto_profile` | string | `LATTICE_SIDECAR_CRYPTO_PROFILE` | `cnsa2` | restart | `cnsa2`, `web-compatible`, `custom:<name>`. See PROFILES.md. |
| `listener.classical_fallback` | bool | `LATTICE_SIDECAR_CLASSICAL_FALLBACK` | `false` | restart | See LIMITS.md item 4. |
| `listener.cert` | path | `LATTICE_SIDECAR_CERT` | none | yes | PQ identity slot. |
| `listener.key` | path | `LATTICE_SIDECAR_KEY` | none | yes | PQ identity slot. Encrypted keys are refused. |
| `listener.classical_cert` | path | `LATTICE_SIDECAR_CLASSICAL_CERT` | none | yes | Classical identity slot. |
| `listener.classical_key` | path | `LATTICE_SIDECAR_CLASSICAL_KEY` | none | yes | Classical identity slot. |
| `listener.web_pq_cert` | bool | `LATTICE_SIDECAR_WEB_PQ_CERT` | `false` | yes | `web-compatible` (or a custom profile based on it) inbound only. Off: the listener serves its classical certificate, and setting `cert`/`key` is a config error. On: the PQ identity slot is served too, so a client that offers ML-DSA (stock Chrome 158+ does) is sent the ML-DSA certificate and refuses it unless it trusts your ML-DSA CA; `starting` then carries a warning. Refused on outbound listeners and under `cnsa2`. See PROFILES.md, "Server certificate on web-compatible". |
| `listener.trust` | path_list | `LATTICE_SIDECAR_TRUST` | none | yes | CA files, or `"system"` (web-compatible outbound only). |
| `listener.allowed_peers` | pin_list | `LATTICE_SIDECAR_ALLOWED_PEERS` | none (no pinning) | yes | SHA-384 SPKI pins, file or list. Leave the key out (or `LATTICE_SIDECAR_ALLOWED_PEERS` unset) for no pinning. An empty allowlist is an error: a pin file with no pins, `allowed_peers = []`, `allowed_peers = ""`, a `${VAR}` that expands to nothing, and `LATTICE_SIDECAR_ALLOWED_PEERS` set but empty are all refused as a config error. This is the one environment variable where set-but-empty is not the same as unset. |
| `listener.server_name` | string | `LATTICE_SIDECAR_SERVER_NAME` | the upstream host | restart | Outbound only. |
| `listener.handshake_timeout` | int_range | - | `10` | yes | Seconds, 1..120. |
| `listener.max_connection_age` | int_range | `LATTICE_SIDECAR_MAX_CONNECTION_AGE` | `0` (off) | yes | Seconds. Closes a link after this age. |
| `listener.profile` | enum | `LATTICE_SIDECAR_PROFILE` | `hybrid` | restart | **v0 files only.** `hybrid` or `pqc-only`. |
| `listener.hybrid` | bool | `LATTICE_SIDECAR_HYBRID` | `on` | restart | **v0 files only.** |
| `profile.*.base` | enum | - | required | yes | `cnsa2` or `web-compatible`. |
| `profile.*.groups` | enum | - | from `base` | yes | Each name is checked against the running OpenSSL. |
| `profile.*.sigalgs` | enum | - | from `base` | yes | As above. |
| `profile.*.ciphersuites` | enum | - | from `base` | yes | As above. |
| `profile.*.allow_pure_pq` | bool | - | `false` | yes | Admits `MLKEM*` groups with no classical half. |
| `env.LATTICE_SIDECAR_CONFIG` | path | `LATTICE_SIDECAR_CONFIG` | `/etc/lattice-sidecar/sidecar.toml` | restart | Env only. |

In a v0 file `admin.listen` has no default: no admin listener unless it is set. `LATTICE_KEM_MODE` is
not a config key: `768` refuses every listener on `cnsa2` or a v0 file (exit 3), `web-compatible` is
not affected.

## Environment-only listener

With no file, or in addition to one, a single listener can come from `LATTICE_SIDECAR_*` variables
(see the env column above). Setting a v0 variable (`_PROFILE`, `_HYBRID`) together with a v1 variable
is a config error. `${VAR}` is expanded once inside the file.

Variables that start with `LATTICE_SIDECAR_TEST` are for the test suite only; never set them in
production.

## Reload

A reload is triggered by SIGHUP (unless `reload.on_sighup = false`) or, with `reload.watch_files =
true`, by the file watch, which polls every `watch_interval` seconds. The watch reloads on a change of
the content (SHA-384) of a `cert`, `key`, `classical_cert`, `classical_key` or `trust` file, or, for a
listener whose `allowed_peers` is a pin file, on a change of the loaded pin set (the config is loaded
again to compare; the pin file is not hashed, so an edit that leaves the pin set the same, such as a
comment or a reordering, does not reload). Inline `allowed_peers` lists in the TOML file are not
watched, and neither is the rest of the config file: after editing them, send SIGHUP or restart. A
reload, however triggered, reads the whole config again and checks it as a whole:

- One error refuses the whole reload (`reload_failed`); the previous generation keeps serving (FC7).
- A change to a field marked "restart" above, a listener added or removed, or a change of `admin`, is
  refused with `reload_requires_restart`; nothing is applied.
- Otherwise every listener's TLS context is rebuilt and swapped in at once (`reload_ok`, the
  `generation` counter goes up by one; `/ready` and `/about` show it). New handshakes use the new
  generation; a live connection keeps the one it was accepted under, so a cert, key or trust change
  does not drop it (LIMITS.md item 8).
- A pin removed from `allowed_peers` closes the live connections it admitted (`peer_revoked`, then
  `conn_closed` with `closed_by` `reload_revoked`; FC8).

Run `--check` on the new config before you reload.

## Admin endpoints

Plain HTTP, GET and HEAD only, loopback by default.

| path | returns |
|---|---|
| `/health` | 200 `{"status":"ok"}` while the process is up. |
| `/ready` | 200 `{"ready":true,"generation":N}` when every listener is bound; else 503 with `"ready":false`. |
| `/about`, `/version` | name, version, OpenSSL version, profiles, per-listener public summary, counters, generation, last reload, days to cert expiry. |

