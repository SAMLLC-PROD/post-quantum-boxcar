# Changelog

SemVer. The version is `lattice_sidecar.__version__`; the git tag is `sidecar-v<version>`. The config
schema version and the built-in profile versions are separate numbers and are listed per release. A
change to a built-in profile's algorithms always comes with a new `profile_version` and a line here.

## [1.0.0-rc1] (public preview, not released)

Preview: not 1.0, not externally audited, not for production yet. No signed release or published image
exists yet.

Versions: config schema **1** (v0 files still read); built-in profiles `cnsa2` **1**, `web-compatible`
**1**. Licence Apache-2.0.

### Changed from v0 (0.1.0)

Each line is a behaviour a v0 operator can see.

| # | change |
|---|---|
| 1 | Config files carry `config_version = 1`. A file without it is read as v0 and logs one `config_deprecated` event; v0 `profile = "hybrid"` maps to `cnsa2` + `classical_fallback = true`, `pqc-only` to `cnsa2` without fallback, with pure ML-KEM kept for v0 files (`cnsa2-v0compat`). A v1 file given to v0 exits 2. |
| 2 | `classical_fallback` is **off by default** (v0 `hybrid` had classical peers on by default). |
| 3 | Named crypto profiles per listener: `cnsa2`, `web-compatible`, custom `[profile.<name>]`; an algorithm the running OpenSSL lacks is a startup refusal, never silently dropped. |
| 4 | Pure `MLKEM1024` (no classical half) is **refused** under the built-in profiles (v0 `pqc-only` accepted it); only a custom profile with `allow_pure_pq = true` or a v0 file admits it. |
| 5 | The algorithm table is the sidecar's own (`lattice_sidecar/profiles/builtin.toml`); no external crypto module is read at run time (`LATTICE_CRYPTO_PY` goes away). |
| 6 | **OpenSSL floor 3.5.10** (CVE-2026-35190 is fixed in 3.5.10; v0's image ran 3.5.9). The image build fails below it; at startup a lower OpenSSL exits 3. |
| 7 | New exit codes: **exit 3** = environment unsupported (was 2); **exit 64** = usage error (argparse returned 2, which collided with a config error). |
| 8 | argparse no longer echoes an unknown command-line argument (a config value). |
| 9 | SIGHUP reloads certificates, keys, trust and pins without dropping live connections; a pin removed by reload closes that peer's live connections. `systemctl reload` sends SIGHUP. |
| 10 | Log fields: `peer_cn` is no longer logged; accepted peers carry `peer_pin_index` instead of `peer_pin`; `starting` lists `profiles` instead of `kem`; `conn_closed` reports `duration_ms` (was `ms`) and `closed_by`. |
| 11 | `/about` stats: `accepted` is renamed **`handshakes`** (it counted rejected peers too), `active` is new; `crypto_source` and `kem_mode` are dropped (`kem_mode` shown only when `LATTICE_KEM_MODE` is set); new `generation`, `last_reload`, `cert_days_left`. |
| 12 | Admin defaults to loopback `127.0.0.1:9901` (the v0 demo bound 0.0.0.0). |
| 13 | CLI name, probe name and demo compose project now print the product name from `lattice_sidecar/product.py` (v0 printed its own short name). |
| 14 | Image: runs read-only as uid 10001 with only a `/tmp` tmpfs writable; bytecode compiled at build; `EXPOSE` only documents 9901 (v0 exposed 8443 and 9443); the HEALTHCHECK follows the **configured** admin address (v0 hard-coded 127.0.0.1:9901), is silent, and passes when admin is `off` (a v1 config with no admin setting is the default `127.0.0.1:9901`, and is checked); labels `org.opencontainers.image.{title,version,revision,licenses}` and the OpenSSL version; bases pinned by digest. |
| 15 | New install paths: production compose examples (`packaging/compose/`), a systemd unit that runs the signed image (`packaging/systemd/`, LoadCredential, pre-flight `--check`). No native (non-container) install in v1. |
| 16 | Releases: `RELEASE-MANIFEST.json` signed with ML-DSA-87 **and** SLH-DSA-SHAKE-256s, `SHA384SUMS`, SPDX SBOM, source tarball; offline `verify.sh` (also inside the image: `--entrypoint release-verify`). |
| 17 | Upgrade and rollback scripts: verify, snapshot `/etc/lattice-sidecar/`, pre-flight `--check`, swap, wait for `/ready`; automatic rollback when the new image is not ready. |
| 18 | A `web-compatible` inbound listener serves its **classical** certificate; its ML-DSA certificate slot is opt-in with the new key `web_pq_cert = true` (env `LATTICE_SIDECAR_WEB_PQ_CERT`), and `starting` then carries a `warnings` entry (stock Chrome 158+ offers ML-DSA, is served the ML-DSA certificate and rejects it). Without the opt-in, `cert`/`key` on such a listener is a config error (exit 2). Key exchange and `cnsa2` unchanged. `RELEASE-MANIFEST.json` records the config schema versions read and the built-in profile versions (no longer `null`). |

### Fixed after the packaging review (2026-12-05)
- systemd: the `--check` pre-flight is the first step of `ExecStart=` (it was an `ExecStartPre=`), so a
  config error (exit 2), unsupported environment (3) or usage error (64) ends the unit with that code and
  is **not** restarted (`NRestarts=0`; it was restarted 4 times in 45 s).
- systemd: `SIDECAR_RUN_ARGS` is plain words only (letters, digits, blanks, `_./:=,@+-`), never globbed;
  anything else is exit 64 before anything runs.
- Image HEALTHCHECK: a v1 config with no admin setting is checked on the default `127.0.0.1:9901`; it
  used to pass without a check.
- Image: `openssl`, `libssl3`, `libcrypto3` and `ca-certificates` are pinned by file SHA-256 per arch
  (`packaging/image/apk-pins.txt`); they were version-bounded (`>=3.5.10`).
- `${CREDENTIALS_DIRECTORY}/pki_<file>` works in every path field, `trust` and `allowed_peers` included,
  and the systemd proof now uses it everywhere (the earlier note that v0 did not expand those two was wrong).

## [0.1.0] (local only, never published)

v0: CNSA 2.0 hybrid TLS 1.3 (`SecP384r1MLKEM1024`, ML-DSA-87) in front of or behind an unmodified app,
SHA-384 SPKI pinning before relay, JSON logs, `/health /ready /about`. Reviewed internally.
