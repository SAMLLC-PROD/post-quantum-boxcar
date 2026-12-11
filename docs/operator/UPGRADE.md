# Upgrading and rolling back post-quantum-boxcar

## Versions

- The release version is SemVer. The config schema version (`config_version`) and each built-in
  profile's `profile_version` are separate numbers, listed in the release notes.
- v1.x reads every v1 config and every v0 config.
- A patch or minor release never changes a built-in profile's algorithms without a new
  `profile_version` and a CHANGELOG line.

## Upgrade

1. Pull the new image by digest and run `verify.sh` on its release assets (INSTALL.md, step 2).
2. Run `--check` on your **existing** config with the **new** image.
3. Keep the previous digest and a copy of `/etc/lattice-sidecar/` (the upgrade script snapshots it).
4. Swap the image in the unit or compose file, restart, and wait for `/ready`.

The script does these steps and stops before the swap on any failure:

```sh
sh sidecar/packaging/upgrade/upgrade.sh --mode compose --compose-file DEPLOY/pair.yml \
   --release NEW_RELEASE_DIR --image <NEW_IMAGE>
sudo sh sidecar/packaging/upgrade/upgrade.sh --mode systemd --instance NAME --release NEW_RELEASE_DIR --image <NEW_IMAGE>
```

A new image that does not become ready is rolled back automatically.

## Rollback

Restore the previous digest and the config snapshot together. A release older than a config feature
cannot read it: a v1 config given to v0 exits 2 (unknown keys). That is expected.

```sh
sh sidecar/packaging/upgrade/rollback.sh --mode compose --compose-file DEPLOY/pair.yml
sudo sh sidecar/packaging/upgrade/rollback.sh --mode systemd --instance NAME
```

`rollback.sh` restores the last snapshot (config and image line together), checks that the old image
loads the restored config, swaps back and waits for `/ready`. Upgrade and rollback between two release
candidates, and from v0.1.0 to v1, are exercised by `sidecar/packaging/proofs/run-all.sh`.

## From v0

A v0 config file (no `config_version`) is read unchanged, and each read logs one `config_deprecated`
event (`what`: `v0_file`). The v0 env variables `LATTICE_SIDECAR_PROFILE` and `LATTICE_SIDECAR_HYBRID` work only on that v0 path.

What changes for a v0 user:
- A v0 file keeps v0's groups, including pure `MLKEM1024`, through `cnsa2-v0compat` (PROFILES.md). A v1
  file under `cnsa2` or `web-compatible` refuses pure `MLKEM1024`.
- Exit codes 3 (environment unsupported) and 64 (usage error) are new; v0 returned 2 for both, and
  echoed a bad argument. A cert, key or CA file that does not load is now `config_error`, exit 2,
  before `starting` (v0: `fatal`, exit 1).
- Logs: `peer_cn` is no longer logged; an accepted peer is logged by `peer_pin_index`, no longer by its
  full pin; `starting` reports `profiles` instead of `kem`; `conn_closed` has `duration_ms` (was `ms`)
  and `closed_by`; handshake events carry `crypto_profile`.
- Signals: SIGHUP reloads (v0: it ended the process); SIGTERM/SIGINT give live connections up to 10
  seconds (v0: no grace).
- `/about` and `/ready` have the v1 shape (CONFIG-REFERENCE.md, "Admin endpoints"); `stats.accepted`
  is renamed `handshakes`.
- The CLI, `--version` and the probe print the product name.


