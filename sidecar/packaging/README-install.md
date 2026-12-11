# Install, verify, upgrade, roll back

The packaging for the sidecar (ICD I-7, I-10). `<IMAGE>` below is the image **by digest**, as the verified
release manifest gives it: `<REGISTRY>/<IMAGE_NAME>@sha256:<digest>` (the image name comes from
`lattice_sidecar/product.py`: `sh sidecar/product-name.sh image`). `<UNIT>` is the systemd unit,
`sh sidecar/product-name.sh env | grep SYSTEMD_UNIT`. Operator documentation proper is S8's
(`docs/operator/`); this file is the install contract those docs are written from.

There are three install paths. Every one runs `--check` before it starts the sidecar, and every one
runs the same image read-only as uid 10001 with no capabilities. There is no native (non-container)
install in v1 (ICD I-7).

## 0. Verify the release first

A release directory holds `RELEASE-MANIFEST.json`, `RELEASE-MANIFEST.json.mldsa87.sig` (ML-DSA-87),
`RELEASE-MANIFEST.json.slhdsa.sig` (SLH-DSA-SHAKE-256s), `SHA384SUMS`, `SBOM.spdx.json` and the source
tarball. Check both signatures and every digest, offline:

```sh
sh sidecar/packaging/release/verify.sh RELEASE_DIR --image <IMAGE> \
   --expect-mldsa-fpr <published ML-DSA-87 fingerprint> --expect-slhdsa-fpr <published SLH-DSA fingerprint>
```

It needs OpenSSL ≥ 3.5 (ML-DSA, SLH-DSA). Ubuntu 24.04 ships 3.0: then run it from an image you already
trust (an earlier verified release), which carries OpenSSL ≥ 3.5.10, this script and the published
public keys:

```sh
docker run --rm --network none -v "$PWD/RELEASE_DIR:/r:ro" --entrypoint release-verify <EARLIER_IMAGE> /r
```

The last line is `VERIFIED <name> <version>` and the exit code is 0, or it ends in `FAILED` with exit 1.
Both signatures are required. The public keys and their SHA-384 fingerprints are in
`sidecar/packaging/release/keys/` (the maintainer publishes them with the first signed release).

## Files every path uses

- **config**: a TOML file (ICD I-1). Examples: `examples/inbound.toml`, `examples/outbound.toml`. Admin
  (`/health /ready /about`) on `127.0.0.1:9901`, never published.
- **key material**: files only, mounted read-only (compose, docker run) or handed over with
  `LoadCredential=` (systemd). They must be readable by uid/gid 10001:
  `sudo chown -R 10001:10001 pki && sudo chmod 0400 pki/*.key`.
  `examples/gen-test-pki.sh` makes a throwaway set to try things with (never for production).

## (a) docker run

```sh
docker run --rm --network none --read-only --user 10001:10001 --cap-drop ALL \
  --security-opt no-new-privileges \
  -v "$PWD/sidecar.toml:/etc/lattice-sidecar/sidecar.toml:ro" -v "$PWD/pki:/etc/lattice-sidecar/pki:ro" \
  <IMAGE> --check                                    # pre-flight: exit 0 = OK, 2 = config error
docker run -d --name sidecar --restart unless-stopped --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m --user 10001:10001 --cap-drop ALL \
  --security-opt no-new-privileges \
  -v "$PWD/sidecar.toml:/etc/lattice-sidecar/sidecar.toml:ro" -v "$PWD/pki:/etc/lattice-sidecar/pki:ro" \
  -p 9443:9443 --network <the app's network> <IMAGE>
docker inspect --format '{{.State.Health.Status}}' sidecar    # healthy = /ready answered 200
docker logs sidecar | grep tls_accepted                       # "group":"SecP384r1MLKEM1024", ...
```

## (b) docker compose

`compose/inbound.yml` (one inbound sidecar), `compose/outbound.yml` (one outbound sidecar),
`compose/pair.yml` (both, on one host, to try a link end to end). Copy the file, the example config(s)
and `examples/env.example` into a deploy directory, name the env file `.env` and set
`SIDECAR_IMAGE=<IMAGE>` in it. Each file's header lists its commands; for the pair:

```sh
docker compose -f pair.yml run --rm inbound --check
docker compose -f pair.yml run --rm outbound --check
docker compose -f pair.yml up -d
curl http://127.0.0.1:18080/          # the app answers over the PQC link
docker compose -f pair.yml logs inbound | grep tls_accepted
```

## (c) systemd

The unit runs the signed image under docker (podman: `systemd/podman.conf`, not yet proven).

```sh
sudo useradd --system --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin "$(sh sidecar/product-name.sh)"
sudo usermod -aG docker "$(sh sidecar/product-name.sh)"
sudo sh sidecar/packaging/systemd/render-unit.sh /etc/systemd/system && sudo systemctl daemon-reload
# per instance NAME:
sudo install -d -m 0755 /etc/lattice-sidecar && sudo install -d -m 0700 /etc/lattice-sidecar/pki/NAME
sudo cp pki/* /etc/lattice-sidecar/pki/NAME/         # root-owned is fine: LoadCredential hands them over
sudo cp sidecar.toml /etc/lattice-sidecar/NAME.toml  # paths: ${CREDENTIALS_DIRECTORY}/pki_<file>
echo "SIDECAR_IMAGE=<IMAGE>" | sudo tee /etc/lattice-sidecar/NAME.env
sudo systemctl enable --now "$(sh sidecar/product-name.sh)@NAME"   # returns once /ready is 200
journalctl -u "$(sh sidecar/product-name.sh)@NAME" | grep tls_accepted
```

In the instance config, key files are named `${CREDENTIALS_DIRECTORY}/pki_<file>` (systemd loads the
directory `/etc/lattice-sidecar/pki/NAME/` as credentials `pki_<file>`), for example
`key = "${CREDENTIALS_DIRECTORY}/pki_server-mldsa87.key"`. That works in every path field, `trust` and
`allowed_peers` included. The unit:
- pre-flights with `--check` (same image, same config, same credentials, no network) as the first
  step of `ExecStart=`, so a failed pre-flight's exit code is the unit's;
- runs with the host network (`SIDECAR_NETWORK=` in `NAME.env` changes it), read-only, uid 10001, no
  capabilities. A listener on a port below 1024 needs `SIDECAR_RUN_ARGS=--cap-add NET_BIND_SERVICE`
  (`SIDECAR_RUN_ARGS` is plain words: letters, digits, blanks and `_./:=,@+-`, no quotes; anything else
  stops the unit with exit 64);
- is "started" only when `/ready` answers 200 (or admin is off);
- restarts on a runtime failure (exit 1) but **not** on exit 2 (config), 3 (environment) or 64 (usage);
- reloads with `systemctl reload` (SIGHUP, ICD I-9);
- is hardened (`systemd-analyze security` score in `results/s6/`). The hardening confines
  the docker client process; the sidecar's own confinement is the `docker run` flags.

## Upgrade and roll back (ICD I-10)

```sh
sh sidecar/packaging/upgrade/upgrade.sh --mode compose --compose-file DEPLOY/pair.yml \
   --release NEW_RELEASE_DIR --image <NEW_IMAGE> [--expect-mldsa-fpr ... --expect-slhdsa-fpr ...]
sh sidecar/packaging/upgrade/rollback.sh --mode compose --compose-file DEPLOY/pair.yml
sudo sh sidecar/packaging/upgrade/upgrade.sh --mode systemd --instance NAME --release NEW_RELEASE_DIR --image <NEW_IMAGE>
sudo sh sidecar/packaging/upgrade/rollback.sh --mode systemd --instance NAME
```

`upgrade.sh`: verify the release (and that `<NEW_IMAGE>` is the manifest's image) → snapshot the config
directory and the image line → `--check` the existing config with the new image → swap → wait for
`/ready`. A failure before the swap changes nothing; a new image that does not get ready is rolled back
automatically. `rollback.sh` restores the last snapshot (config and image line together), checks that the
old image loads the restored config, swaps back and waits for `/ready`. Snapshots hold the whole config
directory, key files included, in a 0700 state directory (`/var/lib/<name>/NAME/` for systemd,
`DEPLOY/.sidecar-state/` for compose); the newest five are kept.

A v1 config given to v0 (0.1.0) exits 2: v0 refuses the unknown keys (ICD I-1). Rolling back across that
line means restoring the snapshot, which `rollback.sh` does.

## Release (maintainers)

```sh
bash sidecar/packaging/release/build-release.sh --out RELEASE_DIR          # image, tarball, SBOM, manifest, SHA384SUMS
sh sidecar/packaging/release/sign.sh RELEASE_DIR --mldsa-key K1 --slhdsa-key K2   # maintainer, offline keys
sh sidecar/packaging/release/verify.sh RELEASE_DIR
```

Signing with the real release keys is the maintainer's step on their own machine (ICD I-10); no private key
is ever in this repository, an image or CI. `sign.sh` refuses a key inside a git work tree, a key readable
by group or others, and a key of the wrong algorithm, and verifies both signatures before it returns.
Nothing here pushes or tags anything.
