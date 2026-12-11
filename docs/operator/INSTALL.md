# Installing post-quantum-boxcar

post-quantum-boxcar runs as a container image, under Docker, Podman, Docker Compose or systemd. There is
no native install (LIMITS.md item 13).

## 1. What you need

- Linux on x86-64 or ARM64. The full test suite has passed on x86-64, on ARM64 under QEMU emulation and
  natively on one ARM64 board (a Raspberry Pi 400). Broader native ARM64 testing is on the roadmap to 1.0.
- Docker with the compose v2 plugin. The install paths were tested with Docker 29. Podman is supported by
  the systemd drop-in `sidecar/packaging/systemd/podman.conf` but has not been tested yet.
- Key material for each listener: an ML-DSA-87 certificate and key for `cnsa2`, or a classical
  certificate for an inbound `web-compatible` listener (PROFILES.md). The image holds no keys.

## 2. Get and verify the release

Always verify before you run.

1. Download the release assets: `RELEASE-MANIFEST.json`, its two signatures
   (`.mldsa87.sig`, `.slhdsa.sig`) and `SHA384SUMS`.
2. Check the public-key fingerprints against the ones published with the release.
   **Preview:** no signed release exists yet. The release keys are generated and held offline by the
   maintainer and are published with the first signed release (`sidecar/packaging/release/keys/`).
3. Run `verify.sh`. It checks both signatures and every digest offline:
   `sh sidecar/packaging/release/verify.sh RELEASE_DIR --image <IMAGE> --expect-mldsa-fpr <fpr> --expect-slhdsa-fpr <fpr>`.
   The last line is `VERIFIED <name> <version>` with exit 0, or it ends in `FAILED` with exit 1. It needs
   OpenSSL 3.5 or later; see `sidecar/packaging/README-install.md`, section 0, for running it from an image.
4. Pull the image **by digest** from the manifest:
   `docker pull <REGISTRY>/post-quantum-boxcar@sha256:<index digest>`
   **Preview:** no image is published yet (GHCR is planned). Until then, build the image from source:
   `docker build -f sidecar/Dockerfile --target sidecar --build-arg PRODUCT_NAME=post-quantum-boxcar -t post-quantum-boxcar:dev .`

## 3. Write the config

Put the config at `/etc/lattice-sidecar/sidecar.toml` and key material under `/etc/lattice-sidecar/pki/`
on the host; both are mounted read-only. A minimal inbound `cnsa2` listener:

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

Every key is in CONFIG-REFERENCE.md.
Worked examples: `sidecar/packaging/examples/inbound.toml` and `outbound.toml`. To try things with a
throwaway PKI (never for production): `sidecar/packaging/examples/gen-test-pki.sh`.

## 4. Pre-flight

```sh
docker run --rm --read-only --user 10001 \
  -v /etc/lattice-sidecar:/etc/lattice-sidecar:ro \
  post-quantum-boxcar@sha256:<digest> --check
```

Exit 0 means the config was read and every certificate and key loaded. Exit 2 is a config error, and
exit 3 means the environment is unsupported: OpenSSL or Python too old, or an algorithm the running
OpenSSL lacks (TROUBLESHOOTING.md, "Exit codes").

## 5. Run it

### Docker Compose

`sidecar/packaging/compose/` has `inbound.yml`, `outbound.yml` and `pair.yml` (both ends on one host, to
try a link end to end). Copy the file, the example config and `sidecar/packaging/examples/env.example`
(as `.env`, with `SIDECAR_IMAGE=<IMAGE>`) into a deploy directory, then:

```sh
docker compose -f pair.yml run --rm inbound --check
docker compose -f pair.yml up -d
```

The image's HEALTHCHECK asks `/ready` on the configured admin address, so `docker inspect` reports
`healthy` once every listener is bound.

### systemd

The unit `post-quantum-boxcar@.service` runs the signed image. Instance `%i` reads `/etc/lattice-sidecar/%i.toml`.
It runs `--check` before start and does not restart on exit codes 2, 3 or 64. `systemctl reload`
sends SIGHUP, which reloads the config (CONFIG-REFERENCE.md, "Reload"); a change to a restart-only
field needs `systemctl restart`.
Render and install the unit with `sidecar/packaging/systemd/render-unit.sh`. Key files are handed over
with `LoadCredential=`: in the instance config, name them `${CREDENTIALS_DIRECTORY}/pki_<file>`. The full
steps are in `sidecar/packaging/README-install.md`, section (c).

## 6. Check you get a post-quantum connection

1. `curl -s 127.0.0.1:9901/ready` returns `{"ready":true,...}`.
2. Connect a client that offers the profile's group, for example
   `openssl s_client -groups SecP384r1MLKEM1024 -connect <host>:9443` (OpenSSL 3.5 or later).
3. The log shows `tls_accepted` with `"kex":"pqc-hybrid"` and `"group":"SecP384r1MLKEM1024"`.
   If it shows `"kex":"classical"`, the client offered no post-quantum group that this listener
   accepts. The usual cause is the client default: OpenSSL 3.5, Chrome and Firefox offer
   `X25519MLKEM768`, which `cnsa2` does not accept (it is ML-KEM-768; `web-compatible` accepts it), and
   so land on classical `secp384r1` against a `cnsa2` listener with classical fallback on (with fallback
   off the handshake fails). Give the client the profile's group (as in step 2,
   or `curl --curves SecP384r1MLKEM1024`). Only if it then still shows `classical` did the client offer
   no post-quantum group at all.


## Try it locally first

The repository has a one-command demo with a throwaway PKI. See [the sidecar README](../../sidecar/README.md), "One-command demo".
