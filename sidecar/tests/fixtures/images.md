# Test images

## Reference test image

| | |
|---|---|
| tag | `sidecar-test:local` (local only, never pushed) |
| image id | `sha256:77b3e70285a67dd9f3cb33c3a04ff1b16857187702710ec34e4ea865661fb13a` |
| recipe | [`test-image/Dockerfile`](test-image/Dockerfile) |
| base | `python:3.15-alpine3.23@sha256:32f06114a111c2467804d06194c5584f16804a78cfaf427fb1fcbb0b3391d0f1` (local id `sha256:d67a200cf258…`) |
| arch | linux/amd64 |
| Python | 3.15.2 (`ssl.SSLContext.set_groups` present) |
| OpenSSL (CLI and Python's `ssl`) | 3.5.10 (1 Dec 2026): `openssl-3.5.10-r0`, `libssl3-3.5.10-r0`, `libcrypto3-3.5.10-r0` |
| Python packages | pytest 9.2.0, cryptography 51.0.0 (cffi 2.1.1, pluggy 1.7.0, iniconfig 2.3.1, packaging 26.4, Pygments 2.21.0, pycparser 3.12) |
| CA bundle | `ca-certificates-20261020-r0` |

The base image alone links Python to OpenSSL **3.5.9**. `apk add openssl` upgrades `libssl3` and
`libcrypto3` to 3.5.10 or later, so the reference image is above the floor. The recipe asserts that at
build time (it decodes `OPENSSL_VERSION_NUMBER`: on OpenSSL 3, `OPENSSL_VERSION_INFO[:3]` reads 3.5.10
as `(3, 5, 0)`). apk and pip are not byte-reproducible, so a rebuild gives a different image id; the
id above is the maintainer's local build.

How to run the suite in it, from the repository root (this is what CI does):

```sh
docker build -t sidecar-test:local sidecar/tests/fixtures/test-image
docker run --rm --network none -v "$PWD:/src:ro" --tmpfs /w:exec sidecar-test:local \
  sh /src/sidecar/tests/fixtures/test-image/run.sh
```

The repository is mounted read-only; `run.sh` copies `sidecar/` to a tmpfs and reads `docs/` in place,
so the doc-vs-code tests (`tests/test_docs*.py`) run instead of skipping.

## ARM64

Build the same recipe for `linux/arm64` (`sidecar/build/test-arch.sh`, or `docker buildx bake -f
sidecar/build/docker-bake.hcl test`) and run it the same way. Under QEMU emulation the suite takes
roughly eight times as long as natively.

## Images the demo and fixtures use

| image | used by | network to get it |
|---|---|---|
| `python:3.15-alpine3.23` | sidecar image (`sidecar/Dockerfile`), test image | base image pull |
| `alpine:3.23` | demo certgen stage, `sidecar-verify-tools:local` | base image pull |
| `traefik/whoami:v1.11` | demo `app` | base image pull |
| `sidecar-verify-tools:local` | `demo/verify-tcp.sh` (alpine + openssl, tcpdump, curl) | built by verify-tcp.sh if missing (apk) |
