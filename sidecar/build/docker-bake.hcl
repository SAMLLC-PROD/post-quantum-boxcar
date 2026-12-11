# Multi-arch build of the ONE sidecar image (ICD I-11, owner S7). Run from the
# repo root (build context = repo root, like sidecar/Dockerfile expects):
#
#   eval "$(sh sidecar/product-name.sh env | sed 's/^/export /')"
#   docker buildx bake -f sidecar/build/docker-bake.hcl            # sidecar + certgen + guard + test, both arches
#   docker buildx bake -f sidecar/build/docker-bake.hcl guard      # OpenSSL floor on each arch
#
# The image name comes from sidecar/lattice_sidecar/product.py through
# product-name.sh (IMAGE_NAME, CERTGEN_IMAGE_NAME, PRODUCT_NAME): it is never
# written here. sidecar/Dockerfile is S6's and is NOT edited: its bases are
# pinned from here with named build contexts, which replace the `FROM` image
# with the digest below for every platform. An index digest names one manifest
# per arch; the per-arch digests it resolves to are recorded in
# sidecar/build/bases.lock and checked by sidecar/build/check-bases.sh.
#
# Nothing here pushes. Outputs default to the build cache only; the scripts
# pass --load (one platform) or an OCI tarball (both). Publishing is S6's
# (GHCR, signed manifest, ICD I-10) and needs the maintainer.

variable "PRODUCT_NAME" { default = "" }
variable "IMAGE_NAME" { default = "" }
variable "CERTGEN_IMAGE_NAME" { default = "" }
# Tag suffix for local tags, e.g. "s7-arm64". Never a release version.
variable "TAG" { default = "s7" }
variable "TEST_IMAGE" { default = "sidecar-test:s7" }
# The reference test image recipe: S0's sidecar/tests/fixtures/test-image/Dockerfile
# (relative to the "test" target's context). S0 fixed its OpenSSL check with
# ICR-1-S7 / ICR-4-S6, so S7's temporary copy (sidecar/build/test-image.Dockerfile)
# was removed in the RC1 close-out (2026-12-08).
variable "TEST_DOCKERFILE" { default = "Dockerfile" }

# Bases, pinned by index digest (read with `docker buildx imagetools inspect`
# on 2026-12-04; per-arch manifests in bases.lock).
variable "PYTHON_BASE" {
  default = "docker-image://python:3.15-alpine3.23@sha256:32f06114a111c2467804d06194c5584f16804a78cfaf427fb1fcbb0b3391d0f1"
}
variable "ALPINE_BASE" {
  default = "docker-image://alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2"
}

variable "PLATFORMS" { default = "linux/amd64,linux/arm64" }

# The floor (ICD I-11): OpenSSL >= 3.5.10, CPython with ssl.SSLContext.set_groups.
variable "OPENSSL_FLOOR" { default = "3.5.10" }

function "platforms" {
  params = [s]
  result = split(",", s)
}

group "default" {
  targets = ["sidecar", "certgen", "guard", "test"]
}

target "_named" {
  args = {
    PRODUCT_NAME = PRODUCT_NAME != "" ? PRODUCT_NAME : "set-PRODUCT_NAME-from-product-name.sh"
  }
  platforms = platforms(PLATFORMS)
}

target "sidecar" {
  inherits = ["_named"]
  context = "."
  dockerfile = "sidecar/Dockerfile"
  target = "sidecar"
  contexts = {
    "python:3.15-alpine3.23" = PYTHON_BASE
  }
  tags = IMAGE_NAME != "" ? ["${IMAGE_NAME}:${TAG}"] : []
}

target "certgen" {
  inherits = ["_named"]
  context = "."
  dockerfile = "sidecar/Dockerfile"
  target = "certgen"
  contexts = {
    "alpine:3.23" = ALPINE_BASE
  }
  tags = CERTGEN_IMAGE_NAME != "" ? ["${CERTGEN_IMAGE_NAME}:${TAG}"] : []
}

# The OpenSSL floor, run on each arch against the image S6's Dockerfile builds
# (the Dockerfile's own guard is S6's; this one does not depend on it).
target "guard" {
  inherits = ["_named"]
  context = "sidecar/build"
  dockerfile = "guard.Dockerfile"
  contexts = {
    sidecar = "target:sidecar"
  }
  args = {
    OPENSSL_FLOOR = OPENSSL_FLOOR
  }
  output = ["type=cacheonly"]
}

# The reference test image (S0's recipe, sidecar/tests/fixtures/test-image/,
# already pinned by index digest in its FROM) for each arch.
target "test" {
  context = "sidecar/tests/fixtures/test-image"
  dockerfile = TEST_DOCKERFILE
  platforms = platforms(PLATFORMS)
  tags = [TEST_IMAGE]
}
