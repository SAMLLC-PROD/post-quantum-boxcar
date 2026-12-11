# Sidecar image (ICD I-7). Build context = repo root. The image name comes from
# the ONE constant in sidecar/lattice_sidecar/product.py:
#   N=$(sh sidecar/product-name.sh)
#   V=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' sidecar/lattice_sidecar/__init__.py)
#   docker build -f sidecar/Dockerfile --target sidecar --build-arg PRODUCT_NAME=$N \
#     --build-arg VERSION=$V --build-arg REVISION=$(git rev-parse HEAD) -t $N:$V .
# A release build goes through sidecar/packaging/release/build-release.sh, which
# passes every arg and records the digests in RELEASE-MANIFEST.json (ICD I-10).
#
# No keys or certs are baked in: mount them read-only (sidecar/packaging/compose/).
# Runs as uid/gid 10001 with a read-only root filesystem: the only writable path
# it needs is a /tmp tmpfs (and nothing writes there today).
#
# PQC provider: OpenSSL >= 3.5.10 implements ML-KEM / ML-DSA and the RFC 10024
# hybrid groups natively; no liboqs / oqs-provider.
#
# Arch-neutral on purpose (S7 builds this file for linux/arm64 unchanged): the
# bases are pinned by their multi-arch INDEX digest, and nothing below names an arch.

# python:3.15-alpine3.23, index digest (amd64 + arm64), read 2026-12-04. It links
# OpenSSL 3.5.9 (ICD F7); the sidecar stage upgrades libssl3/libcrypto3 to >= 3.5.10.
ARG PYTHON_BASE=python:3.15-alpine3.23@sha256:32f06114a111c2467804d06194c5584f16804a78cfaf427fb1fcbb0b3391d0f1
# alpine:3.23, index digest, read 2026-12-04 (demo certgen only).
ARG ALPINE_BASE=alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2

FROM ${ALPINE_BASE} AS certgen
# Demo-only helper image: generates the ephemeral demo PKI at `compose up`.
RUN apk add --no-cache openssl
COPY sidecar/demo/gen-demo-pki.sh /usr/local/bin/gen-demo-pki.sh
ENTRYPOINT ["sh", "/usr/local/bin/gen-demo-pki.sh"]

FROM ${PYTHON_BASE} AS sidecar
# OpenSSL floor 3.5.10 (ICD I-2 rule 5, I-11; CVE-2026-35190 is fixed in 3.5.10).
# openssl, libssl3, libcrypto3 and ca-certificates are pinned by file SHA-256 for
# this arch (packaging/image/apk-pins.txt): fetched by name, refused unless every
# file name and digest matches the pin, then installed offline (apk still checks
# the Alpine signature). Python's ssl module and the openssl CLI (used by
# packaging/release/verify.sh inside the image) are then the same build. The guard
# fails the build below the floor, for either of them.
# OPENSSL_VERSION_INFO for OpenSSL 3 is (major, minor, 0, patch, status): 3.5.10 is
# (3, 5, 0, 10, 0), so the patch level is v[3], not v[2].
COPY sidecar/packaging/image/apk-pins.txt /tmp/apk-pins.txt
RUN set -e; a=$(apk --print-arch); mkdir /tmp/apk; cd /tmp/apk; \
    awk -v a="$a" '$1 == a { print $3 "  " $2 }' /tmp/apk-pins.txt > SHA256SUMS; \
    [ -s SHA256SUMS ] || { echo "apk-pins.txt has no pins for $a"; exit 1; }; \
    apk fetch --no-cache -q -o . $(sed 's/^[0-9a-f]*  \(.*\)-[^-]*-r[0-9]*\.apk$/\1/' SHA256SUMS); \
    sha256sum -c SHA256SUMS; \
    [ "$(ls *.apk | wc -l)" -eq "$(wc -l < SHA256SUMS)" ]; \
    apk add --no-cache --no-network /tmp/apk/*.apk; \
    cd /; rm -rf /tmp/apk /tmp/apk-pins.txt; \
    python -c "import ssl, sys; v = ssl.OPENSSL_VERSION_INFO; \
       sys.exit(0 if (v[0], v[1], v[3]) >= (3, 5, 10) and hasattr(ssl.SSLContext, 'set_groups') else \
       'need OpenSSL>=3.5.10 and ssl.SSLContext.set_groups, have ' + ssl.OPENSSL_VERSION)" \
    && openssl version | awk '{split($2, v, /[.-]/); if (!(v[1] > 3 || (v[1] == 3 && (v[2] > 5 || (v[2] == 5 && v[3] >= 10))))) { print "need openssl CLI >= 3.5.10, have " $2; exit 1 }}'
# The sidecar needs only the standard library: no pip packages in the image.
RUN addgroup -S -g 10001 sidecar && adduser -S -D -H -u 10001 -G sidecar sidecar
WORKDIR /app
COPY sidecar/lattice_sidecar /app/lattice_sidecar
COPY sidecar/packaging/image/healthcheck.py /app/healthcheck.py
COPY sidecar/packaging/release/verify.sh /usr/local/bin/release-verify
# The published release PUBLIC keys (none yet: keys/README.md). Never a private key.
COPY sidecar/packaging/release/keys/ /usr/local/share/sidecar-release-keys/
# Bytecode is compiled at build time: the root filesystem is read-only at run time.
RUN python -m compileall -q /app && chmod -R a-w /app && chmod 0555 /usr/local/bin/release-verify

# The labels read the ONE name constant and the ONE version string. Each build
# arg must equal the code's value (or be left empty, as the demo build does), so
# a label cannot drift from the code. OPENSSL_VERSION, when given, must equal
# the OpenSSL this image runs.
ARG PRODUCT_NAME
ARG VERSION=
ARG REVISION=unknown
ARG OPENSSL_VERSION=
RUN cd /app && python -c "import ssl, sys; from lattice_sidecar.product import PRODUCT_NAME as n; \
    from lattice_sidecar import __version__ as v; o = ssl.OPENSSL_VERSION.split()[1]; \
    sys.exit('build with --build-arg PRODUCT_NAME=' + n if n != '${PRODUCT_NAME}' else \
             'build with --build-arg VERSION=' + v + ' (or leave it empty)' if '${VERSION}' not in ('', v) else \
             'OPENSSL_VERSION arg ${OPENSSL_VERSION} but the image runs ' + o if '${OPENSSL_VERSION}' not in ('', o) else 0)"
# .source is added when the repository is public (ICD I-7). The OpenSSL label key
# is an interface identifier kept from v0 (like LATTICE_SIDECAR_* and /etc/lattice-sidecar/).
LABEL org.opencontainers.image.title="${PRODUCT_NAME}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      io.lattice.openssl="${OPENSSL_VERSION}"
# LATTICE_SIDECAR_CONFIG is deliberately NOT set: config.py already reads
# /etc/lattice-sidecar/sidecar.toml when it exists, and setting the variable here
# made env-only mode (no file mounted) fail with "No such file or directory".
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
# Documentation only: the admin port. Listener ports are whatever the config says.
EXPOSE 9901
# /ready on the CONFIGURED admin address; exit 0 without a check when admin is
# off. Silent: the address is a config value (ICD I-4). See healthcheck.py.
HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=5 \
    CMD ["python", "/app/healthcheck.py"]
ENTRYPOINT ["python", "-m", "lattice_sidecar"]
