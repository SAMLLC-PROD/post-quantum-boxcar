# The reference test image (ICD I-12; conformance C1 runs the suite in it).
# Recipe of the image tagged `sidecar-test:local` (see ../images.md for its id and
# the exact package versions it holds). Base pinned by digest. Building it needs
# the network (apk + pip); running the suite in it does not (--network none).
#   docker build -t sidecar-test:local sidecar/tests/fixtures/test-image
FROM python:3.15-alpine3.23@sha256:32f06114a111c2467804d06194c5584f16804a78cfaf427fb1fcbb0b3391d0f1
# `apk add openssl` also upgrades libssl3/libcrypto3, so Python's ssl module links
# the same OpenSSL as the CLI. The floor (ICD I-11) is checked at build time.
# OpenSSL 3 encodes OPENSSL_VERSION_NUMBER as 0xMNN00PP0, and OPENSSL_VERSION_INFO
# is (major, minor, 0, patch, status), so v[:3] would read 3.5.10 as (3, 5, 0):
# the guard decodes the number instead (ICR-1-S5 B, ICR-1-S7, ICR-4-S6).
RUN apk add --no-cache "openssl>=3.5.10" \
    && pip install --no-cache-dir "pytest==9.2.0" "cryptography==51.0.0" \
    && python -c "import ssl, sys; n = ssl.OPENSSL_VERSION_NUMBER; v = (n >> 28, (n >> 20) & 0xff, (n >> 4) & 0xff); \
       sys.exit(0 if v >= (3, 5, 10) and hasattr(ssl.SSLContext, 'set_groups') else 'need OpenSSL>=3.5.10, have ' + ssl.OPENSSL_VERSION)"
COPY run.sh /usr/local/bin/sidecar-tests
CMD ["sh", "/usr/local/bin/sidecar-tests"]
