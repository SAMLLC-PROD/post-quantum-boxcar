# S2 interop lab image: the reference test image (ICD I-12, sidecar-test:local:
# Python 3.15.2, OpenSSL 3.5.10) plus curl, which on alpine 3.23 links the same
# libssl3 3.5.10. Building needs the network (apk); running never does.
#   docker build -t sidecar-test:s2-interop - < sidecar/interop/images/lab.Dockerfile
ARG BASE=sidecar-test:local
FROM ${BASE}
RUN apk add --no-cache curl \
    && curl --version | head -1 | grep -q 'OpenSSL/3\.5\.' \
    && python -c "import ssl, sys; n = ssl.OPENSSL_VERSION_NUMBER; sys.exit(0 if n >= 0x305000a0 else 'need OpenSSL>=3.5.10, have ' + ssl.OPENSSL_VERSION)"
