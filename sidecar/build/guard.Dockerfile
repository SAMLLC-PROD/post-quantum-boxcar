# OpenSSL floor check (ICD I-11), one per platform: built by the `guard` target
# of docker-bake.hcl, FROM the sidecar image of the same platform (named context
# `sidecar`). Fails the build if Python's ssl links OpenSSL below the floor or
# lacks SSLContext.set_groups. Prints what it found either way.
#
# The version is read from OPENSSL_VERSION_NUMBER (0xMNN00PPSL for OpenSSL 3).
# ssl.OPENSSL_VERSION_INFO is (major, minor, 0, patch, status) for OpenSSL 3:
# 3.5.10 is (3, 5, 0, 10, 0), so comparing OPENSSL_VERSION_INFO[:3] with
# (3, 5, 10) is always false.
FROM sidecar AS guard
ARG OPENSSL_FLOOR=3.5.10
ARG TARGETPLATFORM
USER root
RUN python -c "import platform, ssl, sys; n = ssl.OPENSSL_VERSION_NUMBER; \
v = (n >> 28, (n >> 20) & 0xff, (n >> 4) & 0xff); f = tuple(int(x) for x in '${OPENSSL_FLOOR}'.split('.')); \
g = hasattr(ssl.SSLContext, 'set_groups'); \
print('guard ${TARGETPLATFORM} machine=%s python=%s openssl=%d.%d.%d (%s) floor=${OPENSSL_FLOOR} set_groups=%s' % ((platform.machine(), platform.python_version()) + v + (ssl.OPENSSL_VERSION, g))); \
sys.exit(0 if v >= f and g else 'GUARD FAIL ${TARGETPLATFORM}: need OpenSSL>=${OPENSSL_FLOOR} with set_groups, have ' + ssl.OPENSSL_VERSION)"
