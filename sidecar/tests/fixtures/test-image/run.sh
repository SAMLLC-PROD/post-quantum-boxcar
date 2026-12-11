#!/bin/sh
# Run the sidecar suite on a writable copy: mount the repository root read-only
# at /src and a tmpfs at /w (exec), e.g. from the repository root:
#   docker build -t sidecar-test:local sidecar/tests/fixtures/test-image
#   docker run --rm --network none -v "$PWD:/src:ro" --tmpfs /w:exec sidecar-test:local \
#     sh /src/sidecar/tests/fixtures/test-image/run.sh [pytest args]
# docs/ is read in place (SIDECAR_DOCS_ROOT), so the doc-vs-code tests run.
set -e
cp -r /src/sidecar /w/sidecar
cd /w/sidecar && SIDECAR_DOCS_ROOT=/src/docs exec python -m pytest -q -p no:cacheprovider "$@"
