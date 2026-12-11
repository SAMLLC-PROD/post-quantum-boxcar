#!/bin/sh
# docker compose for the demo, with the image and project names taken from the
# ONE name constant (sidecar/lattice_sidecar/product.py via product-name.sh).
#   sh sidecar/demo/compose.sh run --rm --build demo
#   sh sidecar/demo/compose.sh down -v
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
eval "$(sh "$HERE/../product-name.sh" env | sed 's/^/export /')"
exec docker compose -f "$HERE/docker-compose.yml" "$@"
