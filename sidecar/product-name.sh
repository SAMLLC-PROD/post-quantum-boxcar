#!/bin/sh
# Print the product name, or a name derived from it, for shell, compose and
# doc templates. The ONE source is lattice_sidecar/product.py (PRODUCT_NAME);
# this script only reads it, so it needs no python.
#
#   sh sidecar/product-name.sh               -> PRODUCT_NAME
#   sh sidecar/product-name.sh image         -> IMAGE_NAME
#   sh sidecar/product-name.sh certgen       -> CERTGEN_IMAGE_NAME
#   sh sidecar/product-name.sh demo-project  -> DEMO_PROJECT
#   sh sidecar/product-name.sh env           -> KEY=VALUE lines for all of them
#   sh sidecar/product-name.sh render FILE   -> FILE with {{PRODUCT_NAME}}, {{IMAGE_NAME}},
#                                               {{CERTGEN_IMAGE_NAME}}, {{DEMO_PROJECT}},
#                                               {{SYSTEMD_UNIT}} substituted (doc templates)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
N=$(sed -n 's/^PRODUCT_NAME = "\([a-z0-9][a-z0-9.-]*\)"$/\1/p' "$HERE/lattice_sidecar/product.py")
[ -n "$N" ] || { echo "product-name.sh: PRODUCT_NAME not found in lattice_sidecar/product.py" >&2; exit 1; }
case "${1:-name}" in
  name) echo "$N" ;;
  image) echo "$N" ;;
  certgen) echo "$N-certgen" ;;
  demo-project) echo "$N-demo" ;;
  env) printf 'PRODUCT_NAME=%s\nIMAGE_NAME=%s\nCERTGEN_IMAGE_NAME=%s\nDEMO_PROJECT=%s\nSYSTEMD_UNIT=%s\n' \
         "$N" "$N" "$N-certgen" "$N-demo" "$N@.service" ;;
  render) sed -e "s/{{PRODUCT_NAME}}/$N/g" -e "s/{{IMAGE_NAME}}/$N/g" -e "s/{{CERTGEN_IMAGE_NAME}}/$N-certgen/g" \
              -e "s/{{DEMO_PROJECT}}/$N-demo/g" -e "s/{{SYSTEMD_UNIT}}/$N@.service/g" "${2:?render FILE}" ;;
  *) echo "usage: product-name.sh [name|image|certgen|demo-project|env|render FILE]" >&2; exit 64 ;;
esac
