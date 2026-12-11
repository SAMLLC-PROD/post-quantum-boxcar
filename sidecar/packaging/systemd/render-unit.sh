#!/bin/sh
# Write the systemd unit with the product name from lattice_sidecar/product.py:
#   sh render-unit.sh DESTDIR       (e.g. /etc/systemd/system; then systemctl daemon-reload)
# The file name is product.SYSTEMD_UNIT. Prints the path written.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DEST=${1:?usage: render-unit.sh DESTDIR}
NAMES=$HERE/../../product-name.sh
UNIT=$(sh "$NAMES" env | sed -n 's/^SYSTEMD_UNIT=//p')
sh "$NAMES" render "$HERE/sidecar@.service.in" > "$DEST/$UNIT.tmp"
mv "$DEST/$UNIT.tmp" "$DEST/$UNIT"
chmod 0644 "$DEST/$UNIT"
echo "$DEST/$UNIT"
