#!/usr/bin/env bash
# Build the ONE multi-arch sidecar image (linux/amd64 + linux/arm64, bake target
# `sidecar`) with SBOM and provenance attestations into a local OCI tarball, and
# compare the arches (sidecar/build/oci_index.py). Nothing is pushed or loaded:
# the tarball stays in $S7_CACHE (default ~/.cache/s7), outside the repo.
#
#   bash sidecar/build/index.sh
#
# If test-arch.sh has loaded <IMAGE_NAME>:s7-amd64 / :s7-arm64, each index entry's
# config digest is compared with the image that was tested.
# Writes $S7_OUT/raw/index/ and appends I-13 lines to $S7_OUT/results.jsonl.
# Network: base images, pip/apk packages and the buildkit SBOM scanner image.
set -u
REPO=$(git -C "$(dirname "$0")" rev-parse --show-toplevel) || exit 2
cd "$REPO" || exit 2
eval "$(sh sidecar/product-name.sh env | sed 's/^/export /')"
BUILDER=${S7_BUILDER:-s7-multiarch}
OUT=${S7_OUT:-results/s7}
RAW=$OUT/raw/index
CACHE=${S7_CACHE:-$HOME/.cache/s7}
mkdir -p "$RAW" "$CACHE"
TAR=$CACHE/sidecar-multiarch-oci.tar
DATE=$(date -u +%Y-%m-%d)
REV=$(git rev-parse --short HEAD)$(git diff --quiet HEAD -- sidecar || echo "+dirty")
if ! docker buildx inspect "$BUILDER" >/dev/null 2>&1; then
  docker buildx create --name "$BUILDER" --driver docker-container --platform linux/amd64,linux/arm64 >/dev/null || exit 2
fi
rm -f "$TAR"
# dest=- : the (snap-confined) docker CLI may not write under ~/.cache; the shell does.
docker buildx bake --builder "$BUILDER" -f sidecar/build/docker-bake.hcl --progress plain sidecar \
  --set "sidecar.output=type=oci,dest=-" --set sidecar.attest=type=sbom \
  --set "sidecar.attest=type=provenance,mode=max" >"$TAR" 2>"$RAW/build.log"
BRC=$?
ids=()
for a in amd64 arm64; do ids+=("$(docker image inspect "$IMAGE_NAME:s7-$a" -f '{{.Id}}' 2>/dev/null || echo none)"); done
if [ $BRC -eq 0 ]; then
  python3 sidecar/build/oci_index.py "$TAR" "$RAW" "${ids[@]}"
  CRC=$?
else
  echo "bake exit $BRC (see $RAW/build.log)"; CRC=1
fi
IDX=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['index_digest'])" "$RAW/index.json" 2>/dev/null || echo none)
RES=$([ $CRC -eq 0 ] && echo PASS || echo FAIL)
python3 - "$RES" "$IDX" >>"$OUT/results.jsonl" <<PY
import json, sys
print(json.dumps({"section": "s7", "check": "multiarch-index", "date": "$DATE", "arch": "amd64+arm64", "emulated": True,
                  "sidecar": "$REV", "image_digest": sys.argv[2], "openssl": "see raw/index/compare.txt", "peer": "n/a",
                  "peer_version": "n/a", "result": sys.argv[1], "negotiated": None, "evidence": "$RAW/compare.txt",
                  "external_host": False, "ron_go": None,
                  "detail": "OCI index (local tarball, not pushed): platforms, SBOM + provenance per arch, compared"},
                 separators=(",", ":")))
PY
echo "multiarch-index $RES $IDX"
[ $CRC -eq 0 ]
