#!/bin/sh
# Check that the base digests pinned in docker-bake.hcl match bases.lock, and
# that each pinned index still resolves to the per-arch manifests listed there.
# Reads registry metadata only (docker buildx imagetools inspect --raw); pulls
# no layers, pushes nothing. Exit 0 iff every line checks out.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
FAILF=$(mktemp); trap 'rm -f "$FAILF"' EXIT
grep -v '^#' "$HERE/bases.lock" | while read -r ref idx arch man; do
  [ -n "$ref" ] || continue
  grep -q "docker-image://$ref@$idx\"" "$HERE/docker-bake.hcl" \
    || { echo "FAIL $ref: docker-bake.hcl does not pin $idx"; echo x >>"$FAILF"; continue; }
  got=$(docker buildx imagetools inspect --raw "$ref@$idx" | python3 -c "
import json, sys
d = json.load(sys.stdin)
print(' '.join(m['digest'] for m in d['manifests'] if m.get('platform', {}).get('os') == 'linux'
               and m['platform'].get('architecture') == sys.argv[1] and m['platform'].get('variant') in (None, 'v8')))" "$arch")
  if [ "$got" = "$man" ]; then echo "PASS $ref $arch $man"; else echo "FAIL $ref $arch: index lists '$got', lock says $man"; echo x >>"$FAILF"; fi
done
[ -s "$FAILF" ] && exit 1
exit 0
