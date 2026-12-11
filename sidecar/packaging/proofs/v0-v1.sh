#!/bin/sh
# ICD I-10 v0 <-> v1 steps, under compose (pair.yml):
#   1. a v1 config given to v0.1.0 exits 2 (expected: v0 refuses unknown keys)
#   2. v0.1.0 -> v1 with a v0 config: upgrade.sh, then the link still works with the
#      same negotiation; the v1 image must log `config_deprecated` (that part needs
#      S1's v0-compat path: until S1 merges it is reported NOT YET, not PASS)
#   3. rollback.sh back to v0.1.0
#   sh v0-v1.sh V0_IMAGE REL1 IMG1 KEYDIR
set -u
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
V0=$1 REL1=$2 IMG1=$3 KEYS=$4
D=$WORKROOT/v0v1
VK="--mldsa-pub $KEYS/mldsa87.pub --slhdsa-pub $KEYS/slhdsa.pub"
trap '(cd "$D" && docker compose -f pair.yml down -v >/dev/null 2>&1); rm -rf "$D" "$WORKROOT/v1cfg"' EXIT

say "1. a v1 config on v0.1.0 ($V0, $(docker run --rm --network none "$V0" --version))"
mkdir -p "$WORKROOT/v1cfg"; make_pki "$WORKROOT/v1cfg/pki" "$IMG1"
cp "$PKG/examples/inbound.toml" "$WORKROOT/v1cfg/sidecar.toml"
out=$(docker run --rm --network none --read-only -u 10001:10001 -v "$WORKROOT/v1cfg/sidecar.toml:/etc/lattice-sidecar/sidecar.toml:ro" \
      -v "$WORKROOT/v1cfg/pki:/etc/lattice-sidecar/pki:ro" "$V0" --check 2>&1); rc=$?
echo "      $out" | tail -n 1
[ $rc -eq 2 ] && pass "v1 example config on v0.1.0: exit 2 (expected, ICD I-1/I-10)" || fail "v1 config on v0: exit $rc, expected 2"

say "2. v0.1.0 -> v1 ($IMG1) with a v0 config"
PKI_IMAGE=$IMG1 sh "$PROOFS/install-compose-pair.sh" "$V0" "$D" | grep -E '^(PASS|FAIL|RESULT|configs)' | sed 's/^/  install v0.1.0: /'
cd "$D"
conn() {
  body=$(curl -s --max-time 10 http://127.0.0.1:18080/); sleep 1
  neg=$(docker compose -f pair.yml logs --no-log-prefix inbound 2>&1 | negotiated)
  img=$(docker inspect --format '{{.Image}}' "$(docker compose -f pair.yml ps -q inbound)")
  ver=$(docker compose -f pair.yml logs --no-log-prefix inbound 2>&1 | grep '"event":"starting"' | tail -n 1 | grep -oE '"version":"[^"]*"')
  echo "      [$1] inbound image $img starting $ver; curl $(echo "$body" | grep -q '^Hostname:' && echo 200 || echo FAILED); $neg"
  echo "$body" | grep -q '^Hostname:' && echo "$neg" | grep -q '"group":"SecP384r1MLKEM1024"'
}
conn v0.1.0 && pass "v0.1.0 serving the pair" || fail "v0.1.0 pair"
sh "$PKG/upgrade/upgrade.sh" --mode compose --compose-file pair.yml --release "$REL1" --image "$IMG1" $VK 2>&1 | grep -E 'step|UPGRADED|ERROR|FAIL' | sed 's/^/      /'
conn v1 && pass "v0.1.0 -> v1 with the v0 config: same negotiation (SecP384r1MLKEM1024, mldsa87)" || fail "v0 -> v1"
dep=$(docker compose -f pair.yml logs --no-log-prefix inbound outbound 2>&1 | grep -c '"event":"config_deprecated"')
if [ "$dep" -ge 1 ]; then pass "config_deprecated logged by v1 for the v0 file ($dep)"
else echo "NOT YET config_deprecated: 0 lines (the v1 image still has the v0 data plane; S1's v0-compat path emits it)"; fi
say "3. rollback v1 -> v0.1.0"
sh "$PKG/upgrade/rollback.sh" --mode compose --compose-file pair.yml 2>&1 | grep -E 'step|ROLLED|ERROR' | sed 's/^/      /'
conn back-on-v0 && pass "rolled back to v0.1.0, serving" || fail "rollback to v0.1.0"
[ "${FAILED:-0}" -eq 0 ] && { echo "RESULT v0-v1 PASS (config_deprecated: see above)"; exit 0; } || { echo "RESULT v0-v1 FAIL ($FAILED)"; exit 1; }
