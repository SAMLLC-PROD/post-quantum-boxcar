#!/bin/sh
# Upgrade / rollback proof under compose (ICD I-10): rc1 -> rc2 -> rc1 with the
# same config, on the pair deployment of install-compose-pair.sh. Each step
# records the image id, /about version, a connection check and the config digests.
# Also: a tampered release and a release/image mismatch are refused before any swap.
#   sh upgrade-compose.sh REL1 IMG1 REL2 IMG2 KEYDIR
# KEYDIR holds mldsa87.pub and slhdsa.pub (the throwaway test keys' public halves).
set -u
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
REL1=$1 IMG1=$2 REL2=$3 IMG2=$4 KEYS=$5
D=$WORKROOT/upgrade-compose
U=$PKG/upgrade
VK="--mldsa-pub $KEYS/mldsa87.pub --slhdsa-pub $KEYS/slhdsa.pub"
trap '(cd "$D" && docker compose -f pair.yml down -v >/dev/null 2>&1); rm -rf "$D" "$WORKROOT/tampered"' EXIT
sh "$PROOFS/install-compose-pair.sh" "$IMG1" "$D" | grep -E '^(PASS|FAIL|RESULT|configs)' | sed 's/^/  install: /'
cd "$D"
cfgsum() { cat inbound.toml outbound.toml | sha384sum | cut -c1-16; }
state() { # label
  ok=1
  body=$(curl -s --max-time 10 http://127.0.0.1:18080/) ; echo "$body" | grep -q '^Hostname:' || ok=0
  sleep 1
  neg=$(docker compose -f pair.yml logs --no-log-prefix inbound 2>&1 | negotiated | grep -oE '"group":"[^"]*"')
  [ "$neg" = '"group":"SecP384r1MLKEM1024"' ] || ok=0
  for s in inbound outbound; do
    c=$(docker compose -f pair.yml ps -q $s)
    echo "      [$1] $s image $(docker inspect --format '{{.Image}}' "$c") /about version $(docker exec "$c" python /app/healthcheck.py --about-version)"
  done
  echo "      [$1] connection: curl via the pair $([ $ok = 1 ] && echo 200 || echo FAILED), inbound log $neg; config sha384 $(cfgsum)"
  return $((1 - ok))
}
C0=$(cfgsum)
state rc1-installed && pass "rc1 installed and serving" || fail "rc1 install"

say "refused before any swap: tampered release (one byte of the manifest flipped)"
rm -rf "$WORKROOT/tampered"; cp -r "$REL2" "$WORKROOT/tampered"
perl -0777 -pi -e 'substr($_, 100, 1) ^= "\x01"' "$WORKROOT/tampered/RELEASE-MANIFEST.json"   # flip one bit of byte 100
out=$(sh "$U/upgrade.sh" --mode compose --compose-file pair.yml --release "$WORKROOT/tampered" --image "$IMG2" $VK 2>&1); rc=$?
echo "$out" | grep -E 'FAIL|ERROR' | sed 's/^/      /'
[ $rc -ne 0 ] && [ "$(sed -n 's/^SIDECAR_IMAGE=//p' .env)" = "$IMG1" ] && state after-refusal >/dev/null \
  && pass "tampered release refused (exit $rc), still on rc1 and serving" || fail "tampered release not refused (exit $rc)"

say "refused before any swap: rc1's release with the rc2 image"
out=$(sh "$U/upgrade.sh" --mode compose --compose-file pair.yml --release "$REL1" --image "$IMG2" $VK 2>&1); rc=$?
echo "$out" | grep -E 'FAIL|ERROR' | sed 's/^/      /'
[ $rc -ne 0 ] && [ "$(sed -n 's/^SIDECAR_IMAGE=//p' .env)" = "$IMG1" ] && pass "release/image mismatch refused (exit $rc), still on rc1" || fail "mismatch not refused"

say "upgrade rc1 -> rc2 (same config)"
sh "$U/upgrade.sh" --mode compose --compose-file pair.yml --release "$REL2" --image "$IMG2" $VK 2>&1 | sed 's/^/      /'
rc=$?
state after-upgrade && [ "$(cfgsum)" = "$C0" ] && docker exec "$(docker compose -f pair.yml ps -q inbound)" python /app/healthcheck.py --about-version | grep -qx 1.0.0-rc2 \
  && pass "upgraded to rc2: serving, /about 1.0.0-rc2, config unchanged" || fail "upgrade to rc2"

say "rollback rc2 -> rc1 (rollback.sh, last snapshot)"
sh "$U/rollback.sh" --mode compose --compose-file pair.yml 2>&1 | sed 's/^/      /'
state after-rollback && [ "$(cfgsum)" = "$C0" ] && docker exec "$(docker compose -f pair.yml ps -q inbound)" python /app/healthcheck.py --about-version | grep -qx 1.0.0-rc1 \
  && pass "rolled back to rc1: serving, /about 1.0.0-rc1, config unchanged" || fail "rollback to rc1"
echo "      snapshots kept: $(ls .sidecar-state/snapshots | tr '\n' ' ') (state dir mode $(stat -c %a .sidecar-state))"
[ "${FAILED:-0}" -eq 0 ] && { echo "RESULT upgrade-compose PASS"; exit 0; } || { echo "RESULT upgrade-compose FAIL ($FAILED)"; exit 1; }
