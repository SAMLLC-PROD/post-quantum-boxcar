#!/bin/sh
# Install proof (b): docker compose, pair.yml, following README-install.md (b) and
# pair.yml's header from zero. Ends in a PQC link (client -> outbound sidecar ->
# PQC -> inbound sidecar -> app) with the negotiated group read from both logs.
#   sh install-compose-pair.sh IMAGE [DEPLOY_DIR]
# Leaves the deployment running if DEPLOY_DIR is given (the upgrade proof uses it);
# otherwise takes it down.
set -u
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
IMG=${1:?usage: install-compose-pair.sh IMAGE [DEPLOY_DIR]}
KEEP=${2:-}
D=${KEEP:-$WORKROOT/b}
cleanup() { [ -n "$KEEP" ] && return; (cd "$D" 2>/dev/null && docker compose -f pair.yml down -v >/dev/null 2>&1); rm_owned "$D/pki" "$IMG"; rm -rf "$D"; }
[ -d "$D" ] && { (cd "$D" && docker compose -f pair.yml down -v >/dev/null 2>&1); rm_owned "$D/pki" "$IMG"; rm -rf "$D"; }
trap cleanup EXIT
say "(b) compose pair: image $IMG ($(docker image inspect "$IMG" --format '{{.Id}}'))"
# README (b): copy the file, the example configs and env.example into a deploy dir
mkdir -p "$D"
cp "$PKG/compose/pair.yml" "$D/"
cp "$PKG/examples/env.example" "$D/.env"
sed -i "s|^SIDECAR_IMAGE=.*|SIDECAR_IMAGE=$IMG|" "$D/.env"
echo "COMPOSE_PROJECT_NAME=s6proof-pair" >>"$D/.env"
make_pki "$D/pki" "${PKI_IMAGE:-$IMG}"   # PKI_IMAGE: an image with an openssl CLI (v0.1.0 has none)
CI=$(config_for "$PKG/examples/inbound.toml" "$D/inbound.toml" "$IMG" "$D/pki")
CO=$(config_for "$PKG/examples/outbound.toml" "$D/outbound.toml" "$IMG" "$D/pki")
echo "configs: examples/inbound.toml ($CI), examples/outbound.toml ($CO)"
cd "$D"
for s in inbound outbound; do
  out=$(docker compose -f pair.yml run --rm -T $s --check 2>&1); rc=$?
  [ $rc -eq 0 ] && pass "(b) docker compose run --rm $s --check: exit 0" || { fail "(b) $s --check exit $rc"; echo "$out" | tail -n 5; }
done
docker compose -f pair.yml up -d 2>&1 | tail -n 4 | sed 's/^/      /'
i=0
while [ $i -lt 40 ]; do
  h=$(for s in inbound outbound; do docker inspect --format '{{.State.Health.Status}}' "$(docker compose -f pair.yml ps -q $s)"; done | sort -u | tr '\n' ' ')
  [ "$h" = "healthy " ] && break
  i=$((i + 1)); sleep 1
done
[ "$h" = "healthy " ] && pass "(b) inbound + outbound healthy after ${i}s" || fail "(b) health: $h"
for s in inbound outbound; do
  c=$(docker compose -f pair.yml ps -q $s)
  echo "      $s: ReadonlyRootfs=$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$c") User=$(docker inspect --format '{{.Config.User}}' "$c") SecurityOpt=$(docker inspect --format '{{.HostConfig.SecurityOpt}}' "$c") Tmpfs=$(docker inspect --format '{{.HostConfig.Tmpfs}}' "$c") /about version=$(docker exec "$c" python /app/healthcheck.py --about-version)"
done
# pair.yml header: curl http://127.0.0.1:18080/
body=$(curl -s --max-time 10 http://127.0.0.1:18080/)
echo "$body" | head -n 3 | sed 's/^/      app: /'
sleep 1
NI=$(docker compose -f pair.yml logs --no-log-prefix inbound 2>&1 | negotiated)
NO=$(docker compose -f pair.yml logs --no-log-prefix outbound 2>&1 | grep '"tls_connected"' | tail -n 1 | grep -oE '"(group|kex|server_sigalg)":"[^"]*"' | tr '\n' ' ')
echo "      inbound log (tls_accepted):  $NI"
echo "      outbound log (tls_connected): $NO"
echo "$body" | grep -q '^Hostname:' && echo "$NI" | grep -q '"group":"SecP384r1MLKEM1024"' && echo "$NO" | grep -q '"group":"SecP384r1MLKEM1024"' \
  && pass "(b) curl 127.0.0.1:18080 -> app answered over the PQC link; both logs: group SecP384r1MLKEM1024" \
  || fail "(b) PQC link"
docker compose -f pair.yml logs 2>&1 | grep -q Traceback && fail "(b) traceback in a sidecar log" || true
[ "${FAILED:-0}" -eq 0 ] && { echo "RESULT (b) PASS"; exit 0; } || { echo "RESULT (b) FAIL ($FAILED)"; exit 1; }
