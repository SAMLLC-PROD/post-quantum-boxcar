#!/bin/sh
# Install proof (a): `docker run`, following README-install.md section (a) from
# zero. Ends in a PQC connection whose negotiated group is read from the
# sidecar's log. Differences from the README lines, both for a shared test host:
# no `-p` (the client is on the same docker network), `--restart no`.
#   sh install-docker-run.sh IMAGE
set -u
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
IMG=${1:?usage: install-docker-run.sh IMAGE}
W=$WORKROOT/a; NET=s6proof-a-net; C=s6proof-a-sidecar
cleanup() { docker rm -f $C s6proof-a-app >/dev/null 2>&1; docker network rm $NET >/dev/null 2>&1; rm_owned "$W/pki" "$IMG"; rm -rf "$W"; }
cleanup; trap cleanup EXIT
mkdir -p "$W"
say "(a) docker run: image $IMG ($(docker image inspect "$IMG" --format '{{.Id}}'))"
make_pki "$W/pki" "$IMG"
CFG=$(config_for "$PKG/examples/inbound.toml" "$W/sidecar.toml" "$IMG" "$W/pki")
echo "config: examples/inbound.toml ($CFG)"
docker network create $NET >/dev/null
docker run -d --name s6proof-a-app --network $NET --network-alias app "$APP_IMAGE" --port 8080 >/dev/null

# README (a), line 1: pre-flight
docker run --rm --network none --read-only --user 10001:10001 --cap-drop ALL \
  --security-opt no-new-privileges \
  -v "$W/sidecar.toml:/etc/lattice-sidecar/sidecar.toml:ro" -v "$W/pki:/etc/lattice-sidecar/pki:ro" \
  "$IMG" --check >"$W/check.log" 2>&1
rc=$?
[ $rc -eq 0 ] && pass "(a) pre-flight --check exit 0" || { fail "(a) pre-flight --check exit $rc"; cat "$W/check.log"; }
# README (a), line 2: run (no -p here, see header)
docker run -d --name $C --restart no --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m --user 10001:10001 --cap-drop ALL \
  --security-opt no-new-privileges \
  -v "$W/sidecar.toml:/etc/lattice-sidecar/sidecar.toml:ro" -v "$W/pki:/etc/lattice-sidecar/pki:ro" \
  --network $NET --network-alias partner.example "$IMG" >/dev/null
# README (a), line 3: health
i=0; while [ $i -lt 30 ] && [ "$(docker inspect --format '{{.State.Health.Status}}' $C)" != healthy ]; do i=$((i + 1)); sleep 1; done
st=$(docker inspect --format '{{.State.Health.Status}}' $C)
[ "$st" = healthy ] && pass "(a) HEALTHCHECK healthy after ${i}s (/ready on the configured loopback admin)" || fail "(a) health '$st'"
echo "      container: ReadonlyRootfs=$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' $C) User=$(docker inspect --format '{{.Config.User}}' $C) CapDrop=$(docker inspect --format '{{.HostConfig.CapDrop}}' $C) /about version=$(docker exec $C python /app/healthcheck.py --about-version)"
echo "      health log output (must be empty, ICD I-4): '$(docker inspect --format '{{range .State.Health.Log}}{{.Output}}{{end}}' $C)'"

# A PQC client: OpenSSL 3.5.10 s_client from the image, with the pinned client cert.
out=$(docker run --rm --network $NET -u 10001:10001 -v "$W/pki:/pki:ro" --entrypoint sh "$IMG" -c \
  'printf "GET / HTTP/1.0\r\nHost: app\r\n\r\n" | openssl s_client -connect partner.example:9443 -servername partner.example \
   -groups SecP384r1MLKEM1024 -CAfile /pki/root-mldsa87.crt -cert /pki/client-mldsa87.crt -key /pki/client-mldsa87.key \
   -verify_return_error -ign_eof 2>&1')
echo "$out" | grep -E 'Negotiated TLS1.3 group|Peer signature type|^Verification|HTTP/1' | sed 's/^/      client: /'
sleep 1
NEG=$(docker logs $C 2>&1 | negotiated)
echo "      server log: $NEG"
echo "$out" | grep -q 'HTTP/1.[01] 200' && echo "$NEG" | grep -q '"group":"SecP384r1MLKEM1024"' \
  && pass "(a) PQC connection: app answered 200; sidecar log: group SecP384r1MLKEM1024" \
  || fail "(a) PQC connection"
docker logs $C 2>&1 | grep -q Traceback && fail "(a) traceback in the sidecar log" || true
[ "${FAILED:-0}" -eq 0 ] && { echo "RESULT (a) PASS"; exit 0; } || { echo "RESULT (a) FAIL ($FAILED)"; exit 1; }
