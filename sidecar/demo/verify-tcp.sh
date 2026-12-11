#!/bin/sh
# Independent TCP checks against a RUNNING demo (bring it up first with
#   sh sidecar/demo/compose.sh run --rm --build demo
# which leaves app/sidecar/client-sidecar running). Uses clients that are NOT
# the sidecar's own probe:
#   - stock `openssl s_client` 3.5 (alpine:3.23) on the demo bridge network
#   - the HOST's own openssl/curl (whatever version; e.g. 3.0 = no PQC at all)
#     dialing the container IPs over the docker bridge
#   - tcpdump on the app's loopback :8080 to count connections that reach the app
# Prints PASS/FAIL per check; exit 0 iff all pass. Nothing is published to the
# host's external interfaces and nothing is deployed.
set -u
NAMES="$(dirname "$0")/../product-name.sh"   # the ONE name constant (product.py)
P=$(sh "$NAMES" demo-project) || exit 1
NET=${P}_demo
VOL=${P}_pki
TOOLS=${TOOLS:-sidecar-verify-tools:local}
SIDECAR_IMG=${SIDECAR_IMG:-$(sh "$NAMES" image):0.1.0}
fail=0
ok()  { echo "PASS  $*"; }
bad() { echo "FAIL  $*"; fail=1; }

if ! docker image inspect "$TOOLS" >/dev/null 2>&1; then
  printf 'FROM alpine:3.23\nRUN apk add --no-cache openssl tcpdump curl\n' | docker build -q -t "$TOOLS" - >/dev/null
fi
WORK=$(mktemp -d)
trap 'docker rm -f sv-cap sv-badout >/dev/null 2>&1; rm -rf "$WORK"' EXIT

ip_of() { docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$1"; }
APP_IP=$(ip_of ${P}-app-1)            # sidecar shares the app's netns
CS_IP=$(ip_of ${P}-client-sidecar-1)
echo "app/sidecar ip=$APP_IP  client-sidecar ip=$CS_IP  host openssl: $(openssl version)"

# public certs only, for the host-side classical client
docker run --rm -v "$VOL":/pki:ro "$TOOLS" cat /pki/root-p384.crt > "$WORK/root-p384.crt"

# Count TCP SYNs that reach the app on its loopback :8080, BY PACKET TIMESTAMP.
# A check takes t0=$(now) before and t1=$(now) after, then syns t0 t1 counts SYNs
# whose kernel timestamp (tcpdump -tt, same clock as the host's date) is in
# [t0, t1]. It does not count log lines between two reads of `docker logs`: that
# raced (results/s0/README.md, 2026-12-04): tcpdump without --immediate-mode
# hands packets over in blocks, so check (b)'s two upstream connects were printed
# after (c)'s start mark and counted as (c)'s. Before counting, syns sends a
# barrier SYN to the closed port 127.0.0.1:8079 and waits until the counter has
# printed it, so every SYN up to t1 has been printed too.
docker run -d --name sv-cap --network container:${P}-app-1 --cap-add NET_RAW "$TOOLS" \
  tcpdump --immediate-mode -i lo -nn -p -l -tt \
  '(tcp dst port 8080 or tcp dst port 8079) and tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0' >/dev/null
sleep 2
now() { date +%s.%N; }
caplog() { docker logs sv-cap 2>/dev/null; }
barrier() { # $1 = time; returns 0 once the counter has printed a barrier SYN sent after it
  docker exec sv-cap curl -s -o /dev/null --max-time 2 http://127.0.0.1:8079/ 2>/dev/null
  i=0
  while [ $i -lt 50 ]; do
    caplog | awk -v t="$1" '/ > 127\.0\.0\.1\.8079: Flags \[S\]/ && $1+0 > t+0 {f=1} END {exit !f}' && return 0
    sleep 0.2; i=$((i + 1))
  done
  return 1
}
syns() { # SYNs to the app's :8080 with packet time in [$1, $2]; "barrier-lost" if the counter is stuck
  barrier "$2" || { echo barrier-lost; return; }
  caplog | awk -v a="$1" -v b="$2" '/ > 127\.0\.0\.1\.8080: Flags \[S\]/ && $1+0 >= a+0 && $1+0 <= b+0 {n++} END {print n+0}'
}
# Server-sidecar log lines are tied to a check by a mark taken before the check:
# srvmark = current line count, srvsince N = only the lines written after it.
srvlog()   { docker logs ${P}-sidecar-1 2>/dev/null; }
srvmark()  { srvlog | wc -l; }
srvsince() { srvlog | tail -n +$(( $1 + 1 )); }
fields()   { grep -oE '"(group|kex|server_sigalg|client_sigalg|peer_key_alg)":"[^"]*"' | tr '\n' ' '; }

cli() { # run a shell snippet in a tools container on the demo network with the PKI
  docker run --rm --network "$NET" -v "$VOL":/pki:ro "$TOOLS" sh -c "$1" 2>&1
}
GET='printf "GET / HTTP/1.0\r\nHost: sidecar\r\n\r\n"'

echo "== (a) PQC/hybrid client over TCP: openssl 3.5 s_client"
t0=$(now)
out=$(cli "$GET | openssl s_client -connect sidecar:8443 -servername sidecar -groups SecP384r1MLKEM1024 -sigalgs mldsa87 -CAfile /pki/root-mldsa87.crt -verify_return_error -ign_eof")
echo "$out" | grep -E 'Negotiated TLS1.3 group|Peer signature type|^Verification|Protocol version|Ciphersuite|HTTP/1' | sed 's/^/      /'
echo "$out" | grep -q 'Negotiated TLS1.3 group: SecP384r1MLKEM1024' && echo "$out" | grep -q 'Peer signature type: mldsa87' \
  && echo "$out" | grep -q 'Verification: OK' && echo "$out" | grep -q 'HTTP/1.[01] 200' \
  && ok "(a) SecP384r1MLKEM1024 + mldsa87, verified, app answered 200" || bad "(a) PQC hybrid"
n=$(syns "$t0" "$(now)")
[ "$n" != barrier-lost ] && [ "$n" -ge 1 ] && ok "(a) app saw the relayed connection" || bad "(a) app did not see connection ($n)"

echo "== (a') openssl 3.5 s_client with DEFAULT groups (README caveat: no CNSA group offered)"
# Trust both demo roots and fail closed on verification, so the client half is an
# authenticated verification and not just a 200. The server line is the one this
# connection wrote (lines after the mark), not whatever came last.
m=$(srvmark)
out=$(cli "cat /pki/root-p384.crt /pki/root-mldsa87.crt > /tmp/roots.pem; $GET | openssl s_client -connect sidecar:8443 -servername sidecar -CAfile /tmp/roots.pem -verify_return_error -ign_eof")
echo "$out" | grep -E 'Negotiated TLS1.3 group|Temp Key|Peer signature type|^Verification|HTTP/1' | sed 's/^/      /'
sleep 1
# Logs identify listeners by index (file order), never by name: 0 = public, 1 = pinned.
acc=$(srvsince "$m" | grep '"tls_accepted"' | grep '"listener":0,')
n=$(echo "$acc" | grep -c '"tls_accepted"')
echo "      server side ($n new conn): $(echo "$acc" | fields)"
[ "$n" = 1 ] && echo "$out" | grep -q 'Verification: OK' && echo "$out" | grep -q 'Peer signature type: mldsa87' \
  && echo "$out" | grep -q 'HTTP/1.[01] 200' && echo "$acc" | grep -q '"server_sigalg":"mldsa87"' \
  && ok "(a') default 3.5 client: verified, server authenticated with mldsa87, 200; group (server log): $(echo "$acc" | grep -oE '"group":"[^"]*"')" \
  || bad "(a') default 3.5 client"

echo "== (b) classical client: HOST openssl $(openssl version | cut -d' ' -f2), default settings, over the bridge"
out=$(eval "$GET" | timeout 20 openssl s_client -connect "$APP_IP:8443" -servername sidecar -CAfile "$WORK/root-p384.crt" -verify_return_error -ign_eof 2>&1)
echo "$out" | grep -E 'Server Temp Key|Peer signature type|^Verification|Protocol|Cipher is|HTTP/1' | sed 's/^/      /'
echo "$out" | grep -q 'Verification: OK' && echo "$out" | grep -q 'HTTP/1.[01] 200' \
  && ok "(b) legacy host OpenSSL connects classically, app answered 200" || bad "(b) legacy openssl"
code=$(timeout 20 curl -s -o /dev/null -w '%{http_code}' --cacert "$WORK/root-p384.crt" --resolve "sidecar:8443:$APP_IP" https://sidecar:8443/)
[ "$code" = 200 ] && ok "(b) host curl ($(curl --version | head -1 | cut -d' ' -f1-2,5)) -> 200" || bad "(b) host curl got $code"

echo "== (c) unpinned peers on the PQC-only mTLS listener :9443"
t0=$(now)
out=$(cli "$GET | timeout 20 openssl s_client -connect sidecar:9443 -servername sidecar -groups SecP384r1MLKEM1024 -CAfile /pki/root-mldsa87.crt -cert /pki/client-unknown.crt -key /pki/client-unknown.key -ign_eof")
echo "$out" | grep -E 'Negotiated TLS1.3 group|^Verification|HTTP/1|closed|errno|alert' | sed 's/^/      /'
echo "$out" | grep -q 'HTTP/1' && bad "(c) unpinned (CA-valid ML-DSA-87) got an HTTP response" || ok "(c) unpinned CA-valid ML-DSA-87 peer: no HTTP response"
out=$(cli "$GET | timeout 20 openssl s_client -connect sidecar:9443 -servername sidecar -groups SecP384r1MLKEM1024 -CAfile /pki/root-mldsa87.crt -ign_eof")
echo "$out" | grep -q 'HTTP/1' && bad "(c) no-cert peer got an HTTP response" || ok "(c) peer with no client cert: no HTTP response"
out=$(eval "$GET" | timeout 20 openssl s_client -connect "$APP_IP:9443" -servername sidecar -CAfile "$WORK/root-p384.crt" -ign_eof 2>&1)
echo "$out" | grep -q 'HTTP/1' && bad "(c) classical host client got through :9443" || ok "(c) classical host client refused on :9443 (server: $(docker logs ${P}-sidecar-1 2>/dev/null | grep tls_handshake_failed | tail -1 | grep -oE '\[SSL: [A-Z_]+\]'))"
sleep 1   # the window runs 1 s past the last refused attempt, for a late upstream connect
d=$(syns "$t0" "$(now)")
[ "$d" = 0 ] && ok "(c) app saw 0 connections during the 3 refused attempts" || bad "(c) app saw $d connections"
t0=$(now)
out=$(cli "$GET | openssl s_client -connect sidecar:9443 -servername sidecar -groups SecP384r1MLKEM1024 -CAfile /pki/root-mldsa87.crt -cert /pki/client-known.crt -key /pki/client-known.key -ign_eof")
n=$(syns "$t0" "$(now)")
echo "$out" | grep -q 'HTTP/1.[01] 200' && [ "$n" != barrier-lost ] && [ "$n" -ge 1 ] \
  && ok "(c) control: pinned client-known gets 200 and the app sees it" || bad "(c) control pinned-known"

echo "== (d) outbound: HOST curl (plain HTTP) -> client-sidecar:18080 -> PQC mTLS -> sidecar:9443 -> app"
m=$(srvmark)
code=$(timeout 20 curl -s -o "$WORK/body" -w '%{http_code}' "http://$CS_IP:18080/")
[ "$code" = 200 ] && grep -q '^Hostname' "$WORK/body" && ok "(d) outbound plain-in -> 200 from whoami" || bad "(d) outbound got $code"
sleep 1
acc=$(srvsince "$m" | grep '"tls_accepted"' | grep "'$CS_IP'")
n=$(echo "$acc" | grep -c '"tls_accepted"')
echo "      server side ($n new conn): $(echo "$acc" | fields)"
[ "$n" = 1 ] && echo "$acc" | grep -q '"group":"SecP384r1MLKEM1024"' && echo "$acc" | grep -q '"server_sigalg":"mldsa87"' \
  && echo "$acc" | grep -q '"client_sigalg":"mldsa87"' \
  && ok "(d) outbound leg negotiated SecP384r1MLKEM1024, server_sigalg and client_sigalg both mldsa87" || bad "(d) outbound leg crypto"

echo "== (d') outbound refuses a server whose pin is not allowed (env-only config, wrong server pin)"
docker run -d --name sv-badout --network "$NET" -v "$VOL":/pki:ro \
  -e LATTICE_SIDECAR_MODE=outbound -e LATTICE_SIDECAR_LISTEN=0.0.0.0:18081 \
  -e LATTICE_SIDECAR_UPSTREAM=sidecar:9443 -e LATTICE_SIDECAR_SERVER_NAME=sidecar -e LATTICE_SIDECAR_PROFILE=pqc-only \
  -e LATTICE_SIDECAR_CERT=/pki/client-known.crt -e LATTICE_SIDECAR_KEY=/pki/client-known.key \
  -e LATTICE_SIDECAR_TRUST=/pki/root-mldsa87.crt -e LATTICE_SIDECAR_ALLOWED_PEERS=/pki/pins.txt \
  -e LATTICE_SIDECAR_ADMIN=off "$SIDECAR_IMG" >/dev/null
sleep 3
BAD_IP=$(ip_of sv-badout)
m=$(srvmark)
code=$(cli "curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://sv-badout:18081/" | tail -1)
sleep 2
rej=$(docker logs sv-badout 2>&1 | grep '"peer_rejected"' | tail -1)
echo "      $(echo "$rej" | grep -oE '"(event|reason|group)":"[^"]*"' | tr '\n' ' ')"
# The (honest, pinned-in) server sidecar accepts and dials the app, but the
# outbound side refuses the server's pin before sending a byte: bytes_in == 0.
# Tie it to THIS attempt: every pinned conn the server accepted from sv-badout's
# IP after the mark, and the conn_closed with that same conn id.
new=$(srvsince "$m")
ids=$(echo "$new" | grep '"tls_accepted"' | grep '"listener":1,' | grep "'$BAD_IP'" | grep -oE '"conn":[0-9]+' | cut -d: -f2)
dp_ok=1; nconn=0
for id in $ids; do
  nconn=$((nconn + 1))
  cl=$(echo "$new" | grep '"conn_closed"' | grep "\"conn\":$id,")
  echo "      server conn $id from $BAD_IP: $(echo "$cl" | grep -oE '"bytes_(in|out)":[0-9]+' | tr '\n' ' ')"
  echo "$cl" | grep -q '"bytes_in":0,' || dp_ok=0
done
[ "$nconn" -ge 1 ] || dp_ok=0
[ "$code" != 200 ] && echo "$rej" | grep -q 'upstream SPKI pin not in allowed_peers' && [ "$dp_ok" = 1 ] \
  && ok "(d') wrong-pin server refused (curl=$code); $nconn server conn(s) from sv-badout, each with 0 request bytes to the app" \
  || bad "(d') code=$code conns=$nconn"

echo
[ $fail = 0 ] && echo "ALL TCP CHECKS PASSED" || echo "SOME TCP CHECKS FAILED"
exit $fail
