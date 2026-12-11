#!/bin/bash
# S3 legacy matrix: five stock servers carried over PQC by a sidecar pair, with a
# real workload and pqc-scan grades before and after (packet s3-legacy-matrix.md).
#
#   bash sidecar/legacy/run.sh <postgres|mysql|redis|http|mqtt|all> [--out DIR] [--keep]
#
# Per app: build/start the stack (stock server + inbound sidecar in its netns; stock
# client + outbound sidecar in its netns), wait for the app through the whole path,
# run the server-first check (mysql, mqtt), a long-lived link held for
# WORKLOAD_SECONDS while the workload runs, check the results (row / message counts,
# HTTP 200s), read the link handshakes from the inbound sidecar's log, run pqc-scan
# (before: the app's own port, and the native-TLS configuration where the app has one;
# after: the twin listeners and the real mTLS link), then `down -v`.
#
# Environment (all optional):
#   LEGACY_CONF=v0|v1      sidecar config schema (conf/<v>/). v0 = wave 1 dry run on v0
#                          code; v1 = wave 2, needs S1 merged (cnsa2 profile).
#   LEGACY_TAG=s3-legacy   tag of the sidecar/certgen images this script builds
#   LEGACY_SIDECAR_IMAGE   sidecar image (default <IMAGE_NAME>:<LEGACY_TAG>, built here)
#   PQC_SCAN_IMAGE=pqc-scan:0.1.0   a separate PQC readiness scanner image (not in this repository)
#   WORKLOAD_SECONDS=60    pgbench -T and the held-link duration
#   S3_STAGE               label written to every results line
# Output: DIR/results.jsonl (ICD I-13 lines), DIR/raw/<app>/ (logs, scanner output).
# Exit 0 iff every gating check passed. Names come from the ONE constant
# (lattice_sidecar/product.py) via product-name.sh; no host port is published and
# nothing outside the local docker bridge is contacted.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
eval "$(sh "$HERE/../product-name.sh" env | sed 's/^/export /')"

APPS=()
OUT=""
KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    all) APPS=(postgres mysql redis http mqtt); shift ;;
    postgres|mysql|redis|http|mqtt) APPS+=("$1"); shift ;;
    --out) OUT=$2; shift 2 ;;
    --keep) KEEP=1; shift ;;
    *) echo "usage: run.sh <postgres|mysql|redis|http|mqtt|all>... [--out DIR] [--keep]" >&2; exit 64 ;;
  esac
done
[ ${#APPS[@]} -gt 0 ] || { echo "usage: run.sh <postgres|mysql|redis|http|mqtt|all>... [--out DIR] [--keep]" >&2; exit 64; }

export LEGACY_CONF=${LEGACY_CONF:-v0}
export LEGACY_TAG=${LEGACY_TAG:-s3-legacy}
export LEGACY_SIDECAR_IMAGE=${LEGACY_SIDECAR_IMAGE:-$IMAGE_NAME:$LEGACY_TAG}
PQC_SCAN_IMAGE=${PQC_SCAN_IMAGE:-pqc-scan:0.1.0}
W=${WORKLOAD_SECONDS:-60}
# docker (snap) sees $HOME/.cache but not /tmp
OUT=${OUT:-$(mktemp -d "$HOME/.cache/s3-legacy.XXXXXX")}
mkdir -p "$OUT/raw"
OUT=$(cd "$OUT" && pwd)
RES=$OUT/results.jsonl

export S3_DATE=$(date -u +%Y-%m-%d)
export S3_CONF=$LEGACY_CONF
export S3_STAGE=${S3_STAGE:-$([ "$LEGACY_CONF" = v0 ] && echo "wave1-dry-run-on-v0-code" || echo "wave2")}
case "$(uname -m)" in x86_64) export S3_ARCH=amd64 ;; aarch64|arm64) export S3_ARCH=arm64 ;; *) export S3_ARCH=$(uname -m) ;; esac
export S3_EMULATED=${S3_EMULATED:-false}
export S3_SIDECAR_REV=$(cd "$REPO" && git rev-parse --short HEAD)$(cd "$REPO" && git diff --quiet HEAD -- sidecar || echo "+dirty")

FAIL=0
say() { echo "[s3 $(date -u +%H:%M:%S)] $*"; }
J() { python3 "$HERE/record.py" "$@"; }
row() { # check result [k=v | k:=json ...]   (appends one I-13 line; prints it)
  local r; r=$(J row "$@"); echo "$r" >>"$RES"; echo "  -> $1: $2"
  [ "$2" = PASS ] || FAIL=1
}
jget() { python3 -c "import json,sys; d=json.loads(sys.argv[1]); print(d.get(sys.argv[2]) if not isinstance(d.get(sys.argv[2]), (dict, list)) else json.dumps(d.get(sys.argv[2])))" "$1" "$2"; }

# ---------------------------------------------------------------- per-app tables
port_of() { case $1 in postgres) echo 5432 ;; mysql) echo 3306 ;; redis) echo 6379 ;; http) echo 8080 ;; mqtt) echo 1883 ;; esac; }

ready_cmd() { # runs in the client container, through the outbound sidecar
  case $1 in
    postgres) echo 'pg_isready -q -h 127.0.0.1 -p 5432 -t 2 && psql -h 127.0.0.1 -U postgres -Atc "select 1" >/dev/null' ;;
    mysql) echo 'mysql -h127.0.0.1 -P3306 -uroot --ssl-mode=DISABLED --get-server-public-key -Ne "SELECT 1" >/dev/null 2>&1' ;;
    redis) echo '[ "$(redis-cli -h 127.0.0.1 -p 6379 PING)" = PONG ]' ;;
    http) echo '[ "$(curl -s -o /dev/null -w %{http_code} http://127.0.0.1:8080/)" = 200 ]' ;;
    mqtt) echo 'mosquitto_pub -h 127.0.0.1 -p 1883 -t s3/ready -m x' ;;
  esac
}

# A long-lived link held for $W seconds while the workload runs: one line of
# output per second over ONE connection (checked: line count and one session id).
held_cmd() {
  case $1 in
    postgres) echo "for i in \$(seq $W); do echo 'SELECT pg_backend_pid();'; sleep 1; done | psql -h 127.0.0.1 -U postgres -At" ;;
    mysql) echo "for i in \$(seq $W); do echo 'SELECT CONNECTION_ID();'; sleep 1; done | mysql -h127.0.0.1 -P3306 -uroot --ssl-mode=DISABLED --get-server-public-key -N" ;;
    redis) echo "for i in \$(seq $W); do redis-cli -h 127.0.0.1 PUBLISH s3held tick-\$i >/dev/null; sleep 1; done" ;;
    http) echo "curl -s --rate 1/s -w '%{http_code} %{num_connects}\n' \$(for i in \$(seq $W); do printf -- '-o /dev/null http://127.0.0.1:8080/held/%s ' \$i; done)" ;;
    mqtt) echo "for i in \$(seq $W); do mosquitto_pub -h 127.0.0.1 -t s3/tick -q 1 -m tick-\$i; sleep 1; done" ;;
  esac
}

# ---------------------------------------------------------------- helpers
cexec() { docker exec -e PGSSLMODE=disable -e PGPASSWORD="$LEGACY_DB_PASSWORD" -e MYSQL_PWD="$LEGACY_DB_PASSWORD" "$CLIENT" sh -c "$1"; }
cbg() { # name cmd: run in the client container in the background; rc -> /tmp/<name>.rc
  docker exec -d -e PGSSLMODE=disable -e PGPASSWORD="$LEGACY_DB_PASSWORD" -e MYSQL_PWD="$LEGACY_DB_PASSWORD" "$CLIENT" \
    sh -c "rm -f /tmp/$1.rc; ( $2 ) >/tmp/$1.out 2>/tmp/$1.err; echo \$? >/tmp/$1.rc"
}
cwait() { # name timeout -> prints rc ('timeout' if none)
  local i=0
  while [ $i -lt "$2" ]; do
    if docker exec "$CLIENT" test -f "/tmp/$1.rc"; then docker exec "$CLIENT" cat "/tmp/$1.rc"; return; fi
    sleep 1; i=$((i + 1))
  done
  echo timeout
}
cfetch() { docker exec "$CLIENT" cat "/tmp/$1.out" >"$RAW/$1.out" 2>/dev/null; docker exec "$CLIENT" cat "/tmp/$1.err" >"$RAW/$1.err" 2>/dev/null; }
wait_healthy() { # container timeout
  local i=0 s
  while [ $i -lt "$2" ]; do
    s=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$1" 2>/dev/null)
    [ "$s" = healthy ] && return 0
    sleep 1; i=$((i + 1))
  done
  return 1
}

scan() { # label target-netns-or-network target listener-description expect-exit expect-text
  local label=$1 net=$2 target=$3 listener=$4 ex=$5 txt=$6 d="$RAW/scan-$1" rc res
  mkdir -p "$d"   # the scanner runs as the invoking user, so the dir needs no wider mode
  docker run --rm --user "$(id -u):$(id -g)" --network "$net" -v "$d:/out" "$PQC_SCAN_IMAGE" tls "$target" --out /out --quiet \
    >"$d/stdout.txt" 2>"$d/stderr.txt"
  rc=$?
  echo "$rc" >"$d/exit_code"
  res=$(J scan "$d" "$label" "$listener" "$ex" "$txt")
  echo "    pqc-scan $target ($listener): exit $rc; $(jget "$res" verdict_lines)"
  SCAN_JSON=$res
}

teardown() {
  [ -n "${DCAPP:-}" ] || return 0
  if [ "$KEEP" = 1 ]; then say "--keep: stack $LEGACY_PROJECT left running"; return 0; fi
  docker compose -f "$HERE/$DCAPP/compose.yml" --profile native-tls --profile tools down -v --remove-orphans >/dev/null 2>&1
  DCAPP=""
}
trap teardown EXIT

# ---------------------------------------------------------------- one app
run_app() {
  local app=$1 port rc t0 links
  port=$(port_of "$app")
  export LEGACY_PROJECT="$PRODUCT_NAME-legacy-$app"
  export LEGACY_DB_PASSWORD=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')  # per run, never written down
  RAW=$OUT/raw/$app
  mkdir -p "$RAW"
  DCAPP=$app
  dc() { docker compose -f "$HERE/$app/compose.yml" "$@"; }
  local NET="${LEGACY_PROJECT}_legacy"
  export S3_EVIDENCE="raw/$app/" S3_PEER_VERSION=n/a

  say "== $app: build + up ($LEGACY_CONF config, image $LEGACY_SIDECAR_IMAGE)"
  dc down -v --remove-orphans >/dev/null 2>&1   # a stack left by an earlier --keep run of this script
  # The sidecar image was built ONCE for the whole run (main, below); up without --build, so
  # every stack's sidecar-in, sidecar-out and probe run that one image id (RUN_IMAGE_ID).
  if ! dc up -d >"$RAW/up.log" 2>&1; then
    export S3_PEER="$app" S3_SIDECAR_IMAGE_ID=none S3_SIDECAR_IMAGE_ID_OUT=none S3_SIDECAR_OPENSSL=none S3_SIDECAR_OPENSSL_OUT=none
    tail -20 "$RAW/up.log"; row "$app-stack-up" FAIL detail="compose up failed: raw/$app/up.log"; teardown; return
  fi
  CLIENT=$(dc ps -q client); SERVER=$(dc ps -q server)
  local SIN SOUT; SIN=$(dc ps -q sidecar-in); SOUT=$(dc ps -q sidecar-out)
  # image_digest = the image id the inbound container (the graded listeners) actually runs;
  # image_digest_out = the outbound container's. Read from the containers, not from the tag.
  export S3_SIDECAR_IMAGE_ID=$(docker inspect -f '{{.Image}}' "$SIN")
  export S3_SIDECAR_IMAGE_ID_OUT=$(docker inspect -f '{{.Image}}' "$SOUT")
  export S3_SIDECAR_OPENSSL=$(docker exec "$SIN" python -c "import ssl; print(ssl.OPENSSL_VERSION)")
  export S3_SIDECAR_OPENSSL_OUT=$(docker exec "$SOUT" python -c "import ssl; print(ssl.OPENSSL_VERSION)")
  local simg; simg=$(docker inspect -f '{{.Config.Image}}' "$SERVER")
  export S3_PEER="$app: $simg"
  wait_healthy "$SOUT" 60 || { row "$app-stack-up" FAIL detail="outbound sidecar not healthy"; dc logs --no-color >"$RAW/compose.log" 2>&1; teardown; return; }

  say "$app: waiting for the app through client -> outbound sidecar -> PQC -> inbound sidecar -> server"
  t0=$(date +%s); rc=1
  while [ $(( $(date +%s) - t0 )) -lt 180 ]; do
    cexec "$(ready_cmd "$app")" >/dev/null 2>&1 && { rc=0; break; }
    sleep 2
  done
  if [ $rc != 0 ]; then
    row "$app-stack-up" FAIL detail="app not reachable through the sidecar pair in 180 s"
    dc logs --no-color >"$RAW/compose.log" 2>&1; teardown; return
  fi
  local ready_s=$(( $(date +%s) - t0 ))
  # the app's version is read BEFORE the first row is written (wave 1 wrote the stack-up row
  # with the previous app's value)
  export S3_PEER_VERSION=$(case $app in
      postgres) cexec 'psql -h 127.0.0.1 -U postgres -Atc "show server_version"' ;;
      mysql) cexec 'mysql -h127.0.0.1 -uroot --ssl-mode=DISABLED --get-server-public-key -Ne "SELECT VERSION()"' ;;
      redis) cexec 'redis-cli -h 127.0.0.1 INFO server' | sed -n 's/^redis_version:\(.*\)\r*$/\1/p' | tr -d '\r' ;;
      http) echo "traefik/whoami v1.11" ;;
      mqtt) docker exec "$SERVER" mosquitto -h 2>&1 | sed -n '1s/.*version \([0-9.]*\).*/\1/p' ;;
    esac)
  [ -n "$S3_PEER_VERSION" ] || S3_PEER_VERSION=unknown
  row "$app-stack-up" PASS detail="ready through the sidecar pair after $ready_s s"
  [ "$S3_SIDECAR_IMAGE_ID" = "$S3_SIDECAR_IMAGE_ID_OUT" ] && [ "$S3_SIDECAR_IMAGE_ID" = "$RUN_IMAGE_ID" ]
  row "$app-image-identity" "$([ $? = 0 ] && echo PASS || echo FAIL)" run_image_id="$RUN_IMAGE_ID" \
    detail="inbound and outbound sidecar containers both run the one image built at the start of this run (image_digest = inbound, image_digest_out = outbound, run_image_id = the build)"

  # ---- server-first (Do 4)
  if [ "$app" = mysql ] || [ "$app" = mqtt ]; then
    say "$app: server-first check through the outbound sidecar"
    dc run --rm --no-deps probe "$app" "$port" >"$RAW/server-first.jsonl" 2>"$RAW/server-first.err"
    rc=$?
    cat "$RAW/server-first.jsonl"
    row "$app-server-first" "$([ $rc = 0 ] && echo PASS || echo FAIL)" \
      "checks:=[$(paste -sd, "$RAW/server-first.jsonl")]"
  fi

  # ---- long-lived link + workload
  say "$app: held link for ${W}s + workload"
  case $app in
    redis) cbg sub "timeout $((W + 900)) redis-cli -h 127.0.0.1 SUBSCRIBE s3held" ;;
    mqtt) MQTT_SUB_W=$(J mqtt-sub-lifetime "$W")   # outlives the paced phase's worst case (review Major 1)
          cbg sub "mosquitto_sub -h 127.0.0.1 -t 's3/#' -q 1 -v -C $((10000 + W)) -W $MQTT_SUB_W" ;;
  esac
  [ "$app" = redis ] || [ "$app" = mqtt ] && sleep 2
  cbg held "$(held_cmd "$app")"
  workload "$app"
  rc=$(cwait held $((W + 120))); cfetch held
  held_check "$app" "$rc"
  # not gating, and only after the held MQTT subscriber is collected (review Major 1)
  [ "$app" = mqtt ] && mqtt_burst

  # ---- the link itself: every client connection crossed listener 0 (mTLS, pinned)
  dc logs --no-color sidecar-in >"$RAW/sidecar-in.log" 2>&1
  dc logs --no-color sidecar-out >"$RAW/sidecar-out.log" 2>&1
  links=$(J links "$RAW/sidecar-in.log")
  echo "    link: $links"
  python3 -c "import json,sys; d=json.loads(sys.argv[1]); g=d['link_groups']; \
sys.exit(0 if d['link_accepted']>0 and set(g)=={'SecP384r1MLKEM1024'} and d['link_peer_rejected']==0 and d['link_handshake_failed']==0 else 1)" "$links"
  row "$app-link" "$([ $? = 0 ] && echo PASS || echo FAIL)" "link:=$links" \
    detail="inbound sidecar listener 0 (mTLS, pinned): every handshake SecP384r1MLKEM1024, none rejected or failed"

  # ---- before grade: the app's own port, no sidecar in the path (Do 2)
  say "$app: pqc-scan before (app port, scanned from inside the server's network namespace)"
  scan "before-plain" "container:$SERVER" "127.0.0.1:$port" "$app's own plaintext port 127.0.0.1:$port (no sidecar in the path)" 3 \
    "TCP open but no TLS handshake succeeded"
  row "$app-before-plain" "$(jget "$SCAN_JSON" ok | sed 's/True/PASS/;s/False/FAIL/')" "scan:=$SCAN_JSON" \
    detail="plaintext is reported by pqc-scan as not probed (exit 3), not as a grade"

  native_tls "$app" "$NET"

  # ---- after: real link (mTLS) and the twins (Do 3)
  say "$app: pqc-scan after ($LEGACY_CONF config)"
  scan "twin-strict" "$NET" "server:9444" "inbound sidecar listener 1, twin of the link: same profile, fallback off, NO client cert required" 0 ""
  local TWIN=$SCAN_JSON
  row "$app-after-twin-fallback-off" "$(jget "$SCAN_JSON" ok | sed 's/True/PASS/;s/False/FAIL/')" "scan:=$SCAN_JSON" \
    detail="twin listener graded, not the mTLS link itself"
  # The real link. pqc-scan has no client-certificate option, but under TLS 1.3 its
  # s_client probes still complete the handshake from the client's side (the server's
  # refusal of the missing client cert comes after), so pqc-scan grades the link's
  # groups and server chain. Gating: the link and its twin must give the same grade and
  # the same accepted groups, i.e. the twin is a faithful stand-in for the link.
  scan "link-mtls" "$NET" "server:9443" "inbound sidecar listener 0, the real link (mTLS, client cert required, pinned)" "$(jget "$TWIN" scanner_exit)" ""
  python3 -c "import json,sys; a,b=json.loads(sys.argv[1]),json.loads(sys.argv[2]); \
sys.exit(0 if a['scanner_exit']==b['scanner_exit'] and a['groups_accepted']==b['groups_accepted'] and a['worst_grade']==b['worst_grade'] else 1)" "$SCAN_JSON" "$TWIN"
  row "$app-after-link-mtls" "$([ $? = 0 ] && echo PASS || echo FAIL)" "scan:=$SCAN_JSON" \
    detail="the real mTLS link scanned too (client-side handshake view, no client cert); PASS = same exit code, worst grade and accepted groups as its twin"
  scan "twin-fallback" "$NET" "server:9445" "inbound sidecar listener 2, twin with classical fallback ON, NO client cert required" 1 ""
  row "$app-after-twin-fallback-on" "$(jget "$SCAN_JSON" ok | sed 's/True/PASS/;s/False/FAIL/')" "scan:=$SCAN_JSON" \
    detail="twin listener graded, not the mTLS link itself"

  dc logs --no-color >"$RAW/compose.log" 2>&1
  teardown
  say "$app: done (stack down -v)"
}

workload() {
  local app=$1 rc
  case $app in
    postgres)
      cexec "pgbench -h 127.0.0.1 -U postgres -i -s 1 postgres" >"$RAW/pgbench-init.log" 2>&1; rc=$?
      cexec "pgbench -h 127.0.0.1 -U postgres -T $W -c 4 -j 2 postgres" >"$RAW/pgbench.log" 2>&1; rc=$((rc + $?))
      local tx fail acc hist
      tx=$(sed -n 's/^number of transactions actually processed: \([0-9]*\).*/\1/p' "$RAW/pgbench.log")
      fail=$(sed -n 's/^number of failed transactions: \([0-9]*\).*/\1/p' "$RAW/pgbench.log")
      acc=$(cexec 'psql -h 127.0.0.1 -U postgres -Atc "select count(*) from pgbench_accounts"')
      hist=$(cexec 'psql -h 127.0.0.1 -U postgres -Atc "select count(*) from pgbench_history"')
      echo "    pgbench rc-sum=$rc tx=$tx failed=$fail accounts=$acc history=$hist"
      [ $rc = 0 ] && [ "${fail:-x}" = 0 ] && [ "$acc" = 100000 ] && [ -n "$tx" ] && [ "$hist" = "$tx" ]
      row postgres-workload "$([ $? = 0 ] && echo PASS || echo FAIL)" transactions="$tx" failed="$fail" \
        pgbench_accounts="$acc" pgbench_history="$hist" \
        detail="pgbench -i -s 1 then -T $W -c 4 -j 2; accounts must be 100000 and history rows = transactions processed"
      ;;
    mysql)
      # mysqlslap (the packet's tool) is not in the stock mysql:8.4 image (it ships mysql,
      # mysqladmin, mysqldump, mysqlsh). Until a stock image with mysqlslap is pinned,
      # the load is 8 concurrent stock `mysql` sessions, each running 500 INSERT + SELECT.
      local M="mysql -h127.0.0.1 -P3306 -uroot --ssl-mode=DISABLED --get-server-public-key -N"
      if cexec "command -v mysqlslap" >/dev/null 2>&1; then
        cexec "mysqlslap -h127.0.0.1 -P3306 -uroot --ssl-mode=DISABLED --get-server-public-key --auto-generate-sql \
               --concurrency=8 --number-of-queries=4000 --iterations=3" >"$RAW/mysqlslap.log" 2>&1; rc=$?
      else
        echo "mysqlslap not in the stock image; 8 concurrent mysql sessions x 500 INSERT+SELECT instead" >"$RAW/mysqlslap.log"
        cexec "$M -e 'DROP DATABASE IF EXISTS s3load; CREATE DATABASE s3load; CREATE TABLE s3load.t (id INT AUTO_INCREMENT PRIMARY KEY, c INT, n INT)'" >>"$RAW/mysqlslap.log" 2>&1
        cexec "for c in 1 2 3 4 5 6 7 8; do (seq 500 | sed \"s/.*/INSERT INTO s3load.t (c, n) VALUES (\$c, &); SELECT COUNT(*) FROM s3load.t WHERE c = \$c;/\" | $M >/tmp/load-\$c.out 2>&1; echo \$? >/tmp/load-\$c.rc) & done; wait; \
               cat /tmp/load-*.rc | sort | uniq -c; for c in 1 2 3 4 5 6 7 8; do tail -1 /tmp/load-\$c.out; done" >>"$RAW/mysqlslap.log" 2>&1; rc=$?
      fi
      cexec "$M -e \"DROP DATABASE IF EXISTS s3; CREATE DATABASE s3; \
             CREATE TABLE s3.t (n INT PRIMARY KEY); SET SESSION cte_max_recursion_depth = 20000; \
             INSERT INTO s3.t WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n < 10000) SELECT n FROM c; \
             SELECT COUNT(*), SUM(n) FROM s3.t\"" >"$RAW/mysql-rows.log" 2>&1; rc=$((rc + $?))
      local avg cnt load
      avg=$(sed -n 's/.*Average number of seconds to run all queries: \([0-9.]*\).*/\1/p' "$RAW/mysqlslap.log")
      load=$(cexec "$M -e 'SELECT COUNT(*), COUNT(DISTINCT c) FROM s3load.t'" 2>/dev/null | tr -s '\t ' ' ')
      cnt=$(tr -s '\t ' ' ' <"$RAW/mysql-rows.log" | tail -1)
      echo "    mysql load rc-sum=$rc mysqlslap_avg=${avg:-n/a} load_rows=${load:-n/a}; rows: $cnt"
      if [ -n "$avg" ]; then [ $rc = 0 ] && [ "$cnt" = "10000 50005000" ]
      else [ $rc = 0 ] && [ "$load" = "4000 8" ] && [ "$cnt" = "10000 50005000" ]; fi
      row mysql-workload "$([ $? = 0 ] && echo PASS || echo FAIL)" mysqlslap_avg_s="${avg:-not in image}" \
        concurrent_load_rows="${load:-n/a}" rows="$cnt" \
        detail="mysqlslap -c 8 -q 4000 x3 if the stock image has it, else 8 concurrent mysql sessions x 500 INSERT+SELECT (must give 4000 rows from 8 sessions); then 10000 rows inserted, COUNT/SUM must be 10000 50005000"
      ;;
    redis)
      cexec "redis-benchmark -h 127.0.0.1 -q -n 100000" >"$RAW/redis-benchmark.log" 2>&1; rc=$?
      cexec "redis-cli -h 127.0.0.1 DEL s3list >/dev/null; seq 1000 | sed 's/^/RPUSH s3list v/' | redis-cli -h 127.0.0.1 >/dev/null; \
             redis-cli -h 127.0.0.1 LLEN s3list" >"$RAW/redis-rows.log" 2>&1; rc=$((rc + $?))
      local rb len
      rb=$(J redis-bench "$RAW/redis-benchmark.log")
      len=$(tail -1 "$RAW/redis-rows.log")
      echo "    redis-benchmark rc-sum=$rc $rb; LLEN=$len"
      [ $rc = 0 ] && [ "$len" = 1000 ] && python3 -c "import json,sys; sys.exit(0 if json.loads(sys.argv[1])['ok'] else 1)" "$rb"
      row redis-workload "$([ $? = 0 ] && echo PASS || echo FAIL)" "benchmark:=$rb" llen="$len" \
        detail="redis-benchmark -q -n 100000: each of the image's 21 default tests (record.py REDIS_BENCH_TESTS) must report requests per second, no error line; 1000 RPUSH over one pipe, LLEN must be 1000"
      # NOT gating: single LRANGE tests through the pair, after the full run (notes finding 1)
      local t res="{"
      for t in lrange_100 lrange_300 lrange_600; do
        cexec "redis-benchmark -h 127.0.0.1 -q -n 100000 -c 50 -t $t" >"$RAW/single-$t.log" 2>&1
        local rc1=$? sum
        sum=$(tr '\r' '\n' <"$RAW/single-$t.log" | grep -c 'requests per second'); local e1; e1=$(grep -c '^Error' "$RAW/single-$t.log")
        res="$res\"$t\":{\"rc\":$rc1,\"summaries\":$sum,\"errors\":$e1},"
      done
      res="${res%,}}"
      echo "    single LRANGE tests through the pair (not gating): $res"
      row redis-single-lrange-observation PASS "single:=$res" gating:=false \
        detail="NOT gating: redis-benchmark -q -n 100000 -c 50 -t <one LRANGE test> through the pair, run after the full benchmark on the same stack; raw/redis/single-*.log"
      ;;
    http)
      cexec "for i in \$(seq 200); do curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/loop/\$i; done" >"$RAW/curl-loop.log" 2>&1; rc=$?
      cexec "curl -s http://127.0.0.1:8080/" >"$RAW/whoami.txt" 2>&1
      local ok200
      ok200=$(grep -cx 200 "$RAW/curl-loop.log")
      echo "    curl loop rc=$rc 200s=$ok200/200; app saw RemoteAddr $(sed -n 's/^RemoteAddr: //p' "$RAW/whoami.txt")"
      [ $rc = 0 ] && [ "$ok200" = 200 ]
      row http-workload "$([ $? = 0 ] && echo PASS || echo FAIL)" http_200="$ok200" \
        app_remote_addr="$(sed -n 's/^RemoteAddr: //p' "$RAW/whoami.txt" | tr -d '\r')" \
        detail="200 separate curl requests, each must be HTTP 200; the app sees the inbound sidecar (127.0.0.1) as the client"
      ;;
    mqtt)
      # 10000 QoS 1 messages in 20 batches of 500; the harness waits for the held
      # subscriber to catch up before the next batch. Stock mosquitto queues at most
      # 1000 messages per slow QoS 1 subscriber (max_queued_messages) and drops the
      # rest, even with no sidecar (see the burst observation below), so an unpaced
      # burst measures the broker's queue, not the link.
      local b rc=0 got
      for b in $(seq 20); do   # 20 x (up to 30 s wait) = record.py MQTT_BATCHES / MQTT_BATCH_WAIT_S
        cexec "seq $(( (b - 1) * 500 + 1 )) $(( b * 500 )) | mosquitto_pub -h 127.0.0.1 -t s3/bulk -q 1 -l" >>"$RAW/mosquitto-pub.log" 2>&1 || rc=1
        local i=0; while [ $i -lt 60 ]; do
          got=$(docker exec "$CLIENT" grep -c '^s3/bulk ' /tmp/sub.out); [ "$got" -ge $((b * 500)) ] && break
          sleep 0.5; i=$((i + 1)); done
      done
      echo "    mosquitto_pub 10000 lines in 20 paced batches rc=$rc"
      MQTT_PUB_RC=$rc
      ;;
  esac
}

mqtt_burst() { # NOT gating: unpaced 10000 x QoS 1 burst, through the pair and directly (no sidecar)
  local where c res="{"
  for where in pair direct; do
    c=$([ "$where" = pair ] && echo "$CLIENT" || echo "$SERVER")
    docker exec -d "$c" sh -c "mosquitto_sub -h 127.0.0.1 -t 'burst/#' -q 1 -C 10000 -W 60 >/tmp/burst.sub 2>&1"
    sleep 2
    docker exec "$c" sh -c "seq 1 10000 | mosquitto_pub -h 127.0.0.1 -t burst/b -q 1 -l" >/dev/null 2>&1
    sleep 8
    local n; n=$(docker exec "$c" grep -c . /tmp/burst.sub)
    docker exec "$c" sh -c 'pkill -f "burst/#" 2>/dev/null; true'
    res="$res\"$where\":$n,"
  done
  res="${res%,}}"
  echo "    burst observation (received of 10000): $res"
  row mqtt-burst-observation PASS "received_of_10000:=$res" gating:=false \
    detail="NOT gating: unpaced 10000 x QoS 1 burst; 'direct' runs pub and sub in the broker's own netns with no sidecar. Stock mosquitto drops beyond max_queued_messages=1000 for a slow subscriber; the gap between pair and direct is the sidecar's added per-message latency (S4)"
}

held_check() {
  local app=$1 rc=$2 lines uniq ok=1
  case $app in
    postgres|mysql)
      lines=$(grep -c . "$RAW/held.out"); uniq=$(sort -u "$RAW/held.out" | grep -c .)
      [ "$rc" = 0 ] && [ "$lines" = "$W" ] && [ "$uniq" = 1 ] && ok=0
      row "$app-held-link" "$([ $ok = 0 ] && echo PASS || echo FAIL)" seconds="$W" replies="$lines" distinct_sessions="$uniq" \
        detail="one client session held for $W s, one query per second; replies must be $W from 1 session id"
      ;;
    http)
      lines=$(grep -c '^200 ' "$RAW/held.out")
      local conns; conns=$(awk '{s+=$2} END {print s+0}' "$RAW/held.out")
      [ "$rc" = 0 ] && [ "$lines" = "$W" ] && [ "$conns" = 1 ] && ok=0
      row http-held-link "$([ $ok = 0 ] && echo PASS || echo FAIL)" seconds="$W" http_200="$lines" tcp_connects="$conns" \
        detail="curl --rate 1/s, $W requests on one keep-alive connection: $W x 200 and exactly 1 connect"
      ;;
    redis)
      local subrc; subrc=$(docker exec "$CLIENT" sh -c 'test -f /tmp/sub.rc && cat /tmp/sub.rc || echo running')
      docker exec "$CLIENT" sh -c 'pkill -f "redis-cli -h 127.0.0.1 SUBSCRIBE" 2>/dev/null; true'
      sleep 1; cfetch sub
      lines=$(grep -c '^tick-' "$RAW/sub.out")
      [ "$rc" = 0 ] && [ "$subrc" = running ] && [ "$lines" = "$W" ] && ok=0
      row redis-held-link "$([ $ok = 0 ] && echo PASS || echo FAIL)" seconds="$W" messages="$lines" subscriber_alive_at_end="$subrc" \
        detail="one SUBSCRIBE connection held across the benchmark; $W PUBLISHes (1/s) must all arrive and the subscriber must still be connected"
      ;;
    mqtt)
      local subrc ticks ms
      subrc=$(cwait sub 120)
      # a subscriber still waiting for its count is stopped here, AFTER the phase, and says so
      [ "$subrc" = timeout ] && docker exec "$CLIENT" sh -c 'pkill -f "[m]osquitto_sub -h 127.0.0.1 -t s3/" 2>/dev/null; true' && sleep 1
      cfetch sub
      ticks=$(grep -c '^s3/tick ' "$RAW/sub.out")
      ms=$(J mqtt-sub "$RAW/sub.out" "$RAW/sub.err" 10000)
      echo "    mqtt sub: $ms (subscriber lifetime -W ${MQTT_SUB_W}s)"
      python3 -c "import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d['received']==10000 and d['distinct']==10000 else 1)" "$ms" \
        && [ "${MQTT_PUB_RC:-1}" = 0 ]
      row mqtt-workload "$([ $? = 0 ] && echo PASS || echo FAIL)" published=10000 "sub:=$ms" subscriber_lifetime_s="$MQTT_SUB_W" \
        detail="mosquitto_pub -q 1 -l of 10000 lines in 20 paced batches; the held mosquitto_sub must receive all 10000, all distinct. sub.loss_attributable_to_link is false when the subscriber died of its own -W (a harness cause, not the link)"
      [ "$rc" = 0 ] && [ "$subrc" = 0 ] && [ "$ticks" = "$W" ] && ok=0
      row mqtt-held-link "$([ $ok = 0 ] && echo PASS || echo FAIL)" seconds="$W" ticks="$ticks" subscriber_rc="$subrc" \
        detail="one mosquitto_sub held for the whole run (10000 bulk + $W ticks at 1/s) on one connection; exits 0 after exactly that count"
      ;;
  esac
}

native_tls() { # the app's native TLS, where it has one (before grade, Do 2). Recorded, not gating:
  # the grade is pqc-scan's own verdict on the stock server's TLS with our classical test cert.
  local app=$1 NET=$2 why
  case $app in
    postgres|redis)
      local p; p=$([ "$app" = postgres ] && echo 5432 || echo 6380)
      dc --profile native-tls up -d server-tls >"$RAW/server-tls-up.log" 2>&1
      local i=0; while [ $i -lt 90 ]; do
        docker run --rm --network "$NET" --entrypoint sh "$PQC_SCAN_IMAGE" -c "nc -z server-tls $p" 2>/dev/null && break
        sleep 2; i=$((i + 1)); done
      [ "$app" = postgres ] && sleep 3   # the entrypoint's init server stops; the final one starts
      scan "before-native-tls" "$NET" "server-tls:$p" "$app native TLS on :$p (stock server, TLS server flags only, classical P-384/ECDSA-SHA384 test cert; no sidecar)" -1 ""
      dc --profile native-tls logs --no-color server-tls >"$RAW/server-tls.log" 2>&1
      ;;
    mysql)
      # MySQL 8.4 has TLS on by default (auto-generated certs) on :3306, negotiated after the
      # greeting. pqc-scan has no STARTTLS option, so there is no separate native-TLS scan: the
      # row carries NO scan object (it must not be read as a grade of another listener) and
      # names the plaintext-port scan whose result shows why.
      row mysql-before-native-tls PASS "scan:=null" gating:=false \
        native_tls_listener="mysql native TLS on :3306 (in-protocol, after the server greeting)" \
        detail="NOT PROBED by pqc-scan: no STARTTLS option. The only scan of :3306 is the mysql-before-plain row (exit $(jget "$SCAN_JSON" scanner_exit): $(jget "$SCAN_JSON" error)). Scanner gap (notes/s3.md); supplement: the starttls row"
      starttls mysql server:3306 "$NET"
      return ;;
    *) return ;;
  esac
  if [ "$(jget "$SCAN_JSON" scanner_exit)" = 3 ]; then
    why="NOT PROBED by pqc-scan: $(jget "$SCAN_JSON" error). The app negotiates TLS inside its own protocol (SSLRequest) and pqc-scan has no STARTTLS option: scanner gap (notes/s3.md)"
  else
    why="probed by pqc-scan: grade $(jget "$SCAN_JSON" grade) (exit $(jget "$SCAN_JSON" scanner_exit)); not gating"
  fi
  row "$app-before-native-tls" PASS "scan:=$SCAN_JSON" gating:=false detail="$why"
  case $app in postgres) starttls postgres server-tls:5432 "$NET" ;; esac
}

starttls() { # proto target net: SUPPLEMENTARY, not a pqc-scan grade
  local proto=$1 target=$2 net=$3 g out res="{"
  for g in default SecP384r1MLKEM1024 X25519MLKEM768 secp384r1; do
    local ga=(); [ "$g" = default ] || ga=(-groups "$g")
    out=$(docker run --rm --network "$net" --entrypoint openssl "$PQC_SCAN_IMAGE" s_client -connect "$target" \
          -starttls "$proto" -brief "${ga[@]}" </dev/null 2>&1)
    echo "$out" >"$RAW/starttls-$proto-$g.txt"
    local v grp
    v=$(echo "$out" | sed -n 's/^Protocol version: *//p' | head -1)
    grp=$(echo "$out" | sed -n 's/^Negotiated TLS1.3 group: *//p;s/^Peer Temp Key: *//p;s/^Server Temp Key: *//p' | head -1)
    res="$res\"$g\":{\"handshake\":$([ -n "$v" ] && echo true || echo false),\"protocol\":\"$v\",\"group_or_temp_key\":\"$grp\"},"
  done
  res="${res%,}}"
  echo "    supplementary openssl s_client -starttls $proto: $res"
  row "$APPNAME-native-tls-starttls-supplementary" PASS "starttls:=$res" gating:=false \
    scanner_openssl="$SCAN_OPENSSL" \
    detail="SUPPLEMENTARY, not a pqc-scan grade: $SCAN_OPENSSL s_client -starttls $proto (from the pqc-scan image) with one group per try"
}

# ---------------------------------------------------------------- main
say "S3 legacy matrix: apps=${APPS[*]} conf=$LEGACY_CONF W=${W}s stage=$S3_STAGE out=$OUT"
docker image inspect "$PQC_SCAN_IMAGE" >/dev/null 2>&1 || { echo "pqc-scan image $PQC_SCAN_IMAGE not present (a separate PQC readiness scanner, not part of this repository)" >&2; exit 1; }
SCAN_OPENSSL=$(docker run --rm --network none --entrypoint openssl "$PQC_SCAN_IMAGE" version | sed 's/ (Library.*//')
# ONE build of the sidecar + certgen images for the whole run (review Major 2: a build per
# stack moved the tag to a new image id per app). Any app's compose file names the same build.
say "build: $LEGACY_SIDECAR_IMAGE and the certgen image, once for all apps"
if ! LEGACY_PROJECT="$PRODUCT_NAME-legacy-build" LEGACY_DB_PASSWORD=unused \
     docker compose -f "$HERE/${APPS[0]}/compose.yml" build certgen sidecar-in >"$OUT/build.log" 2>&1; then
  tail -20 "$OUT/build.log"; echo "sidecar image build failed: $OUT/build.log" >&2; exit 1
fi
RUN_IMAGE_ID=$(docker image inspect "$LEGACY_SIDECAR_IMAGE" --format '{{.Id}}')
say "build: $LEGACY_SIDECAR_IMAGE = $RUN_IMAGE_ID"
for a in "${APPS[@]}"; do
  APPNAME=$a
  run_app "$a"
done
P=$(grep -c '"result":"PASS"' "$RES" 2>/dev/null); F=$(grep -vc '"result":"PASS"' "$RES" 2>/dev/null)
say "results: $RES ($P PASS, $F not PASS)"
[ $FAIL = 0 ] && say "ALL CHECKS PASSED" || say "SOME CHECKS FAILED"
exit $FAIL
