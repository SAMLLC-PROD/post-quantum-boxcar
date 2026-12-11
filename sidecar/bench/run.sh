#!/usr/bin/env bash
# S4 performance harness (packet s4-perf.md). One configuration per call:
#
#   bash sidecar/bench/run.sh <config> [options]
#
# <config> is a file in sidecar/bench/configs/ (A, B, C-ecdsa, C-mldsa65, D: the
# packet's A-D; D0, Bh0, Dh0: v0 stand-ins for the wave-1 dry runs).
#
# Options (defaults = the packet's full measurement):
#   --runs N         runs per measurement (5)
#   --n N            handshakes per run (1000), sequential new connections
#   --warmup N       handshakes discarded before each run (50)
#   --pcap-n N       handshakes captured for the bytes-on-the-wire count (10)
#   --bulk-bytes N   bulk transfer size per run, each direction (1073741824 = 1 GiB)
#   --http-secs S    seconds per HTTP request-rate run (10)
#   --http-conc "L"  concurrency levels (default "10 100")
#   --http-procs N   client processes sharing that concurrency (default 8; one Python
#                    client process saturates a core near 28k req/s on the dev host)
#   --hold "L"       idle connection counts to hold (default "100 1000")
#   --hold-secs S    seconds each hold lasts (5)
#   --only LIST      subset of hs,bytes,bulk,http,mem (default all)
#   --out DIR        result dir (default results/s4/runs/<UTC date>-<config>[-<tag>])
#   --tag T          suffix for the default result dir
#   --label L        free text stored with the run (e.g. "dry run, v0")
#
# Environment:
#   SIDECAR_TEST_IMAGE   reference test image: app, client, PKI (default sidecar-test:local)
#   BENCH_SIDECAR_IMAGE  run the sidecar from this product image (wave 2: S6's image).
#                        Unset = "source" mode: the sidecar runs from this tree's sidecar/
#                        inside SIDECAR_TEST_IMAGE (wave 1).
#   BENCH_TOOLS_IMAGE    image with tcpdump (default sidecar-verify-tools:local, S0's)
#   BENCH_CPUSET_SERVER / BENCH_CPUSET_CLIENT   optional --cpuset-cpus for the two sides
#
# Topology (docker bridge only, no published ports, no host contacted):
#   [cli netns] bench client --127.0.0.1:18080--> client sidecar ==TLS==> [app netns] server
#   sidecar :9443 --127.0.0.1:8080--> bench app; :9444 -> whoami :8081.
#   A: bench client -> app:8080 directly (one bridge hop, as in the pair).
#   tls (half pair): bench client does TLS itself -> server sidecar :9443.
# Phase order: memory (idle, held links) -> handshakes + bytes -> bulk -> HTTP; the
# sidecars are restarted (docker restart) before each phase after the first.
# Every number is written to <out>/raw/ first; report.py derives the summary from raw/ only.
# Exit: 0 ok, 3 configuration NOT RUNNABLE on this tree (recorded), 4 measured but a check FAILED
# (negotiated parameters, capture verdict, RSS sample outside the hold; every file still written,
# report.py decides), other = harness failure.
# Every `docker run` has --pull=never: a missing image is an error, never a registry contact.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(git -C "$HERE" rev-parse --show-toplevel)
CFG=${1:?usage: run.sh <config> [options]  (configs: $(cd "$HERE/configs" && ls *.conf | sed 's/.conf$//' | tr '\n' ' '))}
shift
[ -f "$HERE/configs/$CFG.conf" ] || { echo "no config $CFG in $HERE/configs" >&2; exit 64; }
RUNS=5 N=1000 WARMUP=50 PCAP_N=10 BULK=1073741824 HTTP_SECS=10 HTTP_CONC="10 100" HTTP_PROCS=8 HOLD="100 1000" HOLD_SECS=5
ONLY=hs,bytes,bulk,http,mem OUT= TAG= LABEL=
while [ $# -gt 0 ]; do
  case "$1" in
    --runs) RUNS=$2 ;; --n) N=$2 ;; --warmup) WARMUP=$2 ;; --pcap-n) PCAP_N=$2 ;; --bulk-bytes) BULK=$2 ;;
    --http-secs) HTTP_SECS=$2 ;; --http-conc) HTTP_CONC=$2 ;; --http-procs) HTTP_PROCS=$2 ;; --hold) HOLD=$2 ;; --hold-secs) HOLD_SECS=$2 ;;
    --only) ONLY=$2 ;; --out) OUT=$2 ;; --tag) TAG=$2 ;; --label) LABEL=$2 ;;
    *) echo "unknown option $1" >&2; exit 64 ;;
  esac
  shift 2
done
want() { case ",$ONLY," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }

DESC= SCHEMA= CLIENT= SERVER_TOML= CLIENT_TOML= TLS_GROUPS= TLS_SIGALGS= TLS_CERT= TLS_TRUST= EXPECT_GROUP=
EXPECT_SERVER_SIGALG= EXPECT_CLIENT_SIGALG= EXPECT_CIPHER=
# shellcheck disable=SC1090
. "$HERE/configs/$CFG.conf"

TEST_IMG=${SIDECAR_TEST_IMAGE:-sidecar-test:local}
TOOLS_IMG=${BENCH_TOOLS_IMAGE:-sidecar-verify-tools:local}
SC_IMG=${BENCH_SIDECAR_IMAGE:-}
MODE=$([ -n "$SC_IMG" ] && echo image || echo source)
DATE=$(date -u +%Y-%m-%d)
OUT=${OUT:-$REPO/results/s4/runs/$DATE-$CFG${TAG:+-$TAG}}
RAW=$OUT/raw
mkdir -p "$RAW"
OUT=$(cd "$OUT" && pwd) RAW=$OUT/raw
RID=$(date +%s)-$$
P="$(sh "$REPO/sidecar/product-name.sh")-s4bench-$RID"   # container/network prefix, from the name constant
WORK=$(mktemp -d "$HOME/.cache/s4bench.XXXXXX")           # snap docker sees $HOME, not /tmp
mkdir -p "$WORK/pki" "$WORK/cfg" "$WORK/out"
NET=$P-net APP=$P-app WHO=$P-whoami SRV=$P-srv CLI=$P-cli CSC=$P-csc DUMP=$P-dump
LBL=(--label "s4bench=$RID")

cleanup() {
  for c in $DUMP $CSC $CLI $SRV $WHO $APP; do docker rm -f "$c" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
log() { echo "[$(date -u +%H:%M:%S)] $*" >&2; }

# ---- environment record (packet Do 5)
python3 - "$RAW/env.json" <<PY
import json, os, platform, subprocess, sys
sys.path.insert(0, "$HERE/lib")
from envinfo import emulated, norm_arch
def sh(c):
    try: return subprocess.run(c, shell=True, capture_output=True, text=True, timeout=60).stdout.strip()
    except Exception as e: return f"error: {type(e).__name__}"
cpu = sh("lscpu")
d = {"config": "$CFG", "desc": """$DESC""", "schema": "$SCHEMA", "client": "$CLIENT", "label": """$LABEL""",
     "date_utc": sh("date -u +%Y-%m-%dT%H:%M:%SZ"), "mode": "$MODE",
     "git_rev": sh("git -C '$REPO' rev-parse HEAD"),
     "git_dirty": sh("git -C '$REPO' status --porcelain -- sidecar") != "",
     "expect": {"group": "$EXPECT_GROUP", "server_sigalg": "$EXPECT_SERVER_SIGALG",
                "client_sigalg": "$EXPECT_CLIENT_SIGALG", "cipher": "$EXPECT_CIPHER"},
     "params": {"runs": $RUNS, "n": $N, "warmup": $WARMUP, "pcap_n": $PCAP_N, "bulk_bytes": $BULK,
                "http_secs": $HTTP_SECS, "http_conc": "$HTTP_CONC", "http_procs": $HTTP_PROCS, "hold": "$HOLD", "hold_secs": $HOLD_SECS,
                "only": "$ONLY"},
     "hardware": {"cpu_model": next((l.split(":",1)[1].strip() for l in cpu.splitlines() if l.startswith("Model name")), None),
                  "cpus": os.cpu_count(), "lscpu": cpu.splitlines(),
                  "mem_total_kib": int(next(l.split()[1] for l in open("/proc/meminfo") if l.startswith("MemTotal"))),
                  "governor": sh("cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
                  "kernel": platform.release(), "arch": norm_arch(platform.machine()), "machine": platform.machine(),
                  "emulated": None},
     "loadavg_start": open("/proc/loadavg").read().split()[:3],
     "docker": sh("docker version --format '{{.Server.Version}}'"),
     "cpuset": {"server": "${BENCH_CPUSET_SERVER:-}", "client": "${BENCH_CPUSET_CLIENT:-}"},
     "images": {}}
for role, img in (("test", "$TEST_IMG"), ("sidecar", "$SC_IMG" or "$TEST_IMG"), ("tools", "$TOOLS_IMG"),
                  ("whoami", "traefik/whoami:v1.11")):
    d["images"][role] = {"ref": img, "id": sh(f"docker image inspect {img} --format '{{{{.Id}}}}'"),
                         "arch": sh(f"docker image inspect {img} --format '{{{{.Architecture}}}}'")}
for role in ("test", "sidecar"):
    d["images"][role]["openssl"] = sh(f"docker run --pull=never --rm --network none --entrypoint python {d['images'][role]['ref']} "
                                       "-c 'import ssl; print(ssl.OPENSSL_VERSION)'")
    d["images"][role]["python"] = sh(f"docker run --pull=never --rm --network none --entrypoint python {d['images'][role]['ref']} "
                                      "-c 'import sys; print(sys.version.split()[0])'")
    d["images"][role]["uname_m"] = sh(f"docker run --pull=never --rm --network none --entrypoint python {d['images'][role]['ref']} "
                                       "-c 'import platform; print(platform.machine())'")
# packet Do 5: native only if the host arch equals every measured image's arch and the containers'
# own uname -m (a binfmt/QEMU run differs). Unknown = None = not proven native = never published.
measured = [d["images"][r]["arch"] for r in ("test", "sidecar", "whoami")] + \
           [d["images"][r]["uname_m"] for r in ("test", "sidecar")]
d["hardware"]["emulated"] = emulated(platform.machine(), [m if m and not m.startswith("error") else None
                                                          for m in measured])
d["hardware"]["emulation_evidence"] = {"host": platform.machine(), "measured_archs": measured}
json.dump(d, open(sys.argv[1], "w"), indent=1)
PY
log "config $CFG ($DESC), mode $MODE, out $OUT"

# ---- PKI (ephemeral, under ~/.cache; nothing under the repo)
docker run --pull=never --rm --network none "${LBL[@]}" --user "$(id -u):$(id -g)" -v "$REPO/sidecar:/src/sidecar:ro" \
  -v "$WORK/pki:/pki" "$TEST_IMG" python /src/sidecar/bench/lib/mkpki.py /pki >/dev/null

# ---- sidecar runner (source mode: this tree inside the test image; image mode: the product image)
SC_MOUNTS=(-v "$WORK/pki:/pki:ro")
sc_args() { # role toml -> docker args + image + command
  local role=$1 toml=$2
  cp "$HERE/configs/toml/$toml" "$WORK/cfg/$role.toml"
  if [ "$MODE" = source ]; then
    echo "${SC_MOUNTS[*]} -v $WORK/cfg/$role.toml:/etc/lattice-sidecar/sidecar.toml:ro -v $REPO/sidecar:/src/sidecar:ro -e PYTHONPATH=/src/sidecar -e PYTHONDONTWRITEBYTECODE=1 $TEST_IMG python -m lattice_sidecar"
  else
    echo "${SC_MOUNTS[*]} -v $WORK/cfg/$role.toml:/etc/lattice-sidecar/sidecar.toml:ro --user $(id -u):$(id -g) $SC_IMG"
  fi
}
# --check both configs first: a config this tree cannot read is NOT RUNNABLE, recorded, exit 3
not_runnable() {
  python3 - "$RAW/not-runnable.json" "$1" "$2" <<'PY'
import json, sys
json.dump({"result": "NOT RUNNABLE", "role": sys.argv[2], "check_exit": int(sys.argv[3])}, open(sys.argv[1], "w"))
PY
}
for pair in "server:$SERVER_TOML" "client:$CLIENT_TOML"; do
  role=${pair%%:*} toml=${pair#*:}
  [ -n "$toml" ] || continue
  # shellcheck disable=SC2046
  set +e
  docker run --pull=never --rm --network none "${LBL[@]}" $(sc_args "$role" "$toml") --check >"$RAW/check-$role.txt" 2>&1
  rc=$?
  set -e
  if [ $rc -ne 0 ]; then
    log "NOT RUNNABLE: $role config $toml fails --check on this tree (exit $rc; schema $SCHEMA)"
    not_runnable "$role" "$rc"
    python3 "$HERE/lib/report.py" run "$OUT" >/dev/null || true
    exit 3
  fi
done

# ---- bring up the stack
docker network create "${LBL[@]}" "$NET" >/dev/null
CPU_S=${BENCH_CPUSET_SERVER:+--cpuset-cpus $BENCH_CPUSET_SERVER}
CPU_C=${BENCH_CPUSET_CLIENT:+--cpuset-cpus $BENCH_CPUSET_CLIENT}
TOOLM=(-v "$REPO/sidecar/bench/lib:/bench:ro" -v "$WORK/out:/out" -v "$WORK/pki:/pki:ro")
# shellcheck disable=SC2086
docker run --pull=never -d --name "$APP" "${LBL[@]}" --network "$NET" --network-alias sidecar $CPU_S --ulimit nofile=65536:65536 \
  "${TOOLM[@]}" "$TEST_IMG" python /bench/benchtool.py serve --port 8080 >/dev/null
docker run --pull=never -d --name "$WHO" "${LBL[@]}" --network "container:$APP" traefik/whoami:v1.11 --port 8081 >/dev/null
# shellcheck disable=SC2086
docker run --pull=never -d --name "$CLI" "${LBL[@]}" --network "$NET" $CPU_C --ulimit nofile=65536:65536 --user "$(id -u):$(id -g)" \
  "${TOOLM[@]}" "$TEST_IMG" sleep infinity >/dev/null
SRV_PID= CSC_PID=
if [ -n "$SERVER_TOML" ]; then
  # shellcheck disable=SC2046,SC2086
  docker run --pull=never -d --name "$SRV" "${LBL[@]}" --network "container:$APP" $CPU_S --ulimit nofile=65536:65536 \
    $(sc_args server "$SERVER_TOML") >/dev/null
fi
if [ -n "$CLIENT_TOML" ]; then
  # shellcheck disable=SC2046,SC2086
  docker run --pull=never -d --name "$CSC" "${LBL[@]}" --network "container:$CLI" $CPU_C --ulimit nofile=65536:65536 \
    $(sc_args client "$CLIENT_TOML") >/dev/null
fi
ready() { # netns-container port-or-url
  for _ in $(seq 1 100); do
    docker exec "$1" python -c "import urllib.request,sys; urllib.request.urlopen('$2', timeout=1)" >/dev/null 2>&1 && return 0
    sleep 0.2
  done
  echo "not ready: $1 $2" >&2; return 1
}
tcp_ready() {
  for _ in $(seq 1 100); do
    docker exec "$1" python -c "import socket; socket.create_connection(('$2', $3), 1).close()" >/dev/null 2>&1 && return 0
    sleep 0.2
  done
  echo "not listening: $2:$3" >&2; return 1
}
tcp_ready "$CLI" sidecar 8080
tcp_ready "$CLI" sidecar 8081
PHASE=start
: >"$RAW/pids.jsonl"
fresh() { # (re)start both sidecars so a phase starts on a fresh process (no heap kept from earlier load)
  PHASE=$1
  if [ "$2" = restart ]; then
    [ -n "$SERVER_TOML" ] && docker restart -t 15 "$SRV" >/dev/null
    [ -n "$CLIENT_TOML" ] && docker restart -t 15 "$CSC" >/dev/null
  fi
  [ -n "$SERVER_TOML" ] && ready "$APP" http://127.0.0.1:9901/ready && SRV_PID=$(docker inspect -f '{{.State.Pid}}' "$SRV")
  [ -n "$CLIENT_TOML" ] && ready "$CLI" http://127.0.0.1:9901/ready && CSC_PID=$(docker inspect -f '{{.State.Pid}}' "$CSC")
  PIDS=$(echo "$SRV_PID $CSC_PID" | xargs)
  echo "{\"phase\": \"$PHASE\", \"server_sidecar\": \"${SRV_PID}\", \"client_sidecar\": \"${CSC_PID}\"}" >>"$RAW/pids.jsonl"
  log "phase $PHASE: sidecar pids server ${SRV_PID:-none}, client ${CSC_PID:-none}"
  return 0
}
fresh start no

case "$CLIENT" in
  direct) T_BENCH=sidecar:8080 T_HTTP=sidecar:8081 TLSARGS=() ;;
  pair) T_BENCH=127.0.0.1:18080 T_HTTP=127.0.0.1:18081 TLSARGS=() ;;
  tls) T_BENCH=sidecar:9443 T_HTTP=sidecar:9444
       TLSARGS=(--tls --groups "$TLS_GROUPS" --sigalgs "$TLS_SIGALGS" --cert "/pki/$TLS_CERT.crt"
                --key "/pki/$TLS_CERT.key" --trust "/pki/$TLS_TRUST.crt" --sni sidecar) ;;
  *) echo "bad CLIENT=$CLIENT" >&2; exit 2 ;;
esac
bt() { docker exec "$CLI" python /bench/benchtool.py "$@"; }
snap() { if [ -n "$PIDS" ]; then python3 "$HERE/lib/procstat.py" snap $PIDS; else echo '{}'; fi; }

# ---- 4. memory: idle (fresh process, no traffic yet), then 100 and 1000 idle links held
# Runs first, on fresh sidecars; every later phase restarts them, so no phase sees heap
# left over from another one. The RSS sample is only valid inside the hold: the hold client
# reports t_ready / t_release (wall clock), the sample is bracketed by sample_t0 / sample_t1,
# and report.py FAILs the rss line unless t_ready <= t0 and t1 <= t_release. A hold whose
# ready file never appears is a harness failure (exit 1), never a sample.
now() { python3 -c 'import time; print(round(time.time(), 3))'; }
# settle before the sample: 1 s, but at most a quarter of the hold, so the sample (~50 ms) lands
# inside it even for the smoke's 1 s hold (a fixed 1 s sleep sampled after a 1 s hold had ended)
SETTLE=$(python3 -c "print(min(1.0, float('$HOLD_SECS') / 4))")
if want mem; then
  snap >"$RAW/mem-idle.json"
  for n in $HOLD; do
    rm -f "$WORK/out/held"
    bt hold --target "$T_BENCH" -n "$n" --secs "$HOLD_SECS" --ready-file /out/held "${TLSARGS[@]}" >"$WORK/hold.json" &
    HP=$!
    ready_seen=false
    for _ in $(seq 1 600); do
      [ -f "$WORK/out/held" ] && { ready_seen=true; break; }
      kill -0 "$HP" 2>/dev/null || break
      sleep 0.1
    done
    if [ $ready_seen = false ]; then
      kill "$HP" 2>/dev/null || true; wait "$HP" 2>/dev/null || true
      printf '{"n": %d, "ready_seen": false}\n' "$n" >"$RAW/mem-hold$n.json"
      log "hold $n: ready file never appeared: no RSS sample taken"; exit 1
    fi
    sleep "$SETTLE"
    t0=$(now); s=$(snap); t1=$(now)
    wait "$HP"
    printf '{"n": %d, "ready_seen": %s, "sample_t0": %s, "sample_t1": %s, "client": %s, "sidecar": %s}\n' \
      "$n" "$ready_seen" "$t0" "$t1" "$(cat "$WORK/hold.json")" "$s" >"$RAW/mem-hold$n.json"
    log "hold $n: $s"
  done
fi

# ---- 1. handshake time + CPU per 1000 handshakes
if want hs || want bytes; then want mem && fresh handshakes restart; fi
if want hs; then
  for r in $(seq 1 "$RUNS"); do
    b=$(snap)
    res=$(bt hs --target "$T_BENCH" -n "$N" --warmup "$WARMUP" --out "/out/hs-run$r.txt" "${TLSARGS[@]}")
    a=$(snap)
    cp "$WORK/out/hs-run$r.txt" "$RAW/hs-run$r.txt"
    printf '{"run": %d, "client": %s, "sidecar_before": %s, "sidecar_after": %s, "loadavg": "%s"}\n' \
      "$r" "$res" "$b" "$a" "$(cut -d' ' -f1-3 /proc/loadavg)" >"$RAW/hs-run$r.json"
    log "hs run $r: $(python3 -c "import statistics as s;v=[float(x) for x in open('$RAW/hs-run$r.txt')];print(f'n={len(v)} p50={s.median(v):.0f}us')")"
  done
fi

# ---- 2. bytes on the wire (pcap in the server sidecar's netns)
if want bytes && [ "$CLIENT" != direct ]; then
  docker run --pull=never -d --name "$DUMP" "${LBL[@]}" --network "container:$APP" -v "$WORK/out:/out" "$TOOLS_IMG" \
    tcpdump -i eth0 --immediate-mode -U -s 0 -w /out/hs.pcap tcp port 9443 >/dev/null
  for _ in $(seq 1 50); do docker logs "$DUMP" 2>&1 | grep -q 'listening on' && break; sleep 0.2; done
  bt hs --target "$T_BENCH" -n "$PCAP_N" --warmup 0 "${TLSARGS[@]}" >"$RAW/bytes-client.json"
  sleep 1
  docker stop -t 5 "$DUMP" >/dev/null
  docker logs "$DUMP" >"$RAW/bytes-tcpdump.txt" 2>&1 || true
  docker rm -f "$DUMP" >/dev/null
  python3 "$HERE/lib/pcapsize.py" "$WORK/out/hs.pcap" --port 9443 --json "$RAW/bytes.json" >/dev/null \
    || log "pcapsize: capture check FAILED (see $RAW/bytes.json): the run will exit 4"
  [ "$(stat -c %s "$WORK/out/hs.pcap")" -lt 2000000 ] && cp "$WORK/out/hs.pcap" "$RAW/hs.pcap"
  log "bytes: $(python3 -c "import json;d=json.load(open('$RAW/bytes.json'));print('conns',d['connections'],'check',d['check'],'shares',d.get('key_share_check'))")"
fi

# ---- 3. throughput: bulk both directions, with RSS sampled during the load
if want bulk; then
  fresh bulk restart
  for dir in down up; do
    for r in $(seq 1 "$RUNS"); do
      rm -f "$WORK/stop"
      if [ -n "$PIDS" ]; then
        python3 "$HERE/lib/procstat.py" watch "$RAW/bulk-$dir-run$r.samples" "$WORK/stop" $PIDS >"$WORK/peak" &
        WP=$!
      fi
      b=$(snap)
      res=$(bt bulk --target "$T_BENCH" --bytes "$BULK" --dir "$dir" "${TLSARGS[@]}")
      a=$(snap)
      touch "$WORK/stop"
      peak='{}'
      if [ -n "$PIDS" ]; then wait "$WP"; peak=$(cat "$WORK/peak"); fi
      printf '{"run": %d, "client": %s, "sidecar_before": %s, "sidecar_after": %s, "peak": %s, "loadavg": "%s"}\n' \
        "$r" "$res" "$b" "$a" "$peak" "$(cut -d' ' -f1-3 /proc/loadavg)" >"$RAW/bulk-$dir-run$r.json"
      log "bulk $dir run $r: $res"
    done
  done
fi

# ---- 3b. request rate through whoami at fixed concurrency
if want http; then
  fresh http restart
  for c in $HTTP_CONC; do
    for r in $(seq 1 "$RUNS"); do
      b=$(snap)
      res=$(bt http --target "$T_HTTP" --conc "$c" --secs "$HTTP_SECS" --procs "$HTTP_PROCS" "${TLSARGS[@]}")
      a=$(snap)
      printf '{"run": %d, "client": %s, "sidecar_before": %s, "sidecar_after": %s, "loadavg": "%s"}\n' \
        "$r" "$res" "$b" "$a" "$(cut -d' ' -f1-3 /proc/loadavg)" >"$RAW/http-c$c-run$r.json"
      log "http c=$c run $r: $res"
    done
  done
fi

# ---- negotiated parameters + log summary (event counts, warn/error lines) from the sidecars
for role in server client; do
  c=$([ $role = server ] && echo "$SRV" || echo "$CSC")
  docker inspect "$c" >/dev/null 2>&1 || continue
  docker logs "$c" 2>&1 | python3 -c '
import json, sys, collections
ev, bad, first = collections.Counter(), [], {}
for line in sys.stdin:
    try: r = json.loads(line)
    except ValueError:
        bad.append(line.strip()[:300]); continue
    ev[r.get("event")] += 1
    if r.get("event") in ("tls_accepted", "tls_connected") and not first:
        first = {k: r.get(k) for k in ("tls_version", "cipher", "group", "kex", "server_sigalg", "client_sigalg", "peer_key_alg")}
    if r.get("level") in ("warn", "error") and len(bad) < 20:
        bad.append({k: r.get(k) for k in ("event", "level", "error", "reason")})
print(json.dumps({"events": ev, "negotiated": first, "warn_error_lines": bad}, indent=1))
' >"$RAW/sidecar-$role-log.json"
done
python3 -c "import json;d=json.load(open('$RAW/env.json'));d['loadavg_end']=open('/proc/loadavg').read().split()[:3];json.dump(d,open('$RAW/env.json','w'),indent=1)"
# negotiated parameters (group, both sigalgs, cipher vs the config's EXPECT_*), the capture verdict
# and the hold window are checked in report.py from raw/: exit 4 if any FAILs.
set +e
python3 "$HERE/lib/report.py" run "$OUT"
rc=$?
set -e
log "done: $OUT (report exit $rc)"
exit $rc
