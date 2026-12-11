#!/usr/bin/env bash
# S4 smoke benchmark (packet Do 6): about 30 seconds of harness, to check that the
# harness runs on the merged tree. Its numbers are NOT compared and not published.
# Joins the merge regression (SECTIONS.md, regression step 4).
#
#   bash sidecar/bench/smoke.sh [OUTDIR]        (default: a fresh dir under ~/.cache)
#
# Runs config D (v1 cnsa2 pair). If this tree cannot read the v1 config yet (before
# S1 merges: run.sh exits 3, NOT RUNNABLE), it runs D0 (the v0 pair) instead and
# says so. Pass criteria: run.sh exits 0, every measurement produced its raw file,
# the pcap shows the expected hybrid key shares (RFC 10024 sizes), the sidecars
# logged no warn/error line, and the negotiated group is the expected one.
# Needs: docker, python3, SIDECAR_TEST_IMAGE (default sidecar-test:local) and
# sidecar-verify-tools:local present locally. Contacts no host.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$(mktemp -d "$HOME/.cache/s4smoke.XXXXXX")}
SMALL=(--runs 1 --n 20 --warmup 2 --pcap-n 3 --bulk-bytes 8388608 --http-secs 1 --http-conc 10 --http-procs 2
       --hold 10 --hold-secs 1 --label "smoke: harness check only, numbers not compared")
t0=$(date +%s)
CFG=D
bash "$HERE/run.sh" D "${SMALL[@]}" --out "$OUT/D"
rc=$?
if [ $rc -eq 3 ]; then
  echo "smoke: config D is NOT RUNNABLE on this tree (v1 schema; S1 not merged): running D0 (v0 pair)" >&2
  CFG=D0
  bash "$HERE/run.sh" D0 "${SMALL[@]}" --out "$OUT/D0"
  rc=$?
fi
python3 - "$OUT/$CFG" "$rc" <<'PY'
import json, sys
d, rc = sys.argv[1], int(sys.argv[2])
probs = [] if rc == 0 else [f"run.sh exit {rc}"]
try:
    s = json.load(open(f"{d}/summary.json"))
except OSError:
    s = {}
    probs.append("no summary.json")
for k in ("handshake_us", "bytes", "bulk_down", "bulk_up", "http_c10", "rss_mib", "cpu_s_per_1000_handshakes"):
    if k not in s:
        probs.append(f"missing {k}")
for c in s.get("bytes", {}).get("key_share_check", []):
    if not c.get("ok"):
        probs.append(f"key share check failed: {c}")
for role, v in s.get("sidecar_logs", {}).items():
    if v["warn_error_lines"]:
        probs.append(f"{role} sidecar logged {v['warn_error_lines']} warn/error lines")
if not s.get("negotiated_check", {}).get("ok"):
    probs.append(f"negotiated check: {s.get('negotiated_check')}")
print(("SMOKE PASS" if not probs else "SMOKE FAIL: " + "; ".join(probs)) + f" (config {s.get('config')}, {d})")
sys.exit(1 if probs else 0)
PY
rc=$?
echo "smoke: $(( $(date +%s) - t0 )) s"
exit $rc
