#!/usr/bin/env bash
# S2 local interop matrix (packet S2, Do 1; ICD I-13 results). Joins the merge
# regression (SECTIONS.md, "Regression after every merge", item 4).
#
#   sidecar/interop/run-local.sh [--tree DIR] [--out DIR] [--only local,oqs,browsers]
#                                [--label TEXT] [--keep]
#
#   --tree   the sidecar tree under test (a directory holding lattice_sidecar/ and
#            tests/fixtures/); default: this repo's sidecar/.
#   --out    results directory; default results/s2. Appends ICD I-13
#            lines to OUT/results.jsonl and writes OUT/runs/<run id>/ (summary.md,
#            records.jsonl, sidecar and peer logs; no key material).
#   --only   subset of: local (openssl s_client/s_server, curl, mTLS, the
#            Cloudflare-shaped probes), oqs (Open Quantum Safe curl + nginx), browsers
#            (headless Chromium and Firefox). Default: all three.
#   --keep   keep the lab container and the run directory (with its PKI) for debugging.
#
# Contacts no host. Every container runs with --network none or inside the lab
# container's network namespace (loopback only): ICD I-14 C8. The images must
# already be on the host (see sidecar/interop/README.md: building them is the
# only step that needs the network). Wrap the run in the shared docker lock:
#   flock /tmp/boxcar-docker.lock bash sidecar/interop/run-local.sh
# Exit 0 when every case that ran is PASS (NOT RUN and SKIP do not fail the run) AND every
# harness step completed. Exit 1: a case FAILed. Exit 3: a harness step failed or stopped
# early (the matrix is partial, whatever the rows say). Exit 4: a peer log or record still
# held session or key material after redaction (secret_scan.py); nothing was archived.
set -u -o pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(git -C "$HERE" rev-parse --show-toplevel) || exit 2
TREE=$REPO/sidecar OUT=$REPO/results/s2 ONLY=local,oqs,browsers LABEL= KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --tree) TREE=$(cd "$2" && pwd); shift 2 ;;
    --out) mkdir -p "$2" && OUT=$(cd "$2" && pwd); shift 2 ;;
    --only) ONLY=$2; shift 2 ;;
    --label) LABEL=$2; shift 2 ;;
    --keep) KEEP=1; shift ;;
    *) echo "unknown option $1" >&2; exit 64 ;;
  esac
done
LAB_IMG=${S2_LAB_IMAGE:-sidecar-test:s2-interop}
BROWSER_IMG=${S2_BROWSER_IMAGE:-sidecar-test:s2-browsers}
# Open Quantum Safe published images, pinned by the digest pulled on 2026-12-04.
OQS_CURL=${S2_OQS_CURL:-openquantumsafe/curl@sha256:7d4f363d32b6483d8907b8e928738da949f1662a8d270e60d92077a674714ebf}
OQS_NGINX=${S2_OQS_NGINX:-openquantumsafe/nginx@sha256:6ead8d74190e15581b6aa83c0158899231c74204f7ed55810b5bbf4a50bccfb3}
has() { case ",$ONLY," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }
for img in "$LAB_IMG" $(has oqs && echo "$OQS_CURL $OQS_NGINX") $(has browsers && echo "$BROWSER_IMG"); do
  docker image inspect "$img" >/dev/null 2>&1 || { echo "image $img not on this host (sidecar/interop/README.md)" >&2; exit 2; }
done

RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
RUN=$(mktemp -d "$HOME/.cache/s2-interop.XXXXXX")   # docker can mount $HOME/.cache, not /tmp
LAB=s2-interop-lab-$$
NGX=s2-interop-oqs-nginx-$$
U="$(id -u):$(id -g)"
cleanup() {
  docker rm -f "$NGX" >/dev/null 2>&1
  if [ "$KEEP" = 1 ]; then echo "kept: container $LAB, run dir $RUN"; return; fi
  docker rm -f "$LAB" >/dev/null 2>&1
  rm -rf "$RUN"
}
trap cleanup EXIT
HARNESS_ERRORS=
fail() { echo "HARNESS ERROR: $*" >&2; HARNESS_ERRORS="$HARNESS_ERRORS
- $*"; }
lab() { docker exec -i "$LAB" python /src/interop/lab.py "$@"; }
peer_run() { docker run --rm -i --network "container:$LAB" --user "$U" -v "$RUN:/w" -v "$HERE/peers:/peers:ro" "$@"; }

TREE_REV=$(git -C "$TREE" rev-parse --short HEAD 2>/dev/null || echo unknown)
git -C "$TREE" diff --quiet HEAD -- . 2>/dev/null || TREE_REV="$TREE_REV+dirty"
echo "== S2 local interop: run $RUN_ID, tree $TREE ($TREE_REV) ${LABEL:+[$LABEL]}, only=$ONLY"

# 1. OQS PKI first: the sidecar's outbound listeners trust its root (an ML-DSA-87
#    root made by the OQS OpenSSL 3.4 + oqsprovider, verified by OpenSSL 3.5.10).
if has oqs; then
  docker run --rm --network none --user "$U" -v "$RUN:/w" -v "$HERE/peers:/peers:ro" --entrypoint sh "$OQS_CURL" \
    /peers/oqs.sh pki || fail "OQS PKI (oqs.sh pki) exit $?"
fi

# 2. The lab: echo app + one sidecar per variant, loopback only.
docker run -d --init --name "$LAB" --network none --user "$U" -e HOME=/tmp \
  -v "$TREE:/src/sidecar:ro" -v "$HERE:/src/interop:ro" -v "$RUN:/w" \
  "$LAB_IMG" sleep infinity >/dev/null || exit 2
lab setup || { echo "lab setup failed" >&2; exit 2; }

# 3. Local peers (OpenSSL 3.5.10 s_client / s_server, curl, mTLS, Cloudflare-shaped probes)
if has local; then lab local || fail "lab local exit $?"; fi

# 4. Open Quantum Safe (OpenSSL 3.4.0 + oqsprovider, run locally from the published images)
VARIANTS="cnsa2-off cnsa2-on web-off web-on"
port_in() { case $1 in cnsa2-off) echo 8441 ;; cnsa2-on) echo 8442 ;; web-off) echo 8443 ;; web-on) echo 8444 ;; esac; }
port_peer() { case $1 in cnsa2-off) echo 4441 ;; cnsa2-on) echo 4442 ;; web-off) echo 4443 ;; web-on) echo 4444 ;; esac; }
if has oqs; then
  OQS_VER=$(docker run --rm --network none --entrypoint sh "$OQS_CURL" -c \
    'printf "%s / %s / oqsprovider %s" "$(curl --version | head -1 | cut -d" " -f1-2)" "$(openssl version | cut -d" " -f1-2)" "$(openssl list -providers | sed -n "/oqsprovider/,/status/s/ *version: //p")"')
  NGX_VER=$(docker run --rm --network none --entrypoint sh "$OQS_NGINX" -c 'nginx -V 2>&1 | sed -n "s/^nginx version: nginx./nginx /p; s/^built with \(OpenSSL [0-9.]*\).*/\1/p"' | paste -sd' ')
  # Groups both sides can speak: our profiles' groups that this OQS build accepts.
  # OQS spells pure ML-KEM in lower case (mlkem1024); the code points are the same.
  OVERLAP=
  for g in X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 mlkem768 mlkem1024 x25519 secp256r1 secp384r1 secp521r1; do
    if docker run --rm --network none --entrypoint sh -v "$HERE/peers:/peers:ro" "$OQS_CURL" /peers/oqs.sh has-group "$g"; then
      OVERLAP="$OVERLAP $g"
    else
      for v in $VARIANTS; do lab skip "oqs/curl/$v/inbound/$g" "OQS curl" "$v" inbound "$g" "this OQS build cannot offer $g" || fail "lab skip oqs/curl/$v/inbound/$g"; done
    fi
  done
  echo "OQS overlap with our groups:$OVERLAP"
  # Everything else OQS offers is not in any of our profiles: SKIP with the reason.
  KEMS=$(docker run --rm --network none --entrypoint sh -v "$HERE/peers:/peers:ro" "$OQS_CURL" /peers/oqs.sh kems) || fail "oqs.sh kems exit $?"
  for g in x448 mlkem512 p256_mlkem512 p384_mlkem768 p521_mlkem1024; do
    lab skip "oqs/curl/all/inbound/$g" "OQS curl" cnsa2-off inbound "$g" "OQS default group not in any sidecar profile (ICD I-2): not offered by us" || fail "lab skip oqs/curl/all/inbound/$g"
  done
  lab skip "oqs/curl/all/inbound/other-oqs-kems" "OQS curl" cnsa2-off inbound "other" \
    "not in any sidecar profile (ICD I-2); OQS provider KEMs: $KEMS" || fail "lab skip oqs/curl/all/inbound/other-oqs-kems"
  for v in $VARIANTS; do
    for g in $OVERLAP default; do
      id="oqs/curl/$v/inbound/$g"
      model=; [ "$g" = default ] && model="--model OQS_DEFAULT"
      lab begin "$id" || fail "lab begin $id"
      peer_run --entrypoint sh "$OQS_CURL" /peers/oqs.sh curl "$(port_in "$v")" "$g" \
        | lab end "$id" "OQS curl" "$v" "$(echo "$g" | sed 's/^mlkem/MLKEM/')" --parser oqs-curl --peer-version "$OQS_VER" $model \
        || fail "$id: peer or lab end exit $?"
    done
    # outbound: the sidecar dials an OQS nginx that speaks exactly one group
    for g in $OVERLAP; do
      id="oqs/nginx/$v/outbound/$g"
      docker rm -f "$NGX" >/dev/null 2>&1
      docker run -d --name "$NGX" --network "container:$LAB" --user "$U" -v "$RUN:/w" -v "$HERE/peers:/peers:ro" \
        --entrypoint sh "$OQS_NGINX" /peers/oqs.sh nginx "$(port_peer "$v")" "$g" >/dev/null || fail "$id: nginx did not start"
      lab fetch-out "$id" "OQS nginx" "$v" "$(echo "$g" | sed 's/^mlkem/MLKEM/')" mldsa87 --peer-version "$NGX_VER + oqsprovider" \
        || fail "lab fetch-out $id exit $?"
      docker logs "$NGX" >"$RUN/logs/peers/${id//\//_}.nginx.txt" 2>&1
      docker rm -f "$NGX" >/dev/null 2>&1
    done
  done
fi

# 5. Browsers, headless, throwaway profiles (sidecar-test:s2-browsers)
if has browsers; then
  BVER=$(docker run --rm --network none -v "$HERE/peers:/peers:ro" "$BROWSER_IMG" sh /peers/browser.sh versions) || fail "browser.sh versions exit $?"
  CHR_VER=$(echo "$BVER" | sed -n 1p); FF_VER=$(echo "$BVER" | sed -n 2p)
  for v in $VARIANTS; do
    for b in chromium chromium-mldsa firefox; do
      id="browser/$b/$v/inbound/default"
      case $b in
        chromium) name="Chromium (headless, fixture classical root in NSS)"; ver=$CHR_VER; parser=chromium; model="--model observed" ;;
        chromium-mldsa) name="Chromium (headless, + ML-DSA fixture leaves SPKI-allow-listed)"; ver=$CHR_VER; parser=chromium; model="--model observed" ;;
        firefox) name="Firefox (headless, fixture classical root in NSS)"; ver=$FF_VER; parser=firefox; model="--model FIREFOX_DEFAULT" ;;
      esac
      lab begin "$id" || fail "lab begin $id"
      peer_run -e HOME=/tmp "$BROWSER_IMG" sh /peers/browser.sh "$b" "$(port_in "$v")" "${id//\//_}" \
        | lab end "$id" "$name" "$v" default --parser "$parser" --peer-version "$ver" $model \
        || fail "$id: peer or lab end exit $?"
    done
  done
  rm -rf "$RUN/browser"   # NetLogs: the facts are in records.jsonl; the raw files are large
fi

lab stop || fail "lab stop exit $?"
# 6. Results: I-13 lines + run summary. No key material leaves the run directory: lab.py
#    redacts every peer log; this guard refuses to archive anything that still holds some.
LEAKS=$(python3 "$HERE/secret_scan.py" $(find "$RUN/logs" -type f 2>/dev/null) "$RUN/records.jsonl" "$RUN/state.json")
if [ -n "$LEAKS" ]; then
  echo "$LEAKS" | sed "s|$RUN/||" >&2
  echo "REFUSED: session or key material in the run's logs (above); nothing archived to $OUT" >&2
  exit 4
fi
mkdir -p "$OUT/runs/$RUN_ID"
cp -r "$RUN/logs" "$OUT/runs/$RUN_ID/" && cp "$RUN/records.jsonl" "$RUN/state.json" "$OUT/runs/$RUN_ID/" \
  || { fail "copying the run to $OUT/runs/$RUN_ID"; }
python3 "$HERE/to_results.py" "$OUT" "$RUN_ID" "$TREE_REV" "$LABEL" \
  "$(docker image inspect "$LAB_IMG" --format '{{.Id}}')" \
  "$(docker run --rm --network none "$LAB_IMG" openssl version | cut -d' ' -f2)" \
  "$(uname -m)" "$OQS_CURL" "$OQS_NGINX" "$BROWSER_IMG@$(docker image inspect "$BROWSER_IMG" --format '{{.Id}}' 2>/dev/null)"
RC=$?
if [ -n "$HARNESS_ERRORS" ]; then
  printf '\n## Harness errors (the matrix is partial: run-local.sh exit 3)\n%s\n' "$HARNESS_ERRORS" >>"$OUT/runs/$RUN_ID/summary.md"
  echo "run $RUN_ID: harness errors, matrix partial:$HARNESS_ERRORS" >&2
  exit 3
fi
exit $RC
