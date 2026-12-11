#!/usr/bin/env bash
# Build and test the sidecar for ONE architecture (ICD I-11, owner S7):
#
#   bash sidecar/build/test-arch.sh <amd64|arm64> [--skip-demo]
#
# 1. builds the reference test image for that arch (bake target `test`) and
#    the sidecar image (bake target `sidecar`, base pinned by digest), --load
#    under local tags only: TEST_IMG and <IMAGE_NAME>:s7-<arch>;
# 2. runs the OpenSSL floor guard on that arch (bake target `guard`);
# 3. `docker run --platform linux/<arch> <image> --version`, and reads machine,
#    Python and OpenSSL from both images;
# 4. the full sidecar pytest suite in the test image, --network none, as
#    conformance C1 runs it (junit counts, per-test outcomes);
# 5. the demo (sidecar/demo/compose.sh with sidecar/build/demo-arch.yml, so the
#    sidecar services run the image from step 1) and sidecar/demo/verify-tcp.sh,
#    both under `flock $S7_DOCKER_LOCK` (other sections share the demo's names).
#
# A run on an arch other than the docker daemon's is under QEMU and recorded
# `emulated: true` (I-13). Its wall-clock times are NOT performance numbers.
# Writes $S7_OUT/raw/<arch>/ (logs, outcomes.txt, summary.txt) and appends I-13
# lines to $S7_OUT/results.jsonl. Exit 0 iff every step passed.
#
# Env: S7_OUT (default results/s7), S7_BUILDER (default
# s7-multiarch, a docker-container buildx builder, created if missing),
# S7_DOCKER_LOCK (default /tmp/boxcar-docker.lock), SIDECAR_TEST_IMAGE (amd64
# test image tag, default sidecar-test:s7), SIDECAR_TEST_IMAGE_ARM64 (default
# <SIDECAR_TEST_IMAGE>-arm64). The product and image names come from
# sidecar/product-name.sh (product.py); none is written here.
#
# Contacts no host except the registries the base images and pip/apk packages
# come from (build only). Pushes nothing.
set -u
ARCH=${1:?usage: test-arch.sh <amd64|arm64> [--skip-demo]}
case "$ARCH" in amd64|arm64) ;; *) echo "arch must be amd64 or arm64" >&2; exit 64 ;; esac
SKIP_DEMO=0
[ "${2:-}" = --skip-demo ] && SKIP_DEMO=1
REPO=$(git -C "$(dirname "$0")" rev-parse --show-toplevel) || exit 2
cd "$REPO" || exit 2
eval "$(sh sidecar/product-name.sh env | sed 's/^/export /')"
PLATFORM=linux/$ARCH
export S7_ARCH=$ARCH S7_TAG=s7-$ARCH
IMG=$IMAGE_NAME:$S7_TAG
T_AMD=${SIDECAR_TEST_IMAGE:-sidecar-test:s7}
if [ "$ARCH" = amd64 ]; then TIMG=$T_AMD; else TIMG=${SIDECAR_TEST_IMAGE_ARM64:-$T_AMD-arm64}; fi
BUILDER=${S7_BUILDER:-s7-multiarch}
LOCK=${S7_DOCKER_LOCK:-/tmp/boxcar-docker.lock}
OUT=${S7_OUT:-results/s7}
RAW=$OUT/raw/$ARCH
mkdir -p "$RAW"
BAKE="docker buildx bake --builder $BUILDER -f sidecar/build/docker-bake.hcl --progress plain"
HOST_ARCH=$(docker version -f '{{.Server.Arch}}')
EMULATED=false; [ "$HOST_ARCH" != "$ARCH" ] && EMULATED=true
DATE=$(date -u +%Y-%m-%d)
REV=$(git rev-parse --short HEAD)$(git diff --quiet HEAD -- sidecar || echo "+dirty")
WORK=$(mktemp -d "${HOME}/.cache/s7-arch.XXXXXX")  # docker can see $HOME/.cache
trap 'rm -rf "$WORK"' EXIT
if [ "${S7_DEMO_LOCKED:-}" = 1 ]; then
  # Re-entered under flock by step 5 below: the demo and the independent TCP checks.
  sh sidecar/demo/compose.sh -f "$REPO/sidecar/build/demo-arch.yml" run --rm --build demo >"$RAW/demo.log" 2>&1
  DRC=$?
  SIDECAR_IMG=$IMG sh sidecar/demo/verify-tcp.sh >"$RAW/verify-tcp.log" 2>&1
  VRC=$?
  # the sidecar containers' arch, read while they still run
  P=$(sh sidecar/product-name.sh demo-project)
  for c in sidecar client-sidecar; do
    echo "$P-$c-1 image=$(docker inspect -f '{{.Config.Image}}' "$P-$c-1" 2>/dev/null)" \
         "machine=$(docker exec "$P-$c-1" uname -m 2>/dev/null)"
  done >"$RAW/demo-containers.txt"
  sh sidecar/demo/compose.sh down -v >"$RAW/demo-down.log" 2>&1
  echo "$DRC $VRC" >"$S7_DEMO_RC"
  exit 0
fi
: >"$RAW/summary.txt"
FAILS=0
OSSL=unknown
DIGEST=none

record() { # check result detail [evidence]
  printf '%-22s %-8s %s\n' "$1" "$2" "$3" | tee -a "$RAW/summary.txt"
  [ "$2" = PASS ] || FAILS=$((FAILS + 1))
  python3 - "$1" "$2" "$3" "${4:-$RAW/summary.txt}" >>"$OUT/results.jsonl" <<PY
import json, sys
print(json.dumps({"section": "s7", "check": "arch-" + sys.argv[1], "date": "$DATE", "arch": "$ARCH",
                  "emulated": $([ "$EMULATED" = true ] && echo True || echo False), "sidecar": "$REV",
                  "image_digest": "$DIGEST", "openssl": "$OSSL", "peer": "n/a", "peer_version": "n/a",
                  "result": sys.argv[2], "negotiated": None, "evidence": sys.argv[4], "external_host": False,
                  "ron_go": None, "detail": sys.argv[3]}, separators=(",", ":")))
PY
}


echo "== S7 test-arch $ARCH ($PLATFORM, docker host $HOST_ARCH, emulated=$EMULATED), HEAD $REV, $DATE"
echo "== run $DATE $(date -u +%H:%M:%SZ) HEAD $REV" >>"$RAW/summary.txt"
if ! docker buildx inspect "$BUILDER" >/dev/null 2>&1; then
  docker buildx create --name "$BUILDER" --driver docker-container --platform linux/amd64,linux/arm64 >/dev/null || exit 2
fi

# --- 1. images (one arch each, loaded under local tags)
t0=$(date +%s)
if $BAKE test --set "test.platform=$PLATFORM" --set "test.tags=$TIMG" --load >"$RAW/build-test.log" 2>&1; then
  record test-image PASS "$TIMG $(docker image inspect "$TIMG" -f '{{.Id}} {{.Architecture}}') built in $(( $(date +%s) - t0 ))s" "$RAW/build-test.log"
else
  record test-image FAIL "bake test exit $? (see build-test.log)" "$RAW/build-test.log"
fi
t0=$(date +%s)
if $BAKE sidecar --set "*.platform=$PLATFORM" --set "sidecar.tags=$IMG" --load >"$RAW/build-sidecar.log" 2>&1; then
  DIGEST=$(docker image inspect "$IMG" -f '{{.Id}}')
  record sidecar-image PASS "$IMG $DIGEST $(docker image inspect "$IMG" -f '{{.Architecture}}') built in $(( $(date +%s) - t0 ))s" "$RAW/build-sidecar.log"
else
  record sidecar-image FAIL "bake sidecar exit $? (see build-sidecar.log)" "$RAW/build-sidecar.log"
fi
# Wheel tags of the compiled dependencies, read from the installed dist-info
# (cache-independent). A PyPI binary wheel for this arch carries a
# musllinux_*_<machine> tag; a wheel built from source here would say linux_<machine>.
wheels() { docker run --rm --network none --platform "$PLATFORM" --entrypoint python "$1" -c "
import importlib.metadata as m
for d in ('cryptography', 'cffi'):
    try:
        tags = [l.split(': ', 1)[1] for l in m.distribution(d).read_text('WHEEL').splitlines() if l.startswith('Tag: ')]
        print(d + '==' + m.version(d), ','.join(tags))
    except m.PackageNotFoundError:
        print(d, 'absent')"; }
{ echo "sidecar image $IMG:"; wheels "$IMG"; echo "test image $TIMG:"; wheels "$TIMG"; } >"$RAW/wheels.txt" 2>&1
want_m=$([ "$ARCH" = arm64 ] && echo aarch64 || echo x86_64)
if grep -E '^(cryptography|cffi)==' "$RAW/wheels.txt" | grep -vq "musllinux_[0-9_]*_$want_m"; then
  record wheels FAIL "a compiled dependency is not a musllinux $want_m wheel: $(grep -E '==' "$RAW/wheels.txt" | tr '\n' ';')" "$RAW/wheels.txt"
elif [ "$(grep -cE '^(cryptography|cffi)==' "$RAW/wheels.txt")" -ne 4 ]; then
  record wheels FAIL "could not read the wheel tags: $(tr '\n' ';' <"$RAW/wheels.txt")" "$RAW/wheels.txt"
else
  record wheels PASS "binary wheels only: $(grep -E '==' "$RAW/wheels.txt" | sort -u | tr '\n' ';')" "$RAW/wheels.txt"
fi

# --- 2. the OpenSSL floor on this arch (the sidecar image, not the test image)
# (the guard stage is never cached, so its line is printed on every run)
if $BAKE guard --set "*.platform=$PLATFORM" --set guard.no-cache-filter=guard >"$RAW/guard.log" 2>&1; then
  record openssl-guard PASS "$(grep -E '^#[0-9]+ [0-9.]+ guard linux/' "$RAW/guard.log" | head -1 | cut -d' ' -f3-)" "$RAW/guard.log"
else
  record openssl-guard FAIL "$(grep -E '^#[0-9]+ [0-9.]+ (GUARD FAIL|guard linux/)' "$RAW/guard.log" | cut -d' ' -f3- | tr '\n' ' ')" "$RAW/guard.log"
fi

# --- 3. --version and the runtime facts of both images
info() { docker run --rm --network none --platform "$PLATFORM" --entrypoint python "$1" -c \
  "import platform, ssl; print(platform.machine(), platform.python_version(), ssl.OPENSSL_VERSION.replace(' ', '_'))"; }
read -r S_MACH S_PY S_OSSL < <(info "$IMG" 2>/dev/null || echo "? ? ?")
read -r T_MACH T_PY T_OSSL < <(info "$TIMG" 2>/dev/null || echo "? ? ?")
OSSL=${S_OSSL//_/ }
VER=$(docker run --rm --network none --platform "$PLATFORM" "$IMG" --version 2>&1)
VRC=$?
{ echo "\$ docker run --rm --network none --platform $PLATFORM $IMG --version"; echo "$VER"; echo "exit $VRC"
  echo "sidecar image: machine=$S_MACH python=$S_PY openssl=$S_OSSL"
  echo "test image:    machine=$T_MACH python=$T_PY openssl=$T_OSSL"; } >"$RAW/version.txt"
want=$([ "$ARCH" = arm64 ] && echo aarch64 || echo x86_64)
if [ $VRC -eq 0 ] && [ "$S_MACH" = "$want" ] && echo "$VER" | grep -q "OpenSSL"; then
  record version PASS "$VER [machine $S_MACH, python $S_PY]" "$RAW/version.txt"
else
  record version FAIL "exit $VRC machine=$S_MACH: $VER" "$RAW/version.txt"
fi
DIGEST_SAVE=$DIGEST; DIGEST=$(docker image inspect "$TIMG" -f '{{.Id}}' 2>/dev/null || echo none); OSSL_SAVE=$OSSL; OSSL=${T_OSSL//_/ }

# --- 4. the full suite in the test image (as conformance C1 runs it)
docker run --rm --network none --platform "$PLATFORM" -v "$REPO/sidecar:/src/sidecar:ro" \
  -v "$WORK:/out" --tmpfs /w:exec "$TIMG" \
  sh /src/sidecar/tests/fixtures/test-image/run.sh -rsxX --junitxml=/out/junit.xml >"$RAW/pytest.log" 2>&1
PYRC=$?
python3 - "$WORK/junit.xml" "$RAW/outcomes.txt" >"$WORK/counts" <<'PY'
import sys, xml.etree.ElementTree as ET
res = {}
try:
    tree = ET.parse(sys.argv[1])
except Exception as e:
    print(f"no junit ({e.__class__.__name__})"); sys.exit()
for tc in tree.iter("testcase"):
    tid = tc.get("classname", "").replace(".", "/") + ".py::" + tc.get("name")
    kids = {c.tag: c for c in tc}
    if "failure" in kids or "error" in kids:
        r = "failed"
    elif "skipped" in kids:
        r = "xfailed" if kids["skipped"].get("type") == "pytest.xfail" else "skipped"
    else:
        r = "passed"
    res[tid] = r
open(sys.argv[2], "w").write("".join(f"{t} {r}\n" for t, r in sorted(res.items())))
print(" ".join(f"{k}={sum(1 for v in res.values() if v == k)}" for k in ("passed", "failed", "skipped", "xfailed")))
PY
COUNTS=$(cat "$WORK/counts")
LAST=$(tail -n1 "$RAW/pytest.log")
if [ $PYRC -eq 0 ]; then
  record pytest PASS "$COUNTS; $LAST; image $TIMG (python $T_PY, ${T_OSSL//_/ })" "$RAW/pytest.log"
else
  record pytest FAIL "$COUNTS; pytest exit $PYRC; $LAST" "$RAW/pytest.log"
fi
DIGEST=$DIGEST_SAVE; OSSL=$OSSL_SAVE

# --- 5. demo + verify-tcp on this arch, under the shared docker lock
if [ "$SKIP_DEMO" = 1 ]; then
  record demo "NOT RUN" "--skip-demo"; record verify-tcp "NOT RUN" "--skip-demo"
elif ! docker image inspect "$IMG" >/dev/null 2>&1; then
  record demo FAIL "no $IMG (step 1 failed)"; record verify-tcp FAIL "no $IMG"
else
  export S7_DEMO_RC=$WORK/demo-rc
  S7_DEMO_LOCKED=1 flock "$LOCK" bash "$0" "$ARCH"
  read -r DRC VRC <"$S7_DEMO_RC" || { DRC=?; VRC=?; }
  [ "$DRC" = 0 ] && record demo PASS "compose.sh -f demo-arch.yml run --rm --build demo exit 0; $(tr '\n' ';' <"$RAW/demo-containers.txt")" "$RAW/demo.log" \
                 || record demo FAIL "demo exit $DRC" "$RAW/demo.log"
  [ "$VRC" = 0 ] && record verify-tcp PASS "verify-tcp.sh exit 0 ($(grep -c '^PASS' "$RAW/verify-tcp.log") PASS, $(grep -c '^FAIL' "$RAW/verify-tcp.log") FAIL)" "$RAW/verify-tcp.log" \
                 || record verify-tcp FAIL "verify-tcp.sh exit $VRC ($(grep -c '^FAIL' "$RAW/verify-tcp.log") FAIL lines)" "$RAW/verify-tcp.log"
fi

echo "== $ARCH: $FAILS step(s) not PASS (emulated=$EMULATED)" | tee -a "$RAW/summary.txt"
[ $FAILS -eq 0 ]
