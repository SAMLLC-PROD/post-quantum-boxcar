#!/bin/sh
# Offline release verification (ICD I-10). Needs only a POSIX shell, awk, and
# OpenSSL >= 3.5 (ML-DSA-87 and SLH-DSA). No network, no python, no docker.
#
#   sh verify.sh RELEASE_DIR [--mldsa-pub FILE] [--slhdsa-pub FILE]
#                [--expect-mldsa-fpr HEX] [--expect-slhdsa-fpr HEX]
#                [--expect-version V] [--image REF]
#
# If the host's OpenSSL is older than 3.5 (Ubuntu 24.04 ships 3.0), run it from
# a released image you already trust (it carries OpenSSL >= 3.5.10 and this script):
#   docker run --rm --network none -v "$PWD/RELEASE_DIR:/r:ro" \
#     --entrypoint release-verify <IMAGE>@sha256:<digest> /r
# Verifying a release with the image of that SAME release proves nothing about
# the image: use an earlier verified image, or a host OpenSSL >= 3.5.
#
# What it checks, in order; any failure = exit 1, and the last line is FAILED:
#   1. OpenSSL here supports ML-DSA-87 and SLH-DSA-SHAKE-256s.
#   2. The two public keys are the right algorithms. Their SHA-384 fingerprints
#      (of the DER SubjectPublicKeyInfo) are printed, and must equal
#      --expect-*-fpr when given (compare them with the README's published values).
#   3. RELEASE-MANIFEST.json.mldsa87.sig and RELEASE-MANIFEST.json.slhdsa.sig both
#      exist and both verify over RELEASE-MANIFEST.json (raw signatures, pkeyutl -rawin).
#      BOTH are required: there is no "one of two" mode.
#   4. Every file the (now authenticated) manifest lists exists and has that SHA-384.
#   5. SHA384SUMS (unsigned, for convenience) agrees with the manifest line by
#      line, and lists every manifest file plus the manifest itself.
#   6. --expect-version V: the manifest's version is V.
#   7. --image REF (needs docker): the local image's id equals the manifest's
#      image id for this machine's arch.
# Exit 0 = every check passed (last line: VERIFIED). 1 = a check failed. 64 = usage.
# Default public keys: keys/release-mldsa87.pub and keys/release-slhdsa.pub next
# to this script (published by the maintainer with the first signed release; see keys/README.md).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OPENSSL=${OPENSSL:-openssl}
DIR= MPUB= SPUB= MFPR= SFPR= EXPV= IMAGE=
usage() { echo "usage: verify.sh RELEASE_DIR [--mldsa-pub F] [--slhdsa-pub F] [--expect-mldsa-fpr HEX] [--expect-slhdsa-fpr HEX] [--expect-version V] [--image REF]" >&2; exit 64; }
while [ $# -gt 0 ]; do
  case "$1" in
    --mldsa-pub) MPUB=${2:-}; shift 2 || usage ;;
    --slhdsa-pub) SPUB=${2:-}; shift 2 || usage ;;
    --expect-mldsa-fpr) MFPR=$(echo "${2:-}" | tr 'A-F' 'a-f' | tr -d ':'); shift 2 || usage ;;
    --expect-slhdsa-fpr) SFPR=$(echo "${2:-}" | tr 'A-F' 'a-f' | tr -d ':'); shift 2 || usage ;;
    --expect-version) EXPV=${2:-}; shift 2 || usage ;;
    --image) IMAGE=${2:-}; shift 2 || usage ;;
    -h|--help) usage ;;
    -*) usage ;;
    *) [ -z "$DIR" ] || usage; DIR=$1; shift ;;
  esac
done
[ -n "$DIR" ] || usage
for k in "$HERE/keys" /usr/local/share/sidecar-release-keys; do
  [ -z "$MPUB" ] && [ -f "$k/release-mldsa87.pub" ] && MPUB=$k/release-mldsa87.pub
  [ -z "$SPUB" ] && [ -f "$k/release-slhdsa.pub" ] && SPUB=$k/release-slhdsa.pub
done

FAILS=0
ok()  { echo "OK    $*"; }
bad() { echo "FAIL  $*"; FAILS=$((FAILS + 1)); }
finish() {
  if [ "$FAILS" -eq 0 ]; then echo "VERIFIED $*"; exit 0; fi
  echo "FAILED ($FAILS check(s))"; exit 1
}
sha384() { "$OPENSSL" dgst -sha384 -r "$1" 2>/dev/null | awk '{print $1}'; }

M=$DIR/RELEASE-MANIFEST.json
# --- 1. tooling
if ! "$OPENSSL" version >/dev/null 2>&1; then bad "no openssl ($OPENSSL)"; finish; fi
ALGS=$("$OPENSSL" list -signature-algorithms 2>/dev/null | tr 'a-z' 'A-Z')
if echo "$ALGS" | grep -q 'ML-DSA-87' && echo "$ALGS" | grep -q 'SLH-DSA-SHAKE-256S'; then
  ok "openssl: $("$OPENSSL" version) has ML-DSA-87 and SLH-DSA-SHAKE-256s"
else
  bad "openssl: $("$OPENSSL" version) lacks ML-DSA-87 or SLH-DSA-SHAKE-256s (need >= 3.5; see the docker line at the top of this script)"
  finish
fi
[ -f "$M" ] || { bad "manifest: $M missing"; finish; }

# --- 2. public keys
pubcheck() { # label file want-algorithm expected-fpr
  if [ -z "$2" ] || [ ! -f "$2" ]; then bad "$1 public key: not given and none published next to this script (keys/README.md)"; return 1; fi
  alg=$("$OPENSSL" pkey -pubin -in "$2" -noout -text 2>/dev/null | head -n 1 | sed 's/ Public-Key:.*//')
  if [ "$alg" != "$3" ]; then bad "$1 public key: algorithm '${alg:-unreadable}', expected $3"; return 1; fi
  fpr=$("$OPENSSL" pkey -pubin -in "$2" -outform DER 2>/dev/null | "$OPENSSL" dgst -sha384 -r | awk '{print $1}')
  if [ -n "$4" ] && [ "$4" != "$fpr" ]; then bad "$1 public key: fingerprint sha384:$fpr is not the expected sha384:$4"; return 1; fi
  ok "$1 public key: $3, fingerprint sha384:$fpr$([ -n "$4" ] && echo ' (matches expected)')"
}
pubcheck ML-DSA-87 "$MPUB" ML-DSA-87 "$MFPR"; MOK=$?
pubcheck SLH-DSA "$SPUB" SLH-DSA-SHAKE-256s "$SFPR"; SOK=$?

# --- 3. signatures (both required)
sigcheck() { # label sigfile pub keyok
  if [ ! -f "$2" ]; then bad "$1 signature: $(basename "$2") missing"; return; fi
  [ "$4" -eq 0 ] || { bad "$1 signature: not checked (no usable public key)"; return; }
  if "$OPENSSL" pkeyutl -verify -rawin -pubin -inkey "$3" -in "$M" -sigfile "$2" >/dev/null 2>&1; then
    ok "$1 signature over RELEASE-MANIFEST.json"
  else
    bad "$1 signature: does not verify over RELEASE-MANIFEST.json with this key"
  fi
}
sigcheck ML-DSA-87 "$M.mldsa87.sig" "$MPUB" $MOK
sigcheck SLH-DSA-SHAKE-256s "$M.slhdsa.sig" "$SPUB" $SOK
if [ "$FAILS" -ne 0 ]; then
  echo "      (manifest not authenticated: its contents are not trusted, so the digests are not checked)"
  finish
fi

# --- 4. files listed by the authenticated manifest. The manifest is written by
# build-release.sh with one '"name": "hex"' per line inside "files": {...}.
FILES=$(awk '/^  "files": \{/{f=1; next} f && /^  \}/{f=0} f' "$M" | sed -n 's/^ *"\([A-Za-z0-9._-]*\)": "\([0-9a-f]\{96\}\)",\{0,1\}$/\1 \2/p')
NL=$(awk '/^  "files": \{/{f=1; next} f && /^  \}/{f=0} f' "$M" | grep -c .)
if [ -z "$FILES" ] || [ "$(echo "$FILES" | grep -c .)" != "$NL" ]; then
  bad "manifest: 'files' is empty or has an entry that is not name -> SHA-384"
  finish
fi
FOUT=$(echo "$FILES" | while read -r f h; do
  if [ ! -f "$DIR/$f" ]; then echo "FAIL  file $f: missing"; continue; fi
  [ "$(sha384 "$DIR/$f")" = "$h" ] && echo "OK    file $f: SHA-384 matches the manifest" || echo "FAIL  file $f: SHA-384 does not match the manifest"
done)
echo "$FOUT"
FAILS=$((FAILS + $(echo "$FOUT" | grep -c '^FAIL')))

# --- 5. SHA384SUMS agrees with the manifest
S=$DIR/SHA384SUMS
if [ ! -f "$S" ]; then
  bad "SHA384SUMS missing"
else
  SUMS_BAD=0
  MH=$(sha384 "$M")
  while read -r h f; do
    f=${f#\*}
    [ -z "$h" ] && continue
    if [ "$f" = RELEASE-MANIFEST.json ]; then want=$MH; else want=$(echo "$FILES" | awk -v n="$f" '$1 == n {print $2}'); fi
    if [ -z "$want" ]; then echo "FAIL  SHA384SUMS lists $f, which the manifest does not cover"; SUMS_BAD=1
    elif [ "$h" != "$want" ]; then echo "FAIL  SHA384SUMS: $f differs from the manifest"; SUMS_BAD=1; fi
  done <"$S"
  for f in RELEASE-MANIFEST.json $(echo "$FILES" | awk '{print $1}'); do
    awk -v n="$f" '{sub(/^\*/, "", $2)} $2 == n {found=1} END {exit !found}' "$S" || { echo "FAIL  SHA384SUMS does not list $f"; SUMS_BAD=1; }
  done
  [ $SUMS_BAD -eq 0 ] && ok "SHA384SUMS agrees with the manifest" || FAILS=$((FAILS + 1))
fi

field() { sed -n "s/^  \"$1\": \"\\([^\"]*\\)\",\\{0,1\\}\$/\\1/p" "$M" | head -n 1; }
NAME=$(field product); VER=$(field version)
# --- 6. version
if [ -n "$EXPV" ]; then
  [ "$VER" = "$EXPV" ] && ok "version $VER" || bad "version: manifest says '$VER', expected '$EXPV'"
fi
# --- 7. local image
if [ -n "$IMAGE" ]; then
  ARCH=$(uname -m); case "$ARCH" in x86_64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; esac
  WANT=$(awk -v a="\"$ARCH\": {" 'index($0, a){f=1} f && /"image_id":/{print; exit}' "$M" | sed -n 's/.*"image_id": "\(sha256:[0-9a-f]\{64\}\)".*/\1/p')
  HAVE=$(docker image inspect "$IMAGE" --format '{{.Id}}' 2>/dev/null)
  if [ -z "$WANT" ]; then bad "image: the manifest has no $ARCH image id"
  elif [ "$HAVE" = "$WANT" ]; then ok "image $ARCH: local id $HAVE is the manifest's"
  else bad "image $ARCH: local id '${HAVE:-none}' is not the manifest's $WANT"; fi
fi
finish "$NAME $VER"
