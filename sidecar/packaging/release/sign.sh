#!/bin/sh
# Sign a release manifest (ICD I-10). This is the MAINTAINER'S STEP for a real release,
# run on their own machine with the offline release keys. Tests run it with a
# throwaway key generated in a temp dir. No key path is stored anywhere.
#
#   sh sign.sh RELEASE_DIR --mldsa-key FILE --slhdsa-key FILE
#
# Writes RELEASE_DIR/RELEASE-MANIFEST.json.mldsa87.sig (ML-DSA-87) and
# RELEASE_DIR/RELEASE-MANIFEST.json.slhdsa.sig (SLH-DSA-SHAKE-256s): raw
# signatures over the manifest bytes, `openssl pkeyutl -sign -rawin`. Then it
# verifies both with the public halves (verify.sh, using --mldsa-pub/--slhdsa-pub
# taken from the keys) and prints the two public-key fingerprints, so the signer
# can check they are the published ones.
#
# Refuses: a key that is not the expected algorithm; a key file inside a git
# work tree (keys never live in a repo); a key readable by group or others.
# Never prints key material. Needs OpenSSL >= 3.5. Exit 0 ok, 1 failure, 64 usage.
set -eu
OPENSSL=${OPENSSL:-openssl}
HERE=$(cd "$(dirname "$0")" && pwd)
DIR= MKEY= SKEY=
usage() { echo "usage: sign.sh RELEASE_DIR --mldsa-key FILE --slhdsa-key FILE" >&2; exit 64; }
while [ $# -gt 0 ]; do
  case "$1" in
    --mldsa-key) [ $# -ge 2 ] || usage; MKEY=$2; shift 2 ;;
    --slhdsa-key) [ $# -ge 2 ] || usage; SKEY=$2; shift 2 ;;
    -*) usage ;;
    *) [ -z "$DIR" ] || usage; DIR=$1; shift ;;
  esac
done
[ -n "$DIR" ] && [ -n "$MKEY" ] && [ -n "$SKEY" ] || usage
M=$DIR/RELEASE-MANIFEST.json
[ -f "$M" ] || { echo "sign.sh: $M not found (run build-release.sh first)" >&2; exit 1; }

keycheck() { # file want-alg
  [ -f "$1" ] || { echo "sign.sh: key file not found: $1" >&2; exit 1; }
  if command -v git >/dev/null 2>&1 && git -C "$(dirname "$1")" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "sign.sh: refusing a key inside a git work tree ($1): keep release keys outside any repo" >&2; exit 1
  fi
  perm=$(ls -ln "$1" | cut -c5-10)
  [ "$perm" = "------" ] || { echo "sign.sh: refusing $1: readable or writable by group/others (chmod 600)" >&2; exit 1; }
  alg=$("$OPENSSL" pkey -in "$1" -pubout 2>/dev/null | "$OPENSSL" pkey -pubin -noout -text 2>/dev/null | head -n 1 | sed 's/ Public-Key:.*//')
  [ "$alg" = "$2" ] || { echo "sign.sh: $1 is '${alg:-unreadable or encrypted}', expected $2" >&2; exit 1; }
}
keycheck "$MKEY" ML-DSA-87
keycheck "$SKEY" SLH-DSA-SHAKE-256s

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
"$OPENSSL" pkey -in "$MKEY" -pubout -out "$T/mldsa87.pub"
"$OPENSSL" pkey -in "$SKEY" -pubout -out "$T/slhdsa.pub"
"$OPENSSL" pkeyutl -sign -rawin -inkey "$MKEY" -in "$M" -out "$M.mldsa87.sig"
"$OPENSSL" pkeyutl -sign -rawin -inkey "$SKEY" -in "$M" -out "$M.slhdsa.sig"
echo "signed: $(basename "$M").mldsa87.sig ($(wc -c <"$M.mldsa87.sig") bytes), $(basename "$M").slhdsa.sig ($(wc -c <"$M.slhdsa.sig") bytes)"
# Prove the pair before anyone publishes it.
OPENSSL=$OPENSSL sh "$HERE/verify.sh" "$DIR" --mldsa-pub "$T/mldsa87.pub" --slhdsa-pub "$T/slhdsa.pub"
