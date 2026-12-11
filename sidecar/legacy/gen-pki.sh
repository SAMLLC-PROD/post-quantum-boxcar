#!/bin/sh
# Ephemeral PKI for the S3 legacy matrix (one per stack, in the stack's `pki`
# volume; nothing is committed, the volume goes with `down -v`).
#
#   root-mldsa87        ML-DSA-87 root (stand-in for the offline root)
#     server-mldsa87    inbound sidecar identity, SAN DNS:server
#     client-known      outbound sidecar identity, pinned by the inbound side
#   root-p384           classical root, P-384, signs with ECDSA-SHA384
#     server-p384       classical slot of the inbound sidecar (fallback-on twin only)
#
# Unlike sidecar/demo/gen-demo-pki.sh, the classical certificates are signed
# with SHA-384: the demo's default SHA-256 signature is "not approved" in
# pqc-scan, which would hide the fallback-on grade (CNSA 1.0) behind a cert-digest
# finding. The grade must come from the profile, not from a demo PKI default.
#
# pins.txt        SHA-384 SPKI pin of client-known (inbound allowed_peers)
# server-pin.txt  SHA-384 SPKI pin of server-mldsa87 (outbound allowed_peers)
set -eu
OUT=${1:?usage: gen-pki.sh OUTDIR}
OPENSSL=${OPENSSL:-openssl}
DAYS=${DAYS:-7}
SAN=${SAN:-DNS:server}
mkdir -p "$OUT"
cd "$OUT"
umask 077
if [ -f pins.txt ]; then echo "legacy PKI already present"; exit 0; fi

key() { # name alg
  case "$2" in
    mldsa87) "$OPENSSL" genpkey -algorithm ML-DSA-87 -out "$1.key" ;;
    p384) "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$1.key" ;;
  esac
}
md() { [ "$1" = p384 ] && echo -sha384 || true; }
root() { # name alg cn
  key "$1" "$2"
  "$OPENSSL" req -x509 -new $(md "$2") -key "$1.key" -out "$1.crt" -days "$DAYS" -subj "/O=Sidecar TEST/CN=$3" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
}
leaf() { # name alg cn issuer issuer-alg eku san
  key "$1" "$2"
  "$OPENSSL" req -new $(md "$2") -key "$1.key" -out "$1.csr" -subj "/O=Sidecar TEST/CN=$3"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\n' "$6" > "$1.ext"
  [ -n "$7" ] && printf 'subjectAltName=%s\n' "$7" >> "$1.ext"
  "$OPENSSL" x509 -req $(md "$5") -in "$1.csr" -CA "$4.crt" -CAkey "$4.key" -CAcreateserial \
    -out "$1.crt" -days "$DAYS" -extfile "$1.ext" 2>/dev/null
  rm -f "$1.csr" "$1.ext"
}
spki_pin() {
  "$OPENSSL" x509 -in "$1" -noout -pubkey | "$OPENSSL" pkey -pubin -outform DER | "$OPENSSL" dgst -sha384 -r | cut -d' ' -f1
}

root root-mldsa87 mldsa87 "legacy matrix root (ML-DSA-87)"
root root-p384 p384 "legacy matrix classical root (P-384)"
leaf server-mldsa87 mldsa87 server root-mldsa87 mldsa87 serverAuth "$SAN"
leaf server-p384 p384 server root-p384 p384 serverAuth "$SAN"
leaf client-known mldsa87 client-known root-mldsa87 mldsa87 clientAuth ""
rm -f ./*.srl root-mldsa87.key root-p384.key
echo "$(spki_pin client-known.crt) client-known" > pins.txt
echo "$(spki_pin server-mldsa87.crt) server-mldsa87" > server-pin.txt
chmod 644 ./*.crt pins.txt server-pin.txt
chmod 640 ./*.key
chgrp -R 10001 . 2>/dev/null || true
chmod 750 .
echo "legacy PKI written"
