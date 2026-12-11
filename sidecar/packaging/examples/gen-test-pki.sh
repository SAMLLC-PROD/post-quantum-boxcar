#!/bin/sh
# A THROWAWAY PKI for trying the compose examples and the systemd unit. Not for
# production: bring your own CA. Needs OpenSSL >= 3.5 (ML-DSA-87); the image has
# it, so without a host OpenSSL 3.5 run it in the image:
#   mkdir pki && docker run --rm -i --network none -u "$(id -u):$(id -g)" -v "$PWD/pki:/pki" \
#     --entrypoint sh <IMAGE> -s /pki < gen-test-pki.sh
# Writes OUTDIR/: root-mldsa87.crt, server-mldsa87.{crt,key} (SAN = $SAN,
# default DNS:partner.example), client-mldsa87.{crt,key}, pins.txt (client pin,
# for the inbound side), server-pin.txt (server pin, for the outbound side).
# The root key is deleted at the end. Keys are 0600: before mounting them into
# the container, make them readable by uid 10001 (chown -R 10001:10001 OUTDIR).
set -eu
OUT=${1:?usage: gen-test-pki.sh OUTDIR}
OPENSSL=${OPENSSL:-openssl}
DAYS=${DAYS:-30}
SAN=${SAN:-DNS:partner.example}
SERVER_CN=${SERVER_CN:-partner.example}
mkdir -p "$OUT" && cd "$OUT"
umask 077
"$OPENSSL" genpkey -algorithm ML-DSA-87 -out root.key
"$OPENSSL" req -x509 -new -key root.key -out root-mldsa87.crt -days "$DAYS" -subj "/O=Sidecar TEST/CN=test root (ML-DSA-87)" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
leaf() { # name cn eku san
  "$OPENSSL" genpkey -algorithm ML-DSA-87 -out "$1.key"
  "$OPENSSL" req -new -key "$1.key" -out "$1.csr" -subj "/O=Sidecar TEST/CN=$2"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\n' "$3" > "$1.ext"
  [ -n "$4" ] && printf 'subjectAltName=%s\n' "$4" >> "$1.ext"
  "$OPENSSL" x509 -req -in "$1.csr" -CA root-mldsa87.crt -CAkey root.key -CAcreateserial -out "$1.crt" \
    -days "$DAYS" -extfile "$1.ext" 2>/dev/null
  rm -f "$1.csr" "$1.ext"
}
pin() { "$OPENSSL" x509 -in "$1" -noout -pubkey | "$OPENSSL" pkey -pubin -outform DER | "$OPENSSL" dgst -sha384 -r | cut -d' ' -f1; }
leaf server-mldsa87 "$SERVER_CN" serverAuth "$SAN"
leaf client-mldsa87 test-client clientAuth ""
rm -f root.key ./*.srl
{ echo "# SHA-384 SPKI pins of the clients allowed in"; echo "$(pin client-mldsa87.crt) test-client"; } > pins.txt
echo "$(pin server-mldsa87.crt) server" > server-pin.txt
chmod 644 ./*.crt pins.txt server-pin.txt
chmod 600 ./*.key
echo "test PKI written to $OUT"
