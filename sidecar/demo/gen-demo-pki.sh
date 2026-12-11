#!/bin/sh
# Ephemeral DEMO PKI for the sidecar. Run at `docker compose up`
# (certgen service) or by the tests. Writes into $1; nothing here is committed.
#
#   root-mldsa87   stand-in for the offline ML-DSA-87 root (roots-of-trust design)
#     server-mldsa87   sidecar identity for PQC peers (SAN: sidecar, localhost)
#     client-known     a peer whose SPKI is pinned (allowed)
#     client-unknown   signed by the SAME root but NOT pinned (must be refused)
#   root-p384      classical compat root, only so classical-only clients can
#     server-p384      verify the sidecar; gives them no PQ authentication
#
# Also writes pins.txt: SHA-384 (hex) of client-known's SubjectPublicKeyInfo,
# and server-pin.txt: same for server-mldsa87 (used by the outbound dialer).
set -eu
OUT=${1:?usage: gen-demo-pki.sh OUTDIR}
OPENSSL=${OPENSSL:-openssl}
DAYS=${DAYS:-90}
SAN=${SAN:-DNS:sidecar,DNS:localhost,IP:127.0.0.1}
mkdir -p "$OUT"
cd "$OUT"
umask 077

if [ -f pins.txt ] && [ "${FORCE:-0}" != 1 ]; then
  echo "demo PKI already present in $OUT (FORCE=1 to regenerate)"; exit 0
fi

key() { # name alg
  case "$2" in
    mldsa87) "$OPENSSL" genpkey -algorithm ML-DSA-87 -out "$1.key" ;;
    p384) "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$1.key" ;;
  esac
}
root() { # name alg cn
  key "$1" "$2"
  "$OPENSSL" req -x509 -new -key "$1.key" -out "$1.crt" -days "$DAYS" -subj "/O=Lattice DEMO/CN=$3" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
}
leaf() { # name alg cn issuer eku san
  key "$1" "$2"
  "$OPENSSL" req -new -key "$1.key" -out "$1.csr" -subj "/O=Lattice DEMO/CN=$3"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\n' "$5" > "$1.ext"
  [ -n "$6" ] && printf 'subjectAltName=%s\n' "$6" >> "$1.ext"
  "$OPENSSL" x509 -req -in "$1.csr" -CA "$4.crt" -CAkey "$4.key" -CAcreateserial \
    -out "$1.crt" -days "$DAYS" -extfile "$1.ext" 2>/dev/null
  rm -f "$1.csr" "$1.ext"
}
spki_pin() { # cert -> sha384 hex of DER SPKI
  "$OPENSSL" x509 -in "$1" -noout -pubkey | "$OPENSSL" pkey -pubin -outform DER | "$OPENSSL" dgst -sha384 -r | cut -d' ' -f1
}

root root-mldsa87 mldsa87 "Lattice DEMO offline root (ML-DSA-87)"
root root-p384 p384 "Lattice DEMO classical compat root (P-384)"
leaf server-mldsa87 mldsa87 sidecar root-mldsa87 serverAuth "$SAN"
leaf server-p384 p384 sidecar root-p384 serverAuth "$SAN"
leaf client-known mldsa87 client-known root-mldsa87 clientAuth ""
leaf client-unknown mldsa87 client-unknown root-mldsa87 clientAuth ""
rm -f ./*.srl

# The offline root's key would never sit next to the sidecar; drop it now.
rm -f root-mldsa87.key root-p384.key

{ echo "# SHA-384 SPKI pins (demo). One per line; '#' comments allowed."; \
  echo "$(spki_pin client-known.crt) client-known"; } > pins.txt
echo "$(spki_pin server-mldsa87.crt) server-mldsa87" > server-pin.txt
chmod 644 ./*.crt pins.txt server-pin.txt
chmod 640 ./*.key  # readable by the sidecar's group in the shared volume
echo "demo PKI written to $OUT"
