# Shared helpers for the S6 proofs (sourced). Local only: loopback and docker
# bridges, no published host ports, nothing pushed. Everything a proof starts is
# named s6proof-* and removed by the proof itself.
PROOFS=$(cd "$(dirname "$0")" && pwd)
PKG=$(cd "$PROOFS/.." && pwd)
SIDECAR_DIR=$(cd "$PKG/.." && pwd)
PRODUCT=$(sh "$SIDECAR_DIR/product-name.sh" name)
WORKROOT=${S6_WORK:-$HOME/.cache/s6-proofs}   # docker can mount ~/.cache; a snap CLI cannot read it, so no build contexts here
mkdir -p "$WORKROOT"
APP_IMAGE=${APP_IMAGE:-traefik/whoami:v1.11}

say()  { echo "== $*"; }
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILED=$((${FAILED:-0} + 1)); }

# A throwaway PKI owned by uid 10001 (the image's user), made by the image itself.
# $1 = dir (created), $2 = image, $3 = SAN (default DNS:partner.example)
make_pki() {
  mkdir -p "$1" && chmod 0777 "$1"
  docker run --rm -i --network none -u 10001:10001 -e SAN="${3:-DNS:partner.example}" -v "$1:/pki" \
    --entrypoint sh "$2" -s /pki < "$PKG/examples/gen-test-pki.sh" >/dev/null
}
# Remove a dir that holds files owned by uid 10001 (we are not root on the host).
rm_owned() { [ "$(id -u)" = 0 ] && { rm -rf "$1"; return; }; [ -d "$1" ] && docker run --rm --network none -u 0 -v "$1:/d" --entrypoint sh "${2:-alpine:3.23}" -c 'rm -rf /d/* /d/.[!.]* 2>/dev/null; true'; rm -rf "$1"; }

# WAVE 1 ONLY (S1 not merged): the data plane is still v0 and refuses the v1 keys
# (config_version, crypto_profile, classical_fallback: exit 2). The proofs first
# try the v1 example as written; only if the image refuses it with exit 2 do they
# use this v0 rendering, which means the same thing on v0: cnsa2 without fallback
# = v0 profile "pqc-only". Each proof says which one it used. Delete after S1 merges.
v0ize() { sed -e '/^config_version/d' -e '/^classical_fallback/d' -e 's/^crypto_profile = "cnsa2"/profile = "pqc-only"/' "$1"; }
# $1 = example toml, $2 = output path, $3 = image, $4 = pki dir. Echoes "v1" or "v0-rendered".
config_for() {
  cp "$1" "$2"
  if docker run --rm --network none --read-only -u 10001:10001 -v "$2:/etc/lattice-sidecar/sidecar.toml:ro" \
       -v "$4:/etc/lattice-sidecar/pki:ro" "$3" --check >/dev/null 2>&1; then echo v1; return; fi
  docker run --rm --network none --read-only -u 10001:10001 -v "$2:/etc/lattice-sidecar/sidecar.toml:ro" \
    -v "$4:/etc/lattice-sidecar/pki:ro" "$3" --check >/dev/null 2>&1
  [ $? -eq 2 ] || { echo "config-error"; return; }
  v0ize "$1" > "$2"; echo v0-rendered
}
# The group / sigalg / kex the server side logged for its last accepted handshake.
negotiated() { grep '"tls_accepted"' | tail -n 1 | grep -oE '"(group|kex|server_sigalg|client_sigalg|tls_version)":"[^"]*"' | tr '\n' ' '; }
