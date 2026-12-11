#!/bin/sh
# Runs inside the `demo` container (sidecar image, probe client). Exit 0 iff
# every proof passes. Each line printed is one JSON result.
set -u
P="python -m lattice_sidecar.probe"
K=/pki
fail=0
run() { "$@" || fail=1; }

echo "== 1. unmodified app over PQC/hybrid: expect SecP384r1MLKEM1024 + mldsa87"
run $P sidecar:8443 --label pqc-hybrid --server-name sidecar --ca $K/root-mldsa87.crt \
    --groups SecP384r1MLKEM1024 --expect-group SecP384r1MLKEM1024 --expect-sigalg mldsa87 --expect-status 200
run $P sidecar:8443 --label pqc-pure --server-name sidecar --ca $K/root-mldsa87.crt \
    --groups MLKEM1024 --expect-group MLKEM1024 --expect-sigalg mldsa87 --expect-status 200

echo "== 2. classical-only client (offers only P-384 / ECDSA) still connects"
run $P sidecar:8443 --label classical-only --server-name sidecar --ca $K/root-p384.crt \
    --groups secp384r1 --sigalgs ecdsa_secp384r1_sha384 \
    --expect-group secp384r1 --expect-sigalg ecdsa_secp384r1_sha384 --expect-status 200

echo "== 3. pinned peers on the PQC-only mTLS listener"
run $P sidecar:9443 --label pinned-known --server-name sidecar --ca $K/root-mldsa87.crt \
    --cert $K/client-known.crt --key $K/client-known.key --groups SecP384r1MLKEM1024 \
    --expect-group SecP384r1MLKEM1024 --expect-status 200
run $P sidecar:9443 --label pinned-unknown-REJECTED --server-name sidecar --ca $K/root-mldsa87.crt \
    --cert $K/client-unknown.crt --key $K/client-unknown.key --groups SecP384r1MLKEM1024 --expect-refused
run $P sidecar:9443 --label classical-on-pqc-only-REJECTED --server-name sidecar --ca $K/root-mldsa87.crt \
    --cert $K/client-known.crt --key $K/client-known.key --groups secp384r1 --expect-refused

echo "== 4. outbound: plain HTTP -> client-sidecar -> PQC -> sidecar -> app"
run $P client-sidecar:18080 --label outbound-plain-in --plain --server-name app --expect-status 200

echo "== 5. /about crypto profile (ICD I-5 shape: no top-level kem; the KEM is per listener)"
python - <<'PY' || fail=1
import json, urllib.request
from lattice_sidecar.admin import ABOUT_FIELDS
from lattice_sidecar.product import PRODUCT_NAME
a = json.load(urllib.request.urlopen("http://sidecar:9901/about", timeout=5))
r = json.load(urllib.request.urlopen("http://sidecar:9901/ready", timeout=5))
print(json.dumps({"label": "about", "name": a["name"], "openssl": a["openssl"], "profiles": a["profiles"],
                  "generation": a["generation"], "kem": {l["listener"]: l["crypto"]["kem"] for l in a["listeners"]},
                  "groups": {l["listener"]: l["crypto"]["groups"] for l in a["listeners"]},
                  "stats": a["stats"], "ready": r}))
assert tuple(a) == ABOUT_FIELDS and a["name"] == PRODUCT_NAME
assert all(l["crypto"]["kem"] == "ML-KEM-1024" for l in a["listeners"])
assert r == {"ready": True, "generation": 1}
PY

[ $fail = 0 ] && echo "ALL PROOFS PASSED" || echo "SOME PROOFS FAILED"
exit $fail
