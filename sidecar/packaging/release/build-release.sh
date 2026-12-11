#!/usr/bin/env bash
# Build the release artifacts for the version in lattice_sidecar/__init__.py
# (ICD I-10). Local only: builds the image, pushes nothing, signs nothing.
#
#   bash sidecar/packaging/release/build-release.sh --out DIR [--registry R]
#        [--tag T] [--allow-dirty] [--version-override V]
#
# Writes DIR/:
#   sidecar-<v>-src.tar.gz   the sidecar source with LICENSE and NOTICE,
#                            deterministic: sorted, uid/gid 0, mtime = commit time
#   SBOM.spdx.json           SPDX 2.3: every apk and pip package in the image, and the sidecar
#   RELEASE-MANIFEST.json    version, git revision, image ids per arch, base image digest,
#                            OpenSSL / Python / CA bundle per arch, profile versions,
#                            SHA-384 of every file artifact
#   SHA384SUMS               the same digests plus the manifest's, in `sha384sum` format
# and tags the image <IMAGE_NAME>:<v> locally (or --tag T).
# Then: sign.sh (maintainer, offline keys) -> verify.sh.
#
# --registry R  the repository the manifest names (default "<REGISTRY>": the GHCR org
#               is set at the first published release; ICD I-7). Nothing is pushed.
# --allow-dirty build from a work tree with uncommitted changes under sidecar/; the manifest then says "dirty": true. A real release never does.
# --version-override V  TEST ONLY (upgrade/rollback rehearsal): build the image and
#               manifest as version V without editing __init__.py; the source tarball
#               then carries __init__.py rewritten to V. The manifest records "test_build": true.
# Per-arch: this script builds for the machine it runs on. The multi-arch index
# (amd64 + arm64) is S7's bake file; its digests go into "image.index_digest".
# Needs: git, docker, python3 (stdlib). Network: only to fetch the pinned base
# image and the apk/pip packages the Dockerfile installs.
set -euo pipefail
trap 'rc=$?; [ $rc -eq 0 ] || echo "build-release.sh: FAILED (exit $rc) near line $LINENO" >&2' ERR
OUT= REGISTRY='<REGISTRY>' TAG= DIRTY_OK=0 VOVERRIDE=
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT=$2; shift 2 ;;
    --registry) REGISTRY=$2; shift 2 ;;
    --tag) TAG=$2; shift 2 ;;
    --allow-dirty) DIRTY_OK=1; shift ;;
    --version-override) VOVERRIDE=$2; shift 2 ;;
    *) echo "usage: build-release.sh --out DIR [--registry R] [--tag T] [--allow-dirty] [--version-override V]" >&2; exit 64 ;;
  esac
done
[ -n "$OUT" ] || { echo "build-release.sh: --out DIR is required" >&2; exit 64; }
REPO=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
cd "$REPO"
NAME=$(sh sidecar/product-name.sh)
IMAGE_NAME=$(sh sidecar/product-name.sh image)
CODE_V=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' sidecar/lattice_sidecar/__init__.py)
V=${VOVERRIDE:-$CODE_V}
echo "$V" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' || { echo "build-release.sh: '$V' is not SemVer" >&2; exit 1; }
REV=$(git rev-parse HEAD)
DIRTY=false
if ! git diff --quiet HEAD -- sidecar LICENSE NOTICE || [ -n "$(git ls-files --others --exclude-standard sidecar)" ]; then
  [ "$DIRTY_OK" = 1 ] || { echo "build-release.sh: uncommitted changes under sidecar/ (commit, or --allow-dirty for a test build)" >&2; exit 1; }
  DIRTY=true
fi
TAG=${TAG:-$IMAGE_NAME:$V}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
WORK=$(mktemp -d "${HOME}/.cache/release-build.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

# Source tree for the tarball and the image: the tracked files (plus untracked
# ones under --allow-dirty), with __init__.py rewritten under --version-override.
SRC=$WORK/src/sidecar-$V
mkdir -p "$SRC"
{ git ls-files sidecar LICENSE NOTICE; if [ "$DIRTY" = true ]; then git ls-files --others --exclude-standard sidecar; fi; } \
  | grep -v -e '__pycache__' -e '\.pyc$' | sort -u | while read -r f; do
  if [ -f "$f" ]; then mkdir -p "$SRC/$(dirname "$f")" && cp -p "$f" "$SRC/$f"; fi
done
if [ -n "$VOVERRIDE" ]; then
  sed -i "s/^__version__ = \".*\"$/__version__ = \"$V\"/" "$SRC/sidecar/lattice_sidecar/__init__.py"
fi
EPOCH=$(git log -1 --format=%ct)
SRC_TGZ=sidecar-$V-src.tar.gz
python3 - "$WORK/src" "sidecar-$V" "$EPOCH" "$OUT/$SRC_TGZ" <<'PY'
import gzip, io, os, sys, tarfile
root, top, epoch, out = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
    paths = []
    for d, dirs, files in os.walk(os.path.join(root, top)):
        dirs.sort()
        paths += [os.path.join(d, f) for f in files]
    for p in sorted(paths):
        ti = tf.gettarinfo(p, arcname=os.path.relpath(p, root))
        ti.uid = ti.gid = 0; ti.uname = ti.gname = ""; ti.mtime = epoch
        ti.mode = 0o755 if os.access(p, os.X_OK) else 0o644
        with open(p, "rb") as f:
            tf.addfile(ti, f)
with open(out, "wb") as f, gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=epoch, compresslevel=9) as gz:
    gz.write(buf.getvalue())
PY

# Image: build from the same tree. Pass 1 reads the OpenSSL version the image
# runs; pass 2 (cached except the label layer) puts it in the label.
build() {
  # The context goes in as a tar on stdin: a snap-confined docker CLI cannot read
  # hidden directories such as ~/.cache.
  tar -C "$SRC" -cf - . | docker build -q -f sidecar/Dockerfile --target sidecar --build-arg "PRODUCT_NAME=$NAME" \
    --build-arg "VERSION=$V" --build-arg "REVISION=$REV" "$@" -t "$TAG" - >/dev/null
}
build
OSSL=$(docker run --rm --network none --entrypoint python "$TAG" -c "import ssl; print(ssl.OPENSSL_VERSION.split()[1])")
build --build-arg "OPENSSL_VERSION=$OSSL"
IMAGE_ID=$(docker image inspect "$TAG" --format '{{.Id}}')
ARCH=$(docker image inspect "$TAG" --format '{{.Architecture}}')
docker run --rm --network none --entrypoint python "$TAG" -c '
import importlib.metadata as md, json, ssl, sys
apk, cur = [], {}
for line in open("/lib/apk/db/installed").read().splitlines() + [""]:
    if not line:
        if cur: apk.append(cur); cur = {}
        continue
    k, _, v = line.partition(":")
    if k in ("P", "V", "L", "o"): cur[{"P": "name", "V": "version", "L": "license", "o": "origin"}[k]] = v
pip = sorted(({"name": d.metadata["Name"], "version": d.version, "license": d.metadata.get("License-Expression") or d.metadata.get("License") or ""}
              for d in md.distributions()), key=lambda x: x["name"].lower())
sys.path.insert(0, "/app")
pv = cv = None
try:
    from lattice_sidecar import profile, config
    pv = getattr(profile, "PROFILE_VERSIONS", None)
    cv = getattr(config, "CONFIG_VERSIONS", None)
except Exception:
    pass
from lattice_sidecar import __version__
print(json.dumps({"openssl": ssl.OPENSSL_VERSION, "python": sys.version.split()[0], "apk": apk, "pip": pip,
                  "profile_versions": pv, "config_versions": cv, "version": __version__}))
' >"$WORK/facts.json"
BASE_REF=$(sed -n 's/^ARG PYTHON_BASE=\(.*\)$/\1/p' sidecar/Dockerfile)
LABELS=$(docker image inspect "$TAG" --format '{{json .Config.Labels}}')

python3 - "$OUT" "$WORK/facts.json" "$SRC_TGZ" <<PY
import hashlib, json, sys, uuid
from pathlib import Path
out, facts_f, src_tgz = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
facts = json.load(open(facts_f))
labels = json.loads('''$LABELS''')
name, v, rev, epoch = "$NAME", "$V", "$REV", int("$EPOCH")
assert facts["version"] == v, f"image says {facts['version']}, release is {v}"
import datetime
created = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
def sha384(p): return hashlib.sha384(Path(p).read_bytes()).hexdigest()
ca = next((p["version"] for p in facts["apk"] if p["name"] == "ca-certificates"), None)
ossl_pkg = next((p["version"] for p in facts["apk"] if p["name"] == "libssl3"), None)
# SBOM (SPDX 2.3). Deterministic: namespace from name+version+revision, time = commit time.
pkgs = [{"SPDXID": "SPDXRef-Package-sidecar", "name": name, "versionInfo": v, "downloadLocation": "NOASSERTION",
         "licenseConcluded": "NOASSERTION", "licenseDeclared": "Apache-2.0", "copyrightText": "NOASSERTION",
         "supplier": "NOASSERTION", "filesAnalyzed": False,
         "checksums": [{"algorithm": "SHA384", "checksumValue": sha384(out / src_tgz)}]}]
rel = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Package-sidecar"}]
for kind, lst in (("apk", facts["apk"]), ("pypi", facts["pip"])):
    for p in lst:
        sid = f"SPDXRef-{kind}-" + "".join(c if c.isalnum() or c in ".-" else "-" for c in p["name"])
        purl = (f"pkg:apk/alpine/{p['name']}@{p['version']}" if kind == "apk" else f"pkg:pypi/{p['name'].lower()}@{p['version']}")
        pkgs.append({"SPDXID": sid, "name": p["name"], "versionInfo": p["version"], "downloadLocation": "NOASSERTION",
                     "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION",
                     "supplier": "NOASSERTION", "filesAnalyzed": False, "comment": ("license: " + p.get("license", ""))[:200],
                     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}]})
        rel.append({"spdxElementId": "SPDXRef-Package-sidecar", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": sid})
sbom = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{name}-{v}", "documentNamespace": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, name + '/' + v + '/' + rev)}",
        "creationInfo": {"created": created, "creators": ["Tool: build-release.sh"]},
        "packages": pkgs, "relationships": rel}
(out / "SBOM.spdx.json").write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n")
files = {f: sha384(out / f) for f in sorted([src_tgz, "SBOM.spdx.json"])}
manifest = {
    "schema": 1,
    "product": name,
    "version": v,
    "git_tag": "sidecar-v" + v,
    "git_revision": rev,
    "dirty": "$DIRTY" == "true",
    "test_build": bool("$VOVERRIDE"),
    "created": created,
    "licence": "Apache-2.0",
    "image": {"repository": "$REGISTRY/$IMAGE_NAME", "tag": v,
              "index_digest": None,
              "index_digest_note": "set by the multi-arch build (S7) before signing; null = single-arch local build",
              "per_arch": {"$ARCH": {"image_id": "$IMAGE_ID", "openssl": facts["openssl"], "libssl3_package": ossl_pkg,
                                       "python": facts["python"], "ca_bundle": ("ca-certificates-" + ca) if ca else None,
                                       "labels": labels}}},
    "base_image": {"ref": "$BASE_REF"},
    "config_schema_versions_read": facts["config_versions"],
    "profile_versions": facts["profile_versions"],
    "files": files,
}
if manifest["profile_versions"] is None:
    manifest["profile_versions_note"] = "the image has no profile.PROFILE_VERSIONS yet (S1, ICD I-2)"
if manifest["config_schema_versions_read"] is None:
    manifest["config_schema_versions_note"] = "the image has no config.CONFIG_VERSIONS yet (S1, ICD I-1); v0 code reads v0 files only"
txt = json.dumps(manifest, indent=2, sort_keys=False, ensure_ascii=True) + "\n"
# verify.sh reads "files" line by line: one '"name": "hex"' per line at 4 spaces.
(out / "RELEASE-MANIFEST.json").write_text(txt)
sums = {**files, "RELEASE-MANIFEST.json": sha384(out / "RELEASE-MANIFEST.json")}
(out / "SHA384SUMS").write_text("".join(f"{h}  {f}\n" for f, h in sorted(sums.items())))
PY
rm -f "$OUT"/RELEASE-MANIFEST.json.*.sig   # a rebuilt manifest invalidates old signatures
echo "release $NAME $V ($ARCH) in $OUT"
echo "  image $TAG = $IMAGE_ID"
echo "  openssl $OSSL, revision $REV$([ "$DIRTY" = true ] && echo ' (DIRTY: test build)')"
echo "next: sign.sh $OUT --mldsa-key ... --slhdsa-key ...   (maintainer, offline keys); then verify.sh $OUT"
