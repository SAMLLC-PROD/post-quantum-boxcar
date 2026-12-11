#!/usr/bin/env python3
"""Read the multi-arch OCI tarball index.sh builds and compare its arches.

usage: oci_index.py OCI_TAR OUT_DIR [LOADED_ID_amd64 LOADED_ID_arm64]

Writes to OUT_DIR:
  index.json            the image index (platforms, manifest digests)
  platforms.txt         one line per platform: manifest, config, layer count
  sbom-<arch>.txt       the SPDX SBOM packages of each arch (name version type)
  sbom-diff.txt         packages present on one arch only, or at another version
  provenance-<arch>.json  the SLSA provenance predicate's inputs of each arch
  compare.txt           the verdict lines (PASS/FAIL/INFO), also printed
Exit 0 iff the index lists exactly linux/amd64 + linux/arm64, both
attestations exist for both, and the provenance inputs (base image digests
resolved from the one pinned index, the local build context, the build args)
are the same apart from the platform. SBOM differences are listed, not failed:
arch-specific packages are expected (e.g. musl-<arch> names), and a reviewer
judges them.
stdlib only.
"""
from __future__ import annotations

import json
import sys
import tarfile
from pathlib import Path

ATT = "vnd.docker.reference.type"


def main(argv: list[str]) -> int:
    tar_path, out = argv[1], Path(argv[2])
    loaded = dict(zip(("amd64", "arm64"), argv[3:5]))
    out.mkdir(parents=True, exist_ok=True)
    tf = tarfile.open(tar_path)

    def blob(d: str) -> bytes:
        algo, hexd = d.split(":", 1)
        return tf.extractfile(f"blobs/{algo}/{hexd}").read()

    top = json.loads(tf.extractfile("index.json").read())
    # buildx writes index.json -> one image index (the multi-arch one)
    idx_desc = top["manifests"][0]
    index = json.loads(blob(idx_desc["digest"])) if "manifests" not in idx_desc else idx_desc
    (out / "index.json").write_text(json.dumps({"index_digest": idx_desc["digest"], "index": index}, indent=1))
    images, atts = {}, {}
    for m in index["manifests"]:
        ann = m.get("annotations", {})
        if ann.get(ATT) == "attestation-manifest":
            atts[ann["vnd.docker.reference.digest"]] = m
        else:
            p = m["platform"]
            images[f'{p["os"]}/{p["architecture"]}'] = m
    lines, ok = [], True

    def say(res: str, msg: str):
        nonlocal ok
        lines.append(f"{res:5} {msg}")
        if res == "FAIL":
            ok = False

    plats = sorted(images)
    say("PASS" if plats == ["linux/amd64", "linux/arm64"] else "FAIL", f"index {idx_desc['digest']} lists {plats}")
    plat_lines, sboms, provs = [], {}, {}
    for plat, m in sorted(images.items()):
        arch = plat.split("/")[1]
        man = json.loads(blob(m["digest"]))
        cfg = man["config"]["digest"]
        plat_lines.append(f"{plat} manifest={m['digest']} config={cfg} layers={len(man['layers'])}")
        if arch in loaded:
            say("PASS" if loaded[arch] == cfg else "FAIL",
                f"{plat}: config {cfg} {'==' if loaded[arch] == cfg else '!='} the image test-arch.sh tested ({loaded[arch]})")
        a = atts.get(m["digest"])
        if not a:
            say("FAIL", f"{plat}: no attestation manifest")
            continue
        for layer in json.loads(blob(a["digest"]))["layers"]:
            pt = layer.get("annotations", {}).get("in-toto.io/predicate-type", "")
            stmt = json.loads(blob(layer["digest"]))
            if "spdx" in pt:
                sboms.setdefault(arch, set()).update(
                    (p.get("name"), p.get("versionInfo", ""), next((r["referenceLocator"].split(":")[1].split("/")[0]
                     for r in p.get("externalRefs", []) if r.get("referenceType") == "purl"), "?"))
                    for p in stmt["predicate"].get("packages", []) if p.get("name"))
            elif "slsa.dev/provenance" in pt:
                provs[arch] = stmt["predicate"]
        say("PASS" if arch in sboms else "FAIL", f"{plat}: SBOM {'present, ' + str(len(sboms[arch])) + ' packages' if arch in sboms else 'missing'}")
        say("PASS" if arch in provs else "FAIL", f"{plat}: provenance {'present' if arch in provs else 'missing'}")
    (out / "platforms.txt").write_text("\n".join(plat_lines) + "\n")
    for arch, pk in sboms.items():
        (out / f"sbom-{arch}.txt").write_text("".join(f"{n} {v} {t}\n" for n, v, t in sorted(pk)))
    if len(sboms) == 2:
        a, b = sboms["amd64"], sboms["arm64"]
        diff = [f"amd64 only: {n} {v} {t}" for n, v, t in sorted(a - b)] + [f"arm64 only: {n} {v} {t}" for n, v, t in sorted(b - a)]
        (out / "sbom-diff.txt").write_text("\n".join(diff) + "\n")
        pypi = lambda s: {(n, v) for n, v, t in s if t == "pypi"}
        say("PASS" if pypi(a) == pypi(b) else "FAIL",
            f"SBOM: the Python packages (pypi) are the same on both arches: {sorted(pypi(a))}")
        say("INFO", f"SBOM: {len(a & b)} packages identical on both, {len(a - b)} amd64-only, {len(b - a)} arm64-only (sbom-diff.txt)")

    def inputs(pred: dict) -> dict:
        """The build inputs of a SLSA v0.2 or v1 provenance predicate, platform removed."""
        if "buildDefinition" in pred:  # SLSA v1
            bd = pred["buildDefinition"]
            mats = bd.get("resolvedDependencies", [])
            params = bd.get("externalParameters", {})
            req = params.get("request", {})
            cfg = params.get("configSource", {})
        else:  # SLSA v0.2
            mats = pred.get("materials", [])
            inv = pred.get("invocation", {})
            req = inv.get("parameters", {})
            cfg = inv.get("configSource", {})
        args = {k: v for k, v in (req.get("args") or {}).items() if "platform" not in k.lower()}
        return {
            "materials": sorted((m.get("uri", ""), json.dumps(m.get("digest", {}), sort_keys=True)) for m in mats),
            "args": args,
            "frontend": req.get("frontend"),
            "config_source": cfg,
            "locals": sorted(json.dumps(x, sort_keys=True) for x in req.get("locals", [])),
        }

    for arch, pred in provs.items():
        (out / f"provenance-{arch}.json").write_text(json.dumps(inputs(pred), indent=1, default=str))
    if len(provs) == 2:
        ia, ib = inputs(provs["amd64"]), inputs(provs["arm64"])
        for k in ("args", "frontend", "config_source", "locals"):
            say("PASS" if ia[k] == ib[k] else "FAIL", f"provenance {k}: {'same' if ia[k] == ib[k] else 'DIFFER'} on both arches")
        # materials: base images resolve per arch (different manifests of the same index); compare by name
        name = lambda u: u.split("?")[0].split("@")[0]
        ma = {name(u) for u, _ in ia["materials"]}
        mb = {name(u) for u, _ in ib["materials"]}
        say("PASS" if ma == mb else "FAIL", f"provenance materials: same sources on both arches: {sorted(ma)}")
        for arch, i in (("amd64", ia), ("arm64", ib)):
            for u, d in i["materials"]:
                say("INFO", f"{arch} material {u} {d}")
    (out / "compare.txt").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
