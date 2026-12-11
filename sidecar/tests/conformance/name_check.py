#!/usr/bin/env python3
"""Conformance C14: the product name lives in ONE constant.

PRODUCT_NAME in sidecar/lattice_sidecar/product.py is the only place the
product / image name may be written. This fails if, anywhere else in the
scanned tree, it finds
  * the current value of PRODUCT_NAME (so it keeps working after a rename), or
  * a known spelling of the v0 name (LEGACY below: the word lattice joined to
    pqc by a dash, underscore, space or nothing, in any case; or lattice joined
    to sidecar by a dash, used as a NAME). The config paths under /etc/ and
    /run/ that use the dashed form are interface identifiers (kept from v0 so
    that a v0 config reads unchanged), and allowed. (This file builds its patterns
    from pieces so that it does not trip its own check.)
It also checks that product-name.sh derives the same names as product.py.

Scanned: every text file under sidecar/, and doc templates under
docs/sidecar-v1/{operator,templates}/ if present. The operator docs in docs/operator/
are rendered (the name is written out there) and are not scanned.

usage: name_check.py ROOT    (ROOT = the repo root, or a sidecar/ tree)
stdlib only; any python3.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

_W, _P, _S = "lattice", "pqc", "sidecar"
LEGACY = re.compile(rf"(?i:{_W}[-_ ]?{_P})|(?<!/etc/)(?<!/run/){_W}-{_S}")
CONSTANT_FILE = Path("lattice_sidecar") / "product.py"
SKIP_DIRS = {"__pycache__", ".pytest_cache", ".git"}


def product_name(sidecar: Path) -> str:
    m = re.search(r'^PRODUCT_NAME = "([a-z0-9][a-z0-9.-]*)"$', (sidecar / CONSTANT_FILE).read_text(), re.M)
    if not m:
        raise SystemExit(f"C14 FAIL: no PRODUCT_NAME literal in {sidecar / CONSTANT_FILE}")
    return m.group(1)


def files(root: Path):
    for p in sorted(root.rglob("*")):
        if p.is_file() and not (set(p.relative_to(root).parts) & SKIP_DIRS):
            try:
                yield p, p.read_text()
            except (UnicodeDecodeError, OSError):
                continue


def main(argv: list[str]) -> int:
    root = Path(argv[1] if len(argv) > 1 else ".").resolve()
    sidecar = root / "sidecar" if (root / "sidecar" / CONSTANT_FILE).is_file() else root
    name = product_name(sidecar)
    scan = [sidecar] + [d for d in (root / "docs" / "sidecar-v1" / "operator", root / "docs" / "sidecar-v1" / "templates")
                        if d.is_dir() and sidecar != root]
    bad = []
    for top in scan:
        for p, text in files(top):
            if p == sidecar / CONSTANT_FILE:
                continue
            for n, line in enumerate(text.splitlines(), 1):
                hits = [m.group(0) for m in LEGACY.finditer(line)]
                if name in line:
                    hits.append(name)
                for h in hits:
                    bad.append(f"{p.relative_to(root)}:{n}: hard-coded product name {h!r}")
    # product-name.sh must derive what product.py derives
    sh = subprocess.run(["sh", str(sidecar / "product-name.sh"), "env"], capture_output=True, text=True)
    py = subprocess.run([sys.executable, str(sidecar / CONSTANT_FILE), "PRODUCT_NAME", "IMAGE_NAME",
                         "CERTGEN_IMAGE_NAME", "DEMO_PROJECT", "SYSTEMD_UNIT"], capture_output=True, text=True)
    sh_vals = [l.split("=", 1)[1] for l in sh.stdout.splitlines()]
    if sh.returncode or py.returncode or sh_vals != py.stdout.split():
        bad.append(f"product-name.sh env {sh_vals} != product.py {py.stdout.split()}")
    for b in bad:
        print(b)
    print(f"C14 {'FAIL' if bad else 'PASS'}: PRODUCT_NAME={name!r}; scanned {', '.join(str(s.relative_to(root)) or '.' for s in scan)}; "
          f"{len(bad)} hard-coded site(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
