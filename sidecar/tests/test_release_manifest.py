"""S6 x S1: RELEASE-MANIFEST.json records the config schema versions and the
built-in profile versions the build reads (ICD I-10; ICR-2-S6 item 2, accepted
by the maintainer 2026-12-08).

build-release.sh reads both from the image (`config.CONFIG_VERSIONS`,
`profile.PROFILE_VERSIONS`) and writes them into the manifest; before S1
exported them the manifest said null with a note. This test runs the script's
OWN two Python steps (the facts probe it runs inside the image, and the
manifest writer), cut out of build-release.sh, against this source tree: no
docker, no image build, no network.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

SIDECAR = Path(__file__).resolve().parents[1]
SCRIPT = (SIDECAR / "packaging" / "release" / "build-release.sh").read_text()


def _facts_probe() -> str:
    m = re.search(r"""--entrypoint python "\$TAG" -c '\n(.*?)\n' >"\$WORK/facts\.json\"""", SCRIPT, re.S)
    assert m, "build-release.sh: facts probe not found"
    return m.group(1)


def _manifest_writer() -> str:
    m = re.search(r'(python3 - "\$OUT" "\$WORK/facts\.json" "\$SRC_TGZ" <<PY\n.*?\nPY\n)', SCRIPT, re.S)
    assert m, "build-release.sh: manifest writer not found"
    return m.group(1)


def test_modules_export_the_versions():
    from lattice_sidecar import config, profile
    assert config.CONFIG_VERSIONS == (0, 1)
    assert config.CONFIG_VERSION in config.CONFIG_VERSIONS
    assert profile.PROFILE_VERSIONS == {"cnsa2": 1, "web-compatible": 1}
    assert set(profile.PROFILE_VERSIONS) == set(profile.BUILTINS)
    assert all(profile.PROFILE_VERSIONS[n] == profile.builtin(n).profile_version for n in profile.BUILTINS)


@pytest.mark.skipif(not Path("/lib/apk/db/installed").exists(), reason="the facts probe reads the Alpine apk db "
                                                                        "(runs in the reference image)")
def test_manifest_carries_real_values(tmp_path):
    probe = _facts_probe().replace('sys.path.insert(0, "/app")', f'sys.path.insert(0, {str(SIDECAR)!r})')
    facts = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, check=True,
                           cwd=tmp_path).stdout
    f = json.loads(facts)
    assert f["config_versions"] == [0, 1] and f["profile_versions"] == {"cnsa2": 1, "web-compatible": 1}, f
    (tmp_path / "facts.json").write_text(facts)
    out = tmp_path / "out"
    out.mkdir()
    (out / "sidecar-0.0.0-src.tar.gz").write_bytes(b"not a real tarball")
    env = {**os.environ, "OUT": str(out), "WORK": str(tmp_path), "SRC_TGZ": "sidecar-0.0.0-src.tar.gz",
           "LABELS": "{}", "NAME": "product", "V": f["version"], "REV": "0" * 40, "EPOCH": "0", "DIRTY": "false",
           "VOVERRIDE": "", "REGISTRY": "<REGISTRY>", "IMAGE_NAME": "product", "ARCH": "amd64",
           "IMAGE_ID": "sha256:test", "BASE_REF": "python:test"}
    subprocess.run(["sh", "-c", _manifest_writer().replace("python3 -", f"{sys.executable} -", 1)],
                   env=env, check=True, capture_output=True, text=True, cwd=tmp_path)
    m = json.loads((out / "RELEASE-MANIFEST.json").read_text())
    assert m["config_schema_versions_read"] == [0, 1], m
    assert m["profile_versions"] == {"cnsa2": 1, "web-compatible": 1}, m
    assert "profile_versions_note" not in m and "config_schema_versions_note" not in m, m
