"""S6: release signatures and offline verification (ICD I-10, packet S6 signature proof).

A throwaway ML-DSA-87 + SLH-DSA-SHAKE-256s key pair is generated in a temp dir
for this module, never under the repo. A synthetic release (manifest in
build-release.sh's format, two file artifacts, SHA384SUMS) is signed with
packaging/release/sign.sh and checked with packaging/release/verify.sh:
  - a good release verifies;
  - one flipped byte in the manifest, a wrong key (same algorithm), a key of the
    wrong algorithm, either signature missing, a tampered artifact, a disagreeing
    SHA384SUMS, a wrong expected fingerprint or version: each fails (exit 1);
  - sign.sh refuses a group-readable key and a key of the wrong algorithm.
Needs an OpenSSL >= 3.5 CLI (the reference image has 3.5.10).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SIDECAR = Path(__file__).resolve().parents[1]
REL = SIDECAR / "packaging" / "release"
OPENSSL = os.environ.get("LATTICE_TEST_OPENSSL", "openssl")


def _has_pq_signing() -> bool:
    if not shutil.which(OPENSSL):
        return False
    out = subprocess.run([OPENSSL, "list", "-signature-algorithms"], capture_output=True, text=True).stdout.upper()
    return "ML-DSA-87" in out and "SLH-DSA-SHAKE-256S" in out


pytestmark = pytest.mark.skipif(not _has_pq_signing(), reason="needs an OpenSSL >= 3.5 CLI with ML-DSA and SLH-DSA")


def _ossl(*a, **kw):
    return subprocess.run([OPENSSL, *a], check=True, capture_output=True, **kw)


def _keypair(d: Path, name: str, alg: str) -> tuple[Path, Path]:
    key, pub = d / f"{name}.key", d / f"{name}.pub"
    _ossl("genpkey", "-algorithm", alg, "-out", str(key))
    key.chmod(0o600)
    _ossl("pkey", "-in", str(key), "-pubout", "-out", str(pub))
    return key, pub


def _fpr(pub: Path) -> str:
    der = _ossl("pkey", "-pubin", "-in", str(pub), "-outform", "DER").stdout
    return hashlib.sha384(der).hexdigest()


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    d = tmp_path_factory.mktemp("throwaway-release-keys")
    return {
        "mldsa": _keypair(d, "mldsa87", "ML-DSA-87"),
        "slhdsa": _keypair(d, "slhdsa", "SLH-DSA-SHAKE-256s"),
        "other_mldsa": _keypair(d, "other-mldsa87", "ML-DSA-87"),
    }


def _write_release(d: Path, version: str = "9.9.9-test") -> None:
    """A release dir in build-release.sh's manifest format (json, indent 2)."""
    d.mkdir(parents=True, exist_ok=True)
    (d / f"sidecar-{version}-src.tar.gz").write_bytes(os.urandom(2048))
    (d / "SBOM.spdx.json").write_text(json.dumps({"spdxVersion": "SPDX-2.3", "packages": []}, indent=2) + "\n")
    files = {f.name: hashlib.sha384(f.read_bytes()).hexdigest() for f in sorted(d.iterdir())}
    manifest = {"schema": 1, "product": "test-product", "version": version, "git_tag": f"sidecar-v{version}",
                "git_revision": "0" * 40, "dirty": False, "test_build": True,
                "image": {"repository": "<REGISTRY>/test-product", "tag": version, "index_digest": None,
                          "per_arch": {"amd64": {"image_id": "sha256:" + "a" * 64, "openssl": "OpenSSL 3.5.10"}}},
                "files": files}
    (d / "RELEASE-MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
    sums = {**files, "RELEASE-MANIFEST.json": hashlib.sha384((d / "RELEASE-MANIFEST.json").read_bytes()).hexdigest()}
    (d / "SHA384SUMS").write_text("".join(f"{h}  {n}\n" for n, h in sorted(sums.items())))


def _sign(d: Path, keys, mkey=None, skey=None):
    return subprocess.run(["sh", str(REL / "sign.sh"), str(d), "--mldsa-key", str(mkey or keys["mldsa"][0]),
                           "--slhdsa-key", str(skey or keys["slhdsa"][0])],
                          capture_output=True, text=True, env={**os.environ, "OPENSSL": OPENSSL})


def _verify(d: Path, keys, *extra, mpub=None, spub=None):
    r = subprocess.run(["sh", str(REL / "verify.sh"), str(d), "--mldsa-pub", str(mpub or keys["mldsa"][1]),
                        "--slhdsa-pub", str(spub or keys["slhdsa"][1]), *extra],
                       capture_output=True, text=True, env={**os.environ, "OPENSSL": OPENSSL})
    return r.returncode, r.stdout + r.stderr


@pytest.fixture(scope="module")
def signed(tmp_path_factory, keys):
    d = tmp_path_factory.mktemp("release") / "r"
    _write_release(d)
    r = _sign(d, keys)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "VERIFIED" in r.stdout
    return d


@pytest.fixture
def release(signed, tmp_path):
    d = tmp_path / "r"
    shutil.copytree(signed, d)
    return d


def test_good_release_verifies(release, keys):
    rc, out = _verify(release, keys, "--expect-version", "9.9.9-test",
                      "--expect-mldsa-fpr", _fpr(keys["mldsa"][1]), "--expect-slhdsa-fpr", _fpr(keys["slhdsa"][1]))
    assert rc == 0, out
    assert out.strip().splitlines()[-1] == "VERIFIED test-product 9.9.9-test"
    assert "ML-DSA-87 signature over RELEASE-MANIFEST.json" in out
    assert "SLH-DSA-SHAKE-256s signature over RELEASE-MANIFEST.json" in out
    assert (release / "RELEASE-MANIFEST.json.mldsa87.sig").stat().st_size == 4627    # FIPS 204 ML-DSA-87
    assert (release / "RELEASE-MANIFEST.json.slhdsa.sig").stat().st_size == 29792    # FIPS 205 SLH-DSA-*-256s


@pytest.mark.parametrize("offset", [0, 100, -2])
def test_one_flipped_byte_in_the_manifest_fails(release, keys, offset):
    m = release / "RELEASE-MANIFEST.json"
    b = bytearray(m.read_bytes())
    b[offset] ^= 0x01
    m.write_bytes(bytes(b))
    rc, out = _verify(release, keys)
    assert rc == 1, out
    assert "FAIL  ML-DSA-87 signature" in out and "FAIL  SLH-DSA-SHAKE-256s signature" in out
    assert out.strip().splitlines()[-1].startswith("FAILED")
    assert "file " not in out, "digests of an unauthenticated manifest must not be checked"


def test_wrong_key_same_algorithm_fails(release, keys):
    rc, out = _verify(release, keys, mpub=keys["other_mldsa"][1])
    assert rc == 1 and "FAIL  ML-DSA-87 signature" in out, out


def test_key_of_the_wrong_algorithm_fails(release, keys):
    rc, out = _verify(release, keys, mpub=keys["slhdsa"][1])
    assert rc == 1 and "algorithm 'SLH-DSA-SHAKE-256s', expected ML-DSA-87" in out, out


@pytest.mark.parametrize("sig", ["RELEASE-MANIFEST.json.mldsa87.sig", "RELEASE-MANIFEST.json.slhdsa.sig"])
def test_a_missing_signature_fails(release, keys, sig):
    (release / sig).unlink()
    rc, out = _verify(release, keys)
    assert rc == 1 and f"{sig} missing" in out, out


def test_signatures_swapped_fail(release, keys):
    a, b = release / "RELEASE-MANIFEST.json.mldsa87.sig", release / "RELEASE-MANIFEST.json.slhdsa.sig"
    ta, tb = a.read_bytes(), b.read_bytes()
    a.write_bytes(tb)
    b.write_bytes(ta)
    rc, out = _verify(release, keys)
    assert rc == 1, out


def test_tampered_artifact_fails(release, keys):
    tgz = next(release.glob("sidecar-*-src.tar.gz"))
    b = bytearray(tgz.read_bytes())
    b[10] ^= 0xFF
    tgz.write_bytes(bytes(b))
    rc, out = _verify(release, keys)
    assert rc == 1 and f"FAIL  file {tgz.name}: SHA-384 does not match the manifest" in out, out


def test_missing_artifact_fails(release, keys):
    (release / "SBOM.spdx.json").unlink()
    rc, out = _verify(release, keys)
    assert rc == 1 and "FAIL  file SBOM.spdx.json: missing" in out, out


def test_sha384sums_disagreeing_with_the_manifest_fails(release, keys):
    s = release / "SHA384SUMS"
    lines = s.read_text().splitlines()
    lines[0] = "0" * 96 + lines[0][96:]
    s.write_text("\n".join(lines) + "\n")
    rc, out = _verify(release, keys)
    assert rc == 1 and "SHA384SUMS" in out, out


def test_unexpected_fingerprint_fails(release, keys):
    rc, out = _verify(release, keys, "--expect-mldsa-fpr", _fpr(keys["other_mldsa"][1]))
    assert rc == 1 and "is not the expected" in out, out


def test_unexpected_version_fails(release, keys):
    rc, out = _verify(release, keys, "--expect-version", "1.0.0")
    assert rc == 1 and "version: manifest says '9.9.9-test'" in out, out


def test_no_public_key_fails(release, keys, tmp_path):
    rc, out = _verify(release, keys, mpub=tmp_path / "absent.pub")
    assert rc == 1, out


def test_usage_errors_exit_64(keys):
    r = subprocess.run(["sh", str(REL / "verify.sh")], capture_output=True, text=True)
    assert r.returncode == 64
    r = subprocess.run(["sh", str(REL / "verify.sh"), "a", "b"], capture_output=True, text=True)
    assert r.returncode == 64


def test_sign_refuses_a_group_readable_key(tmp_path, keys):
    d = tmp_path / "r"
    _write_release(d)
    k = tmp_path / "loose.key"
    shutil.copy(keys["mldsa"][0], k)
    k.chmod(0o640)
    r = _sign(d, keys, mkey=k)
    assert r.returncode == 1 and "readable or writable by group/others" in r.stderr
    assert not (d / "RELEASE-MANIFEST.json.mldsa87.sig").exists()


def test_sign_refuses_a_key_of_the_wrong_algorithm(tmp_path, keys):
    d = tmp_path / "r"
    _write_release(d)
    r = _sign(d, keys, mkey=keys["slhdsa"][0])
    assert r.returncode == 1 and "expected ML-DSA-87" in r.stderr
    assert not (d / "RELEASE-MANIFEST.json.mldsa87.sig").exists()


def test_sign_never_prints_key_material(tmp_path, keys):
    d = tmp_path / "r"
    _write_release(d)
    r = _sign(d, keys)
    assert r.returncode == 0
    out = r.stdout + r.stderr
    assert "PRIVATE" not in out and "BEGIN" not in out
    for k in (keys["mldsa"][0], keys["slhdsa"][0]):
        body = "".join(k.read_text().splitlines()[1:-1])
        assert body[:24] not in out
