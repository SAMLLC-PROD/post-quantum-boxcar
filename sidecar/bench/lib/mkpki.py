"""Ephemeral bench PKI: S0's fixture PKI (tests/fixtures/pki.py, ICD I-12) plus the
client identities the A-D configurations need. Runs in the test image:

    python3 mkpki.py OUTDIR      (OUTDIR is under ~/.cache, never the repo)

Added on top of make_pki() (S4-local; S0 may promote them):
  client-p384     ECDSA P-384 client cert under root-p384     (config B, Bh0)
  client-p256     ECDSA P-256 client cert under root-p384     (config C-ecdsa)
  client-mldsa65  ML-DSA-65 client cert under root-mldsa65   (config C-mldsa65)
  pins-all.txt    client-known + client-p384 + client-p256 + client-mldsa65
  srv-pins-*.txt  server-mldsa87 / server-p384 / server-p256 / server-mldsa65 pins
  trust-all.crt   every root, concatenated (the server sidecar's trust list)
After this, ca-keys/ is deleted: no CA key sits next to a sidecar.
"""
import shutil
import sys
from pathlib import Path


def set_modes(out: Path) -> None:
    """Private keys stay 0600 (make_pki's mode, the uid that runs the bench); certificates, pin files
    and trust lists are public and become 0644."""
    for f in out.iterdir():
        f.chmod(0o600 if f.suffix == ".key" else 0o644)


def main(out: Path) -> None:
    sys.path.insert(0, "/src/sidecar/tests")
    from fixtures.pki import make_pki
    _issue(make_pki(out), out)


def _issue(p, out: Path) -> None:
    p.issue("client-p384", "root-p384", alg="p384", cn="client-p384", eku="clientAuth", san=None)
    p.issue("client-p256", "root-p384", alg="p256", cn="client-p256", eku="clientAuth", san=None)
    p.issue("client-mldsa65", "root-mldsa65", alg="mldsa65", cn="client-mldsa65", eku="clientAuth", san=None)
    p.pin_file("pins-all.txt", "client-known.crt", "client-p384.crt", "client-p256.crt", "client-mldsa65.crt")
    for s in ("mldsa87", "p384", "p256", "mldsa65"):
        p.pin_file(f"srv-pins-{s}.txt", f"server-{s}.crt")
    p.pin_file("srv-pins-any.txt", "server-mldsa87.crt", "server-p384.crt", "server-p256.crt", "server-mldsa65.crt")
    (out / "trust-all.crt").write_text("".join((out / f"root-{r}.crt").read_text()
                                               for r in ("mldsa87", "mldsa65", "mldsa44", "p384")))
    shutil.rmtree(out / "ca-keys")
    set_modes(out)
    print(f"pki ok: {len(list(out.iterdir()))} files")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
