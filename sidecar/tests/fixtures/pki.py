"""Ephemeral test PKI v1 (ICD I-12). One call: make_pki(outdir).

Everything is generated with the OpenSSL >= 3.5 CLI into OUTDIR (a tmp dir:
nothing is ever written under the repo). Root keys stay in OUTDIR/ca-keys/ so a
test can issue more leaves with PKI.issue(); they are never mounted into a
sidecar.

Contents (attribute -> file, all under OUTDIR):
  roots         root-mldsa87 / -mldsa65 / -mldsa44, root-p384 (classical),
                root-slhdsa (SLH-DSA-SHAKE-256s: a hash-based CA, I-2 rule 3)
  leaves        server-mldsa87 / -mldsa65 / -mldsa44 (each under its own root),
                server-p384, server-p256, server-rsa2048 (under root-p384),
                server-slh-mldsa87 (ML-DSA-87 leaf under the SLH-DSA root)
  bad leaves    server-expired, server-notyet (ML-DSA-87, root-mldsa87),
                server-mismatch.crt + .key (a cert with someone else's key)
  clients       client-known (pinned), client-unknown (same root, not pinned)
  rotation      rot-a, rot-b (same key as rot-a, new cert), rot-c (new key)
  pins          pins.txt (client-known), server-pin.txt (server-mldsa87),
                rot-a/b/c-pin.txt, pins-ac.txt (a + c, for revocation tests)
  seed-only     mldsa87-seed.key if this OpenSSL writes a seed-only ML-DSA key
                (provider option ml-dsa.output_formats=seed-only); else None.
                Whether Cloudflare accepts it is S2's question (ICD F12).
SANs on server leaves: DNS:sidecar, DNS:localhost, IP:127.0.0.1.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

SAN = "DNS:sidecar,DNS:localhost,IP:127.0.0.1"
_KEYALG = {
    "mldsa87": ["-algorithm", "ML-DSA-87"],
    "mldsa65": ["-algorithm", "ML-DSA-65"],
    "mldsa44": ["-algorithm", "ML-DSA-44"],
    "slhdsa": ["-algorithm", "SLH-DSA-SHAKE-256s"],
    "p384": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
    "p256": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
    "rsa2048": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
}


def openssl_cli() -> str | None:
    """An OpenSSL >= 3.5 CLI ($LATTICE_TEST_OPENSSL, default `openssl`), or None."""
    exe = os.environ.get("LATTICE_TEST_OPENSSL", "openssl")
    if not shutil.which(exe):
        return None
    out = subprocess.run([exe, "version"], capture_output=True, text=True).stdout.split()
    if len(out) < 2:
        return None
    major, minor = (int(x) for x in out[1].split(".")[:2])
    return exe if (major, minor) >= (3, 5) else None


@dataclass
class PKI:
    dir: Path
    openssl: str
    seed_only_key: Path | None = None
    files: dict = field(default_factory=dict)

    def __getitem__(self, name: str) -> Path:
        return self.dir / name

    def _run(self, *args: str) -> None:
        subprocess.run([self.openssl, *args], cwd=self.dir, check=True, capture_output=True)

    def key(self, name: str, alg: str, where: Path | None = None) -> Path:
        p = (where or self.dir) / f"{name}.key"
        self._run("genpkey", *_KEYALG[alg], "-out", str(p))
        p.chmod(0o600)
        return p

    def root(self, name: str, alg: str, cn: str) -> None:
        k = self.key(name, alg, self.dir / "ca-keys")
        self._run("req", "-x509", "-new", "-key", str(k), "-out", f"{name}.crt", "-days", "90",
                  "-subj", f"/O=Sidecar TEST/CN={cn}",
                  "-addext", "basicConstraints=critical,CA:TRUE",
                  "-addext", "keyUsage=critical,keyCertSign,cRLSign")

    def issue(self, name: str, issuer: str, *, alg: str | None = None, key: Path | None = None, cn: str = "sidecar",
              eku: str = "serverAuth", san: str | None = SAN, not_before: str | None = None,
              not_after: str | None = None) -> Path:
        """Issue NAME.crt from ISSUER (a root name). A new key of ALG, or the
        existing KEY (rotation with the same key). Dates: YYYYMMDDHHMMSSZ."""
        if key is None:
            key = self.key(name, alg or "mldsa87")
        elif key != self.dir / f"{name}.key":
            shutil.copyfile(key, self.dir / f"{name}.key")
            (self.dir / f"{name}.key").chmod(0o600)
            key = self.dir / f"{name}.key"
        csr, ext = self.dir / f"{name}.csr", self.dir / f"{name}.ext"
        self._run("req", "-new", "-key", str(key), "-out", str(csr), "-subj", f"/O=Sidecar TEST/CN={cn}")
        lines = ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature",
                 f"extendedKeyUsage={eku}"]
        if san:
            lines.append(f"subjectAltName={san}")
        ext.write_text("\n".join(lines) + "\n")
        dates = (["-not_before", not_before] if not_before else []) + (["-not_after", not_after] if not_after else [])
        self._run("x509", "-req", "-in", str(csr), "-CA", f"{issuer}.crt", "-CAkey",
                  str(self.dir / "ca-keys" / f"{issuer}.key"), "-set_serial",
                  str(int.from_bytes(os.urandom(8), "big")), "-out", f"{name}.crt", "-extfile", str(ext),
                  *(dates or ["-days", "90"]))
        csr.unlink()
        ext.unlink()
        return self.dir / f"{name}.crt"

    def pin(self, cert: str) -> str:
        """SHA-384 hex of the DER SubjectPublicKeyInfo of CERT (ICD I-3)."""
        pub = subprocess.run([self.openssl, "x509", "-in", str(self.dir / cert), "-noout", "-pubkey"],
                             check=True, capture_output=True).stdout
        der = subprocess.run([self.openssl, "pkey", "-pubin", "-outform", "DER"], input=pub,
                             check=True, capture_output=True).stdout
        import hashlib
        return hashlib.sha384(der).hexdigest()

    def pin_file(self, name: str, *certs: str) -> Path:
        p = self.dir / name
        p.write_text("# SHA-384 SPKI pins (test)\n" + "".join(f"{self.pin(c)} {c}\n" for c in certs))
        return p


def make_pki(outdir: Path, openssl: str | None = None) -> PKI:
    exe = openssl or openssl_cli()
    if not exe:
        raise RuntimeError("no OpenSSL >= 3.5 CLI (set LATTICE_TEST_OPENSSL)")
    outdir = Path(outdir)
    (outdir / "ca-keys").mkdir(parents=True, exist_ok=True)
    os.chmod(outdir / "ca-keys", 0o700)
    p = PKI(outdir, exe)
    for alg in ("mldsa87", "mldsa65", "mldsa44"):
        p.root(f"root-{alg}", alg, f"TEST root ({alg})")
        p.issue(f"server-{alg}", f"root-{alg}", alg=alg)
    p.root("root-p384", "p384", "TEST classical root (P-384)")
    p.root("root-slhdsa", "slhdsa", "TEST hash-based root (SLH-DSA-SHAKE-256s)")
    for alg in ("p384", "p256", "rsa2048"):
        p.issue(f"server-{alg}", "root-p384", alg=alg)
    p.issue("server-slh-mldsa87", "root-slhdsa", alg="mldsa87")
    p.issue("server-expired", "root-mldsa87", alg="mldsa87", not_before="20250101000000Z",
            not_after="20250201000000Z")
    p.issue("server-notyet", "root-mldsa87", alg="mldsa87", not_before="20991201000000Z",
            not_after="20991231000000Z")
    p.issue("server-mismatch", "root-mldsa87", alg="mldsa87")
    p.key("server-mismatch", "mldsa87")  # overwrite: the cert no longer matches its key
    p.issue("client-known", "root-mldsa87", alg="mldsa87", cn="client-known", eku="clientAuth", san=None)
    p.issue("client-unknown", "root-mldsa87", alg="mldsa87", cn="client-unknown", eku="clientAuth", san=None)
    p.issue("rot-a", "root-mldsa87", alg="mldsa87")
    p.issue("rot-b", "root-mldsa87", key=p["rot-a.key"])
    p.issue("rot-c", "root-mldsa87", alg="mldsa87")
    p.pin_file("pins.txt", "client-known.crt")
    p.pin_file("server-pin.txt", "server-mldsa87.crt")
    for r in ("a", "b", "c"):
        p.pin_file(f"rot-{r}-pin.txt", f"rot-{r}.crt")
    p.pin_file("pins-ac.txt", "rot-a.crt", "rot-c.crt")
    seed = outdir / "mldsa87-seed.key"
    r = subprocess.run([exe, "genpkey", "-algorithm", "ML-DSA-87", "-provparam", "ml-dsa.output_formats=seed-only",
                        "-out", str(seed)], capture_output=True)
    if r.returncode == 0 and seed.is_file():
        seed.chmod(0o600)
        p.seed_only_key = seed
    for f in outdir.glob("*.crt"):
        f.chmod(0o644)
    return p
