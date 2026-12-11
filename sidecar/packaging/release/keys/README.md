# Release public keys

The release manifest is signed twice (ICD I-10): ML-DSA-87 and SLH-DSA-SHAKE-256s, raw signatures made
with `openssl pkeyutl -sign -rawin` by `../sign.sh`. The maintainer generates and holds both private keys offline and
signs on their own machine. No private key is ever in this repository, in an image
or in CI.

When the first release is signed, the two **public** keys are committed here:

| file | algorithm | SHA-384 fingerprint of the DER SubjectPublicKeyInfo |
|---|---|---|
| `release-mldsa87.pub` | ML-DSA-87 | (not yet: the maintainer publishes it with the first signed release) |
| `release-slhdsa.pub` | SLH-DSA-SHAKE-256s | (not yet) |

`../verify.sh` uses these two files by default, and the image carries a copy under
`/usr/local/share/sidecar-release-keys/`. Compare the fingerprints it prints with the ones in this table
and in the README (they are the same values in two places on purpose), or pass them with
`--expect-mldsa-fpr` / `--expect-slhdsa-fpr`.

How a fingerprint is computed:

```sh
openssl pkey -pubin -in release-mldsa87.pub -outform DER | openssl dgst -sha384 -r
```
