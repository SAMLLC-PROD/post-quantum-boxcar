# Contributing to Post-Quantum Boxcar

Thanks for looking. This is a **preview** (1.0.0-rc1), and the most useful contributions right now are:

- **interop reports**: a client, server, library or CDN you connected Boxcar to, and what was negotiated
  (`group`, `kex`, signature algorithm from the `tls_accepted` / `tls_connected` log line) or how it
  failed;
- **bug reports**, with the steps to reproduce them;
- **doc fixes**: anything in `docs/operator/` that is wrong, unclear or missing;
- reviews of the security-sensitive paths (the TLS front door, profile enforcement, pinning, reload,
  the secret-free output).

Security issues go through private reporting, never a public issue: see [SECURITY.md](SECURITY.md).
Questions and ideas go to Discussions.

## Ground rules

- **Fail closed.** A change must not add a path that relays data after a failed check, falls back to
  plaintext, or silently drops an algorithm the config asked for.
- **No secrets in output.** Hosts, paths, names, `server_name` and key material are never printed. New
  log fields go through the event registry (`sidecar/lattice_sidecar/events.py`) and its allow-lists.
- **The product name is one constant**: `PRODUCT_NAME` in `sidecar/lattice_sidecar/product.py`. Shell
  and compose read it with `sh sidecar/product-name.sh`. A test fails if it is hard-coded elsewhere
  under `sidecar/`.
- **Docs follow the code.** `sidecar/tests/test_docs_reference.py` checks the operator docs against the
  code: log events, exit codes, config keys and their kinds, links, and claim words ("compliant",
  "certified", "validated", "approved" and "quantum-proof" may only appear negated). Update
  `docs/operator/` in the same pull request as the behaviour.
- **Interface identifiers stay.** `LATTICE_SIDECAR_*`, `/etc/lattice-sidecar/` and the `lattice_sidecar`
  package are kept so that v0 configs keep working. Do not rename them.
- A change to a built-in profile's algorithms needs a new `profile_version` and a CHANGELOG line.

## Running the tests

The full suite runs with the network off in the reference test image (Python 3.15, OpenSSL 3.5.10),
exactly as CI runs it:

```sh
docker build -t sidecar-test:local sidecar/tests/fixtures/test-image
docker run --rm --network none -v "$PWD:/src:ro" --tmpfs /w:exec sidecar-test:local \
  sh /src/sidecar/tests/fixtures/test-image/run.sh
```

Add `-k <expr>` or a test path after `run.sh` to run part of it. The harness tests run on the host
(Python 3.10 or later with pytest, no Docker needed for these):

```sh
python3 -m pytest -q -p no:cacheprovider sidecar/interop/tests sidecar/bench/tests sidecar/legacy/tests
```

Test PKI is generated at test time (`sidecar/tests/fixtures/pki.py`); never commit a private key.

## Pull requests

- One topic per pull request, with tests for new behaviour and a CHANGELOG line for anything an operator
  can see.
- CI (build + full suite) must pass.
- By contributing you agree that your contribution is licensed under the Apache License 2.0, the
  project's licence (section 5 of the licence).
- Follow the [code of conduct](CODE_OF_CONDUCT.md).

## Code comments

Comments in the code cite interface clauses (`ICD I-1` … `I-14`), interface change requests (`ICR-…`)
and build sections (`S0` … `S8`) from the project's design records. The design spec is not published
yet; the operator docs in `docs/operator/` are the public contract for this preview.
