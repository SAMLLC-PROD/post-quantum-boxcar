# Interop harness (section S2)

The sidecar against what the world speaks: OpenSSL 3.5 (`s_client`, `s_server`, curl), Open Quantum Safe
(curl and nginx from the published images, run locally), headless Chromium and Firefox, and a
Cloudflare-shaped probe. Every case gives one ICD I-13 line in `results/s2/results.jsonl`.
Wherever both sides can be observed, the line carries the group and signature algorithm from both.

```sh
flock /tmp/boxcar-docker.lock bash sidecar/interop/run-local.sh            # the whole local matrix (~6 min)
flock /tmp/boxcar-docker.lock bash sidecar/interop/run-local.sh --only local
bash sidecar/interop/run-local.sh --tree /path/to/other/sidecar --out /scratch/out   # another tree (dry runs)
python3 sidecar/interop/expect.py                                          # self-check of the expectation model
python3 -m pytest -q sidecar/interop/tests                                 # harness tests (host, no docker)
```

Exit codes: 0 when every case that ran is PASS and every harness step completed (NOT RUN and SKIP do not
fail the run); 1 when a case FAILed; 3 when a harness step failed or stopped early, so the matrix is partial
(listed under "Harness errors" in the run's `summary.md`); 4 when a peer log still held session or key material
after redaction, in which case nothing is archived.

No session or key material leaves the run directory. `openssl s_server -www` prints the session's
`Resumption PSK`, `Session-ID` and its own command line (with the key paths). `lab.py` writes every peer log
through `secret_scan.redact`, and `run-local.sh` scans the run with `secret_scan.py` before copying it.
`sidecar/interop/tests` fails if any file under `results/` holds such material. The run contacts no host:
the lab container runs with `--network none`, and every peer container joins the lab's network namespace
(`--network container:<lab>`), so everything is on loopback (ICD I-14 C8). The harness starts its own
containers (`s2-interop-*-<pid>`) and removes only those.

## Images (building them is the only step that needs the network)

| image | what | build |
|---|---|---|
| `sidecar-test:s2-interop` | the reference test image (`sidecar-test:local`: Python 3.15.2, OpenSSL 3.5.10) + curl (links the same OpenSSL 3.5.10) | `docker build -t sidecar-test:s2-interop - < sidecar/interop/images/lab.Dockerfile` |
| `sidecar-test:s2-browsers` | `mcr.microsoft.com/playwright:v1.65.0-noble` + NSS `certutil` | `docker build -t sidecar-test:s2-browsers - < sidecar/interop/images/browsers.Dockerfile` |
| `openquantumsafe/curl`, `openquantumsafe/nginx` | OQS images, pinned by digest in `run-local.sh` | `docker pull` |

Override with `S2_LAB_IMAGE`, `S2_BROWSER_IMAGE`, `S2_OQS_CURL`, `S2_OQS_NGINX`.

## How it works

- `lab.py setup` (inside the lab) makes the fixture PKI (ICD I-12 `make_pki`, from the tree under test) and
  starts the echo app. It then starts **one sidecar process per variant**: `cnsa2` and `web-compatible`, each
  with `classical_fallback` off and on, plus a `cnsa2` mTLS listener with SPKI pins. Each variant has an
  inbound and an outbound listener.
- Each variant first gets a v1 config (ICD I-1). If `--check` refuses it, a `cnsa2` variant gets the
  equivalent v0 file (`profile = hybrid | pqc-only`), which v1 maps to `cnsa2-v0compat`. A `web-compatible`
  variant is then NOT RUN. So the same script runs on the v0 data plane today and on the merged S1 later.
  `state.json` records which config path ran.
- `expect.py` holds what each case **should** do. It is written from the ICD (I-2 table, F5, F8), not read
  from the sidecar's code. It models OpenSSL 3.5's group choice over preference tiers, and the identity slot
  the client's signature algorithms select. A case PASSes when what happened matches, including a refusal
  that the profile requires.
- Observations:
  - The sidecar's view comes from its own log: `tls_accepted` / `tls_connected` / `tls_handshake_failed` /
    `peer_rejected`, with group, kex, server_sigalg and error.
  - The peer's view comes from the peer:
    - `s_client -brief`: the negotiated group or `Peer Temp Key`, and the signature type.
    - curl `-v`: the `SSL connection using …` line.
    - `s_server -www`: shared groups, plus the sidecar's own offer as a client.
    - nginx `$ssl_curve`.
    - Chromium's NetLog: its ClientHello, decoded for groups, key shares and signature algorithms, and the
      `SSL_CONNECT` result.
  - Firefox headless exposes no handshake facts. Its case uses the sidecar's log and the echo app's request
    count.
- A connected case PASSes only if the peer's view agrees with the sidecar's wherever the peer reports it: the
  group, the signature type (`s_client`, Chromium), the certificate key (curl), the shared signature list
  (`s_server`), and the peer's chain verification (`s_client`, curl). OQS nginx and Firefox report no
  signature: for those the sidecar's `server_sigalg` is checked against the certificate the harness gave the
  peer (nginx) or the profile's expectation.

## Cases

| id prefix | peer | direction | offers |
|---|---|---|---|
| `local/openssl-s_client/<variant>/inbound/<g>` | OpenSSL 3.5.10 `s_client` | peer → sidecar | each single group in `expect.OFFERS`, and `default` |
| `local/curl/…` | curl 8.23 / OpenSSL 3.5.10 | peer → sidecar | same |
| `local/openssl-s_server/<variant>/outbound/<g>` | OpenSSL 3.5.10 `s_server` (cnsa2: ML-DSA-87 + P-384 certs; web: P-256 only, like a web server today) | sidecar → peer | the server speaks one group, or its `default` tiers |
| `local/openssl-s_client-mtls/cnsa2-mtls/…` | `s_client` with a pinned / unpinned ML-DSA-87 client cert | peer → sidecar | SecP384r1MLKEM1024, `default` |
| `cf-emul/openssl-s_client/<variant>/inbound/<g>` | Cloudflare-shaped probe: exactly one group of F8's list, classical sigalgs | peer → sidecar | X25519MLKEM768, x25519, P-256, P-384, P-521 |
| `cf-emul/ake-outcome/<variant>` | the group F8's order would settle on | — | — |
| `oqs/curl/<variant>/inbound/<g>` | OQS curl (OpenSSL 3.4.0 + oqsprovider 0.9.0) | peer → sidecar | the overlap with our groups, and the OQS `default`; every other OQS group is SKIP with the reason |
| `oqs/nginx/<variant>/outbound/<g>` | OQS nginx with an ML-DSA-87 cert made by the OQS OpenSSL | sidecar → peer | the overlap |
| `browser/{chromium,chromium-mldsa,firefox}/<variant>/inbound/default` | headless browsers, throwaway profile trusting the fixture CA | peer → sidecar | browser default |
| `browser/chromium/client-hello` | what Chromium offered, against what the ICD assumes of browsers | — | — |

Browser trust: NSS cannot import an ML-DSA certificate, so a profile can only trust the classical fixture
root. `chromium-mldsa` also allow-lists the ML-DSA fixture leaves' SPKIs. See ICR-1-S2 for why that matters.

## Not here (wave 2, each with a maintainer GO)

The live Cloudflare runs (outbound to a Cloudflare-fronted site; Cloudflare → throwaway origin; AOP with
ML-DSA; COTS) and the OQS public test server. `to_results.py` writes them as NOT RUN lines on every run. The
packet asks for Chrome stable and Firefox stable. This harness uses the Playwright builds (Chrome for Testing
158, Firefox 159), and every run writes NOT RUN lines `browser-stable/google-chrome` and
`browser-stable/mozilla-firefox` until a run has `browser-stable/*` cases of its own. Set `S2_BROWSER_IMAGE` to an image with the stable releases, with the same `certutil` and
paths, once one fits on the host (see `results/s2/README.md`).
