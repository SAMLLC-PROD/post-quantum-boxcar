# Performance harness (S4)

Measures what the sidecar costs, with and without it, and separates the cost of the
PQC algorithms from the cost of the proxy.
Everything runs on the local docker bridge. No host is contacted, no port is published.
Every `docker run` carries `--pull=never`: an image that is not already local stops the run
instead of contacting a registry.

```sh
bash sidecar/bench/run.sh <config> [options]       # one configuration, full measurement
bash sidecar/bench/smoke.sh [OUTDIR]               # ~30 s harness check (merge regression)
python3 sidecar/bench/lib/report.py compare OUT.md RUNDIR...   # table over several runs
```

Wrap runs on a shared host in `flock /tmp/boxcar-docker.lock ...` so other Docker work
does not run alongside the measurement.

## Configurations (`configs/*.conf`, sidecar configs in `configs/toml/`)

| config | what | isolates | runs on |
|---|---|---|---|
| A | bench client → app, plaintext, no sidecar | baseline | any tree |
| B | sidecar pair, client offers only `secp384r1` + `ecdsa_secp384r1_sha384`; server `cnsa2` + `classical_fallback` | proxy + classical TLS | S1 merged **and** ICR-1-S4 decided |
| C-ecdsa | pair, `web-compatible` (X25519MLKEM768), ECDSA P-256 identity | web-hybrid KEM cost | S1 merged |
| C-mldsa65 | pair, `web-compatible`, ML-DSA-65 identity | web-hybrid KEM + PQ signature cost | S1 merged |
| D | pair, `cnsa2` (SecP384r1MLKEM1024, ML-DSA-87) | CNSA cost | S1 merged |
| D0 | v0 pair, `pqc-only` both sides | v0 stand-in for D (dry runs) | v0 tree |
| Bh, Dh, Ch-ecdsa | v1 half pairs (wave 2): bench TLS client against a v1 server sidecar; Bh and Dh share one server config (`cnsa2` + fallback) | Dh − Bh = CNSA PQC cost with the proxy constant, without ICR-1-S4 | S1 merged |
| Bh0, Dh0 | half pair: the bench tool is the TLS client (no outbound sidecar) against the **same** v0 `hybrid` server sidecar, offering only classical (Bh0) or only SecP384r1MLKEM1024 + ML-DSA-87 (Dh0) | Dh0 − Bh0 = PQC cost with the proxy held constant, measurable before S1 | v0 tree |

C − B and D − B is the PQC cost; B − A is the proxy cost. A config this tree cannot read
(`--check` fails) is recorded as NOT RUNNABLE (`run.sh` exit 3) and nothing is measured.

Every pair config uses mutual TLS with SPKI pins on both sides (the site-to-site shape), with
client and server identities of the same family, so A–D differ only in the algorithms.

## Topology

```
[cli netns]  bench client --127.0.0.1:18080--> client sidecar ==TLS (bridge)==>
[app netns]  server sidecar :9443 --127.0.0.1:8080--> bench app      (:9444 -> whoami :8081)
A:           bench client --(bridge)--> app :8080                    (same single bridge hop)
half pair:   bench client ==TLS (bridge)==> server sidecar :9443
```

The sidecars share the netns of their app / client, like a Kubernetes sidecar. Containers,
the network and the working dir are named `<product>-s4bench-<run id>` (the product name
comes from `sidecar/product-name.sh`), carry the label `s4bench=<run id>`, and are removed
at exit. The run removes nothing it did not start.

**Sidecar image.** By default (`source` mode) the sidecar runs from this tree's `sidecar/`
inside the reference test image (`SIDECAR_TEST_IMAGE`, OpenSSL 3.5.10). For the published
numbers set `BENCH_SIDECAR_IMAGE` to the product image (S6's, wave 2): the sidecar then runs
from that image with the config at `/etc/lattice-sidecar/sidecar.toml`.

## What is measured (packet Do 1–5)

| measure | how | raw file |
|---|---|---|
| handshake time | `--n` (1000) sequential new connections after `--warmup` (50) discarded; client wall time from `connect()` start to the first app byte back (the app answers a 1-byte ping). The target name is resolved **once, before the clock** (A and the half pairs dial the name `sidecar`, the pairs dial `127.0.0.1`; no config times a lookup; `target_resolved` in the run JSON). Per run p50/p95/p99 (nearest rank); `--runs` (5) runs; median of runs + [min–max]. **The runs of one phase share one sidecar process** (restarted only between phases), so run 1 follows only the 50 warm-up handshakes and later runs follow earlier runs: the [min–max] spread includes this process warmth. Tickets are off on both sides, so it is not session resumption | `raw/hs-run<r>.txt` (µs per connection), `.json` |
| CPU per 1000 handshakes | utime+stime of each sidecar process (host `/proc/<pid>/stat`) across a handshake run ÷ handshakes incl. warm-up × 1000; the bench client's own CPU too | `raw/hs-run<r>.json` |
| bytes on the wire | `tcpdump` in the server sidecar's netns (port 9443), `--pcap-n` (10) handshakes; `lib/pcapsize.py` reassembles TCP, splits TLS records: ClientHello, ServerHello, encrypted server flight (EE + Certificate chain + CertificateVerify + Finished), encrypted client flight (client Certificate + CV + Finished under mTLS), totals per direction; key share sizes checked against RFC 10024 (ICD F1: 1216/1120, 1665/1665), FIPS 203 for pure ML-KEM, SEC1/RFC 7748 for classical. **Capture verdict** (`bytes.json` `check`): every connection complete, no hole in either direction (bytes after a hole are not used, never concatenated), every server share matched by a client share of the reference size. A failed verdict is a FAIL line and `run.sh` exits 4 | `raw/bytes.json`, `raw/hs.pcap` (kept if < 2 MB) |
| throughput | `--bulk-bytes` (1 GiB) download and upload on one connection after its handshake; MB/s = 10^6 bytes/s | `raw/bulk-<dir>-run<r>.json` |
| request rate | HTTP/1.1 keep-alive GETs to whoami through the pair at total concurrency 10 and 100, `--http-secs` (10) per run, split over `--http-procs` (8) client processes. The client's CPU use is recorded and a rate is flagged **client-bound** if a client process used ≥ 90 % of a core | `raw/http-c<C>-run<r>.json` |
| memory | RSS (`VmRSS`) of each sidecar: idle after startup, then with 100 and 1000 idle links held (each pinged once before and after), measured first on fresh processes. The held-link sample is bracketed by host timestamps and must fall between the hold client's `t_ready` and `t_release` (else FAIL; a hold that never signals ready stops the run); and the peak during each bulk run (sampled every 0.1 s from the host). The sidecars are restarted before the handshake, bulk and HTTP phases, so no phase carries heap from another | `raw/mem-*.json`, `raw/bulk-*.samples` |
| environment | CPU model, cores, RAM, kernel, governor, load average at start and end, docker version, image ids, OpenSSL and Python of the images, git revision and dirty flag; `arch` (amd64 / arm64) and `emulated`, **detected**: true when the host arch differs from any measured image's arch or a container's own `uname -m`, null when one of those is unknown | `raw/env.json` |
| negotiated | every sidecar log's first `tls_accepted` / `tls_connected`: group, server sigalg, client sigalg and cipher must equal the config's `EXPECT_GROUP`, `EXPECT_SERVER_SIGALG`, `EXPECT_CLIENT_SIGALG`, `EXPECT_CIPHER` (all configs: `TLS_AES_256_GCM_SHA384`, so C differs from B only in group and identity). A mismatch or a missing server log FAILs every line of the run (`run.sh` exit 4); event counts and any warn/error lines | `raw/sidecar-*-log.json`, `summary.json` `negotiated_check` |

`lib/report.py run` derives `summary.json`, `summary.md` and I-13 `results.jsonl` lines from
`raw/` only; each value names its raw files. It is the one gate: `result` is PASS only when
the negotiated, capture and hold-window checks pass; FAIL lines make `report.py run` (and so
`run.sh`) exit 4 after every file is written. An emulated or unproven-native run
(`emulated` not `false`) is `NOT MEASURED (emulated)`: every line is NOT RUN with no value,
and `compare` leaves its row blank.

## Limits of the method (stated with the numbers)

- The v0/v1 data plane is a Python asyncio proxy copying 64 KiB chunks (`proxy.py` CHUNK).
  Throughput and request rate measure that, not ML-KEM. That is why B is always reported next
  to C and D.
- The bench client is Python too. Handshake times include its TLS work in half-pair configs
  and its socket overhead in all configs (the same in A–D). Request rates carry the
  client-bound flag.
- No QEMU numbers. An ARM64 column comes only from native ARM64 hardware (a maintainer's
  native builder), or it says NOT MEASURED. This is enforced: `report.py` publishes nothing from a run
  whose `emulated` is not `false`.
- The five handshake runs of a configuration share one sidecar process (see above); process
  warmth is in the spread, and is the same for every configuration.
- The pcap handshake boundary relies on the bench's 1-byte ping records (see
  `lib/pcapsize.py`); it is exact for this bench, not a general TLS parser.
- CPU per handshake comes from 10 ms clock ticks; at 1000 handshakes per run that is a
  resolution of 0.01 s per 1000.
