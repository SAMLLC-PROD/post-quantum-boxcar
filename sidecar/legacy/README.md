# Legacy matrix (S3): stock servers over PQC, unmodified

Five widely used servers, each run from its **stock image pinned by digest**, carried over a PQC
mTLS link by a sidecar pair, with a real workload and pqc-scan grades before and after. Results go to
the `--out` directory (not committed).

```sh
bash sidecar/legacy/run.sh all                 # or: postgres mysql redis http mqtt (any subset)
bash sidecar/legacy/run.sh redis --keep        # leave the stack up for inspection
LEGACY_CONF=v1 bash sidecar/legacy/run.sh all  # wave 2: the v1 config schema (needs S1 merged)
```

`run.sh` takes the image and project names from the one name constant (`lattice_sidecar/product.py`,
read through `sidecar/product-name.sh`). Plain `docker compose -f sidecar/legacy/<app>/compose.yml`
stops with "run via sidecar/legacy/run.sh". Each stack is torn down with `down -v` (its PKI volume and
database data go with it). No port is published to the host; only the local docker bridge is used.

## Shape (per app)

```
stock client ──plaintext 127.0.0.1:<port>──▶ outbound sidecar      (shares the client's netns)
      ══ TCP, TLS 1.3, SecP384r1MLKEM1024, ML-DSA-87 both ways, pinned both ways ══▶
inbound sidecar :9443 (shares the server's netns) ──plaintext 127.0.0.1:<port>──▶ stock server
```

The inbound sidecar also runs two **twin listeners** for the scanner (`conf/<v>/inbound.toml`):
`:9444` = the link's profile with no client certificate required, and `:9445` = the same with classical
fallback on (P-384 group, P-384/ECDSA-SHA384 cert slot). They are graded and never carry traffic.

## What each run checks

| step | what | gating |
|---|---|---|
| stack-up | the app answers through client → outbound → PQC → inbound → server | yes |
| server-first (mysql, mqtt) | `server_first.py` in the client's netns: MySQL's greeting arrives with **0 client bytes sent**; MQTT 3.1.1 and 5 CONNECT → CONNACK return code 0 | yes |
| workload | see the table below; counts are checked, not just exit codes | yes |
| held link | one client connection held for `WORKLOAD_SECONDS` (default 60) while the workload runs, one exchange per second; must keep one session id / one TCP connect and lose nothing | yes |
| link | the inbound sidecar's log: every handshake on listener 0 used `SecP384r1MLKEM1024`, none rejected or failed | yes |
| before-plain | `pqc-scan tls 127.0.0.1:<port>` from inside the server's netns, so no sidecar is in the path. Expected: exit 3, "TCP open but no TLS handshake succeeded". The scanner reports plaintext as not probed, not as a grade | yes |
| before-native-tls | the app's own TLS, where it has one (Postgres, Redis: a second stock server with TLS server flags; MySQL: TLS is on by default on :3306, so this is the before-plain scan). The scanner's verdict, as given | no (recorded) |
| starttls supplementary (postgres, mysql) | `openssl s_client -starttls <proto>` from the pqc-scan image, one group per try. **Not a pqc-scan grade** | no (recorded) |
| after: twin fallback off | `pqc-scan tls server:9444`. Expected exit 0 (CNSA 2.0) | yes |
| after: link | `pqc-scan tls server:9443`, the real mTLS listener. Must give the same exit code, worst grade and accepted groups as its twin | yes |
| after: twin fallback on | `pqc-scan tls server:9445`. Expected exit 1 (CNSA 1.0 interim) | yes |
| mqtt burst | unpaced 10000 × QoS 1 through the pair and directly in the broker's netns (no sidecar) | no (recorded) |

A results row says "CNSA 2.0" only if pqc-scan exited 0 on that row (`record.py` derives the grade from
the exit code alone and quotes the verdict lines from `report.txt`).

## The apps, images and every flag given to them

The server and client images are used as published: no build, no code change, no file mounted into the
app except the PKI for the native-TLS variants. Pinned in each `compose.yml`:

| app | image (digest) | server flags / env | client and workload (client flags) |
|---|---|---|---|
| postgres | `postgres:17-alpine@sha256:f9cf3e1f…d07d73` | env `POSTGRES_PASSWORD` (random per run, never written down) | `psql -h 127.0.0.1` with `PGSSLMODE=disable` (= `sslmode=disable`); `pgbench -i -s 1`, `pgbench -T 60 -c 4 -j 2`; held: one `psql` session, `SELECT pg_backend_pid()` each second |
| postgres native TLS | same image | `-c ssl=on -c ssl_cert_file=… -c ssl_key_file=…`; container `user: 70:10001` so the server can read the 0640 test key | — |
| mysql | `mysql:8.4@sha256:dda33f32…5b9fa46e5` | env `MYSQL_ROOT_PASSWORD` (random per run) | `mysql --ssl-mode=DISABLED --get-server-public-key` (caching_sha2 full auth without TLS needs the server's RSA key); load: 8 concurrent `mysql` sessions × 500 INSERT+SELECT, because **mysqlslap is not in the stock mysql:8.4 image** (the script uses it if the image has it); 10000-row insert; held: one session, `SELECT CONNECTION_ID()` each second |
| redis | `redis:7-alpine@sha256:7f7d30b7…287fbe` | none | `redis-cli -h 127.0.0.1`; `redis-benchmark -q -n 100000`; 1000 `RPUSH` + `LLEN`; held: one `SUBSCRIBE` connection, a `PUBLISH` each second |
| redis native TLS | same image | `--port 0 --tls-port 6380 --tls-cert-file … --tls-key-file … --tls-ca-cert-file … --tls-auth-clients no`; `user: 999:10001` | — |
| http | `traefik/whoami:v1.11@sha256:20068979…937ab` (v0's app) | `--port 8080` | `curlimages/curl:8.17.0@sha256:935d9100…b3ff40`: 200 separate `curl` requests; held: `curl --rate 1/s` with 60 URLs on one keep-alive connection |
| mqtt | `eclipse-mosquitto:2@sha256:fa12172a…e4` | none (the image's own config: `listener 1883`, `allow_anonymous true`) | `mosquitto_pub -q 1 -l` 10000 lines in 20 paced batches of 500; held: one `mosquitto_sub -q 1 -C 10000+60` for the whole run, plus a publish each second |

Why the MQTT publish is paced: stock mosquitto keeps at most `max_queued_messages` = 1000 QoS 1 messages
for a slow subscriber and drops the rest, **with or without the sidecar** (the burst observation measures
both). An unpaced burst would test the broker's queue, not the link. Pacing is done by the harness (it waits
for the subscriber to catch up), not by a broker or client option.

Test-only images that are not "the app": the sidecar image (built from `sidecar/Dockerfile`, tagged
`<IMAGE_NAME>:$LEGACY_TAG`, default `s3-legacy`), the certgen image (same Dockerfile, target `certgen`,
running `gen-pki.sh`), `pqc-scan:0.1.0` (a separate PQC readiness scanner image: not part of this repository and not yet published), and
the sidecar image again as `probe` (python for `server_first.py`).

## Files

| file | what |
|---|---|
| `run.sh` | the runner (bash) |
| `common.yml`, `<app>/compose.yml` | one stack per app |
| `conf/v0/{inbound,outbound}.toml` | wave 1: the v0 schema on v0 code. `pqc-only` ≈ cnsa2 fallback off, `hybrid` ≈ fallback on |
| `conf/v1/{inbound,outbound}.toml` | wave 2: the ICD I-1 schema (`config_version = 1`, `crypto_profile = "cnsa2"`, `classical_fallback`). Not run until S1 merges |
| `gen-pki.sh` | ephemeral PKI per stack; classical certs signed with SHA-384 so a grade comes from the profile, not a demo SHA-256 default |
| `server_first.py` | MySQL greeting / MQTT CONNACK through the outbound sidecar |
| `record.py` | scanner-output reader, link counter, I-13 results lines |

Environment: `LEGACY_CONF`, `LEGACY_TAG`, `LEGACY_SIDECAR_IMAGE`, `PQC_SCAN_IMAGE`, `WORKLOAD_SECONDS`,
`S3_STAGE`, `S3_EMULATED` (see the header of `run.sh`).
