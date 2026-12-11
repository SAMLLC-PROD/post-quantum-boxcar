"""S3 harness checks (from the second-family review fix round).

Run on the host (python3 + pytest, standard library otherwise; `docker compose config` for the
compose test, which talks to no daemon):

    python3 -m pytest -p no:cacheprovider sidecar/legacy/tests

These are S3's own tests (sidecar/legacy/ is S3's). They are not part of S0's suite.
"""
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
LEGACY = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(LEGACY))
RESULTS = os.path.join(REPO, "results", "s3")
# Recorded matrix evidence is not committed in this repository: the checks of it
# run only where a results tree exists (a local run of legacy/run.sh writes one).
needs_results = pytest.mark.skipif(not os.path.isfile(os.path.join(RESULTS, "results.jsonl")),
                                   reason="no recorded S3 results in this tree")
WAVE1_MQTT = os.path.join(RESULTS, "wave1", "raw", "mqtt")
APPS = ["postgres", "mysql", "redis", "http", "mqtt"]

sys.path.insert(0, LEGACY)
import record  # noqa: E402


# ------------------------------------------------------------ Medium 1: redis-benchmark predicate
def _bench_log(names, error=False):
    lines = []
    for n in names:
        lines.append(f"{n}: rps=1000.0 (overall: 1000.0) avg_msec=1.0 (overall: 1.0)\r")
        lines.append(f"{n}: 10000.00 requests per second, p50=1.0 msec\n")
    if error:
        lines.append("Error: Server closed the connection\n")
    return "".join(lines)


def test_redis_truncated_run_without_error_fails(tmp_path):
    # 10 of 21 tests and no error line: the wave-1 predicate (>= 10 lines, 0 errors) passed this.
    p = tmp_path / "b.log"
    p.write_text(_bench_log(record.REDIS_BENCH_TESTS[:10]))
    r = record.redis_bench(str(p))
    assert r["ok"] is False
    assert r["tests"] == 10 and len(r["missing"]) == 11


@needs_results
def test_redis_full_run_passes_and_recorded_failure_fails(tmp_path):
    p = tmp_path / "b.log"
    p.write_text(_bench_log(record.REDIS_BENCH_TESTS))
    assert record.redis_bench(str(p))["ok"] is True
    rec = record.redis_bench(os.path.join(RESULTS, "wave1", "raw", "redis", "redis-benchmark.log"))
    assert rec["ok"] is False and rec["tests"] == 3 and rec["errors"] == 1
    direct = record.redis_bench(os.path.join(RESULTS, "repro", "direct.log"))
    assert direct["ok"] is True and direct["tests"] == 21


# ------------------------------------------------------------ Major 1: MQTT subscriber lifetime
@needs_results
def test_mqtt_wave1_evidence_is_classified_as_subscriber_timeout():
    r = record.mqtt_sub(os.path.join(WAVE1_MQTT, "sub.out"), os.path.join(WAVE1_MQTT, "sub.err"), 10000)
    assert r["received"] == 7244 and r["distinct"] == 7244
    assert r["missing_ranges"] == [[2745, 3000], [7501, 10000]]
    assert r["subscriber_timed_out"] is True
    # a loss cannot be attributed to the link while the subscriber died of its own -W
    assert r["loss_attributable_to_link"] is False


def test_mqtt_subscriber_outlives_the_paced_phase():
    w = 60
    worst = record.mqtt_paced_worst_case(w)
    # 20 batches x up to 30 s wait each, plus the held ticks: the wave-1 -W (w + 300) did not cover it
    assert worst >= w + 20 * 30
    assert record.mqtt_sub_lifetime(w) > worst
    src = open(os.path.join(LEGACY, "run.sh")).read()
    assert "mqtt-sub-lifetime" in src, "run.sh must take mosquitto_sub -W from record.py"
    assert "-W $((W + 300))" not in src


def test_mqtt_burst_runs_after_the_held_subscriber_is_collected():
    src = open(os.path.join(LEGACY, "run.sh")).read()
    wl = src[src.index("workload() {"):src.index("mqtt_burst() {")]
    assert "mqtt_burst" not in wl, "the unpaced burst must not run while the gating subscriber is still held"


# ------------------------------------------------------------ Major 2: one sidecar image per stack
@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI not on PATH")
@pytest.mark.parametrize("app", APPS)
def test_only_one_service_builds_the_sidecar_image(app):
    env = dict(os.environ, LEGACY_PROJECT="t-" + app, LEGACY_TAG="t", LEGACY_CONF="v0",
               LEGACY_SIDECAR_IMAGE="t-sidecar:t", PRODUCT_NAME="t", CERTGEN_IMAGE_NAME="t-certgen",
               LEGACY_DB_PASSWORD="x")
    out = subprocess.run(["docker", "compose", "-f", os.path.join(LEGACY, app, "compose.yml"),
                          "--profile", "tools", "--profile", "native-tls", "config", "--format", "json"],
                         env=env, capture_output=True, text=True, check=True).stdout
    svcs = json.loads(out)["services"]
    builders = sorted(n for n, s in svcs.items() if s.get("image") == "t-sidecar:t" and s.get("build"))
    assert builders == ["sidecar-in"], f"services building the sidecar tag: {builders}"
    for n, s in svcs.items():
        if s.get("image") == "t-sidecar:t" and n != "sidecar-in":
            assert s.get("pull_policy") == "never", n


# ------------------------------------------------------------ the committed matrix results
def _matrix_rows():
    rows = [json.loads(l) for l in open(os.path.join(RESULTS, "results.jsonl")) if l.strip()]
    return [r for r in rows if not r["check"].startswith("conformance-")]


def _app(r):
    return r["evidence"].rstrip("/").split("/")[-1]


@needs_results
def test_matrix_rows_cover_every_app():
    assert sorted({_app(r) for r in _matrix_rows()}) == sorted(APPS)


@needs_results
def test_image_identity_per_row():
    # Major 2: image_digest = the inbound sidecar container's image (the graded listeners),
    # image_digest_out = the outbound container's; one build, so they must be the same id.
    for r in _matrix_rows():
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", r.get("image_digest") or ""), r["check"]
        assert r.get("image_digest_out") == r["image_digest"], r["check"]
    digests = {r["image_digest"] for r in _matrix_rows()}
    assert len(digests) == 1, f"one run, one sidecar build; got {sorted(digests)}"


@needs_results
def test_peer_version_is_the_apps_own_on_every_row():
    # Low 1: the stack-up row carried the previous app's version.
    by_app = {}
    for r in _matrix_rows():
        by_app.setdefault(_app(r), set()).add(r["peer_version"])
    for app, vs in by_app.items():
        assert len(vs) == 1 and "n/a" not in vs, (app, vs)


@needs_results
def test_native_tls_rows_do_not_reuse_another_scan():
    # Low 2: mysql-before-native-tls carried the before-plain scan object.
    for r in _matrix_rows():
        if r["check"].endswith("-before-native-tls") and r.get("scan") is not None:
            assert r["scan"]["label"] == "before-native-tls", r["check"]


# ------------------------------------------------------------ guard: no key material in results
KEY_RE = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE[ ]KEY-----|-----BEGIN SSL SESSION PARAMETERS-----"
                    rb"|Master-Key: *[0-9A-F]{32}|Session-ID: *[0-9A-F]{16}|TLS session ticket:"
                    rb"|PSK identity hint|(?i:(?:MYSQL_ROOT_PASSWORD|POSTGRES_PASSWORD|PGPASSWORD|MYSQL_PWD)=[^\s\"'$])")


def test_no_key_material_in_results():
    hits = []
    for d, _, fs in os.walk(RESULTS):
        for f in fs:
            p = os.path.join(d, f)
            data = open(p, "rb").read()
            for m in KEY_RE.finditer(data):
                hits.append(f"{os.path.relpath(p, REPO)}: {m.group(0)[:40]!r}")
    assert not hits, "\n".join(hits[:20])
