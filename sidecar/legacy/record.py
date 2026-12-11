"""Host-side helpers for sidecar/legacy/run.sh (python3 standard library only).

  record.py scan OUTDIR LABEL LISTENER EXPECT_EXIT EXPECT_TEXT
      Read a pqc-scan --out directory (inventory.json + report.txt) and print one JSON
      object: the listener scanned, the scanner's exit code, its verdict lines quoted
      verbatim from report.txt, and whether the exit code (and, if given, the text)
      matched the expectation.  A grade is only ever the scanner's own: "CNSA 2.0"
      appears in a row only when pqc-scan exited 0 on that row.
  record.py links LOGFILE
      Count the inbound sidecar's link-listener (index 0) handshakes in its JSON log:
      accepted, group, peer rejections and handshake failures.
  record.py redis-bench LOGFILE
      Grade a `redis-benchmark -q` log: every test of the pinned image's default list must
      report "requests per second", and no error line may appear.
  record.py mqtt-sub SUB_OUT SUB_ERR PUBLISHED
      Received / distinct bulk messages, the missing ranges, and whether the subscriber
      died of its own -W (then a gap is NOT attributable to the link).
  record.py mqtt-sub-lifetime WORKLOAD_SECONDS
      The mosquitto_sub -W for the gating MQTT subscriber: longer than the paced phase's
      worst case, so the harness cannot manufacture a loss.
  record.py row CHECK RESULT [key=value | key:=json ...]
      Print one I-13 results line (ICD I-13) with the run context
      taken from the environment (S3_* variables set by run.sh).
"""
import json
import os
import sys


def scan(outdir, label, listener, expect_exit, expect_text):
    inv_p, rep_p = os.path.join(outdir, "inventory.json"), os.path.join(outdir, "report.txt")
    if not os.path.exists(inv_p):
        print(json.dumps({"label": label, "listener": listener, "ok": False, "error": "no inventory.json"}))
        return
    inv = json.load(open(inv_p))
    rep = open(rep_p).read().splitlines() if os.path.exists(rep_p) else []
    verdict = [l.strip() for l in rep if l.startswith("Overall:") or l.startswith("== ")]
    # the line after each "== TLS target" header is the per-target summary or error
    for i, l in enumerate(rep):
        if l.startswith("== ") and i + 1 < len(rep) and rep[i + 1].startswith("   "):
            verdict.append(rep[i + 1].strip())
    t = inv["targets"][0] if inv.get("targets") else {}
    code = inv.get("exit_code")
    text_ok = (not expect_text) or any(expect_text in (x or "") for x in [t.get("error", "")] + verdict)
    out = {"label": label, "listener": listener, "scanner_exit": code, "expected_exit": int(expect_exit),
           "ok": code == int(expect_exit) and text_ok, "verdict_lines": verdict,
           "worst_grade": t.get("worst_grade"), "error": t.get("error") or None,
           "groups_accepted": (t.get("summary") or {}).get("groups_accepted"),
           "pqc_status": (t.get("summary") or {}).get("pqc_status"),
           "grade_counts": inv.get("grade_counts"),
           # a grade is stated only from the scanner's exit code, never inferred
           "grade": {0: "CNSA 2.0", 1: "CNSA 1.0 (interim)", 2: "not approved"}.get(code, "not probed")}
    print(json.dumps(out))


def links(logfile):
    acc, groups, rej, hsf = 0, {}, 0, 0
    for line in open(logfile, errors="replace"):
        i = line.find("{")
        if i < 0:
            continue
        try:
            r = json.loads(line[i:])
        except ValueError:
            continue
        if r.get("listener") != 0:
            continue
        ev = r.get("event")
        if ev == "tls_accepted":
            acc += 1
            groups[r.get("group")] = groups.get(r.get("group"), 0) + 1
        elif ev == "peer_rejected":
            rej += 1
        elif ev == "tls_handshake_failed":
            hsf += 1
    print(json.dumps({"link_accepted": acc, "link_groups": groups, "link_peer_rejected": rej,
                      "link_handshake_failed": hsf}))


# redis-benchmark's default test list in the pinned redis:7-alpine image (21 summaries; the
# LPUSH before the LRANGE tests reports its own line). Wave-1 direct control: repro/direct.log.
REDIS_BENCH_TESTS = ["PING_INLINE", "PING_MBULK", "SET", "GET", "INCR", "LPUSH", "RPUSH", "LPOP", "RPOP",
                     "SADD", "HSET", "SPOP", "ZADD", "ZPOPMIN", "LPUSH (needed to benchmark LRANGE)",
                     "LRANGE_100 (first 100 elements)", "LRANGE_300 (first 300 elements)",
                     "LRANGE_500 (first 500 elements)", "LRANGE_600 (first 600 elements)",
                     "MSET (10 keys)", "XADD"]


def redis_bench(logfile):
    text = open(logfile, errors="replace").read().replace("\r", "\n")
    seen = [l.split(": ", 1)[0] for l in text.splitlines() if "requests per second" in l]
    errors = sum(1 for l in text.splitlines() if l.startswith("Error") or "ERR " in l)
    missing = [t for t in REDIS_BENCH_TESTS if t not in seen]
    return {"tests": len(seen), "expected_tests": len(REDIS_BENCH_TESTS), "missing": missing,
            "errors": errors, "ok": not missing and errors == 0 and len(seen) == len(REDIS_BENCH_TESTS)}


# Paced MQTT publish (run.sh workload mqtt): MQTT_BATCHES of 500, after each the harness waits
# up to MQTT_BATCH_WAIT_S for the subscriber to catch up. The held ticks run alongside.
MQTT_BATCHES, MQTT_BATCH_WAIT_S = 20, 30


def mqtt_paced_worst_case(w):
    return int(w) + MQTT_BATCHES * MQTT_BATCH_WAIT_S


def mqtt_sub_lifetime(w):
    # worst case + the publish time itself + slack; run.sh also kills a subscriber it no longer needs
    return mqtt_paced_worst_case(w) + 300


def _ranges(nums):
    out = []
    for n in nums:
        if out and n == out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return out


def mqtt_sub(sub_out, sub_err, published):
    published = int(published)
    got = []
    for l in open(sub_out, errors="replace"):
        if l.startswith("s3/bulk "):
            try:
                got.append(int(l.split(" ", 1)[1]))
            except ValueError:
                pass
    distinct = set(got)
    missing = [n for n in range(1, published + 1) if n not in distinct]
    err = open(sub_err, errors="replace").read() if os.path.exists(sub_err) else ""
    timed_out = "Timed out" in err
    return {"received": len(got), "distinct": len(distinct), "missing": len(missing),
            "missing_ranges": _ranges(missing), "subscriber_timed_out": timed_out,
            # a gap only counts against the link if the subscriber was alive for the whole phase
            "loss_attributable_to_link": bool(missing) and not timed_out}


def row(check, result, kv):
    e = os.environ
    r = {"section": "s3", "check": check, "date": e.get("S3_DATE"), "arch": e.get("S3_ARCH", "amd64"),
         "emulated": e.get("S3_EMULATED", "false") == "true", "sidecar": e.get("S3_SIDECAR_REV"),
         "image_digest": e.get("S3_SIDECAR_IMAGE_ID"), "image_digest_out": e.get("S3_SIDECAR_IMAGE_ID_OUT"),
         "openssl": e.get("S3_SIDECAR_OPENSSL"), "openssl_out": e.get("S3_SIDECAR_OPENSSL_OUT"),
         "peer": e.get("S3_PEER"), "peer_version": e.get("S3_PEER_VERSION", "n/a"), "result": result,
         "negotiated": None, "evidence": e.get("S3_EVIDENCE"), "external_host": False, "ron_go": None,
         "stage": e.get("S3_STAGE"), "config": e.get("S3_CONF")}
    for a in kv:
        if ":=" in a:
            k, v = a.split(":=", 1)
            r[k] = json.loads(v)
        else:
            k, v = a.split("=", 1)
            r[k] = v
    print(json.dumps(r, separators=(",", ":")))


if __name__ == "__main__":
    cmd, args = sys.argv[1], sys.argv[2:]
    {"scan": lambda: scan(*args), "links": lambda: links(*args),
     "redis-bench": lambda: print(json.dumps(redis_bench(*args))),
     "mqtt-sub": lambda: print(json.dumps(mqtt_sub(*args))),
     "mqtt-sub-lifetime": lambda: print(mqtt_sub_lifetime(*args)),
     "row": lambda: row(args[0], args[1], args[2:])}[cmd]()
