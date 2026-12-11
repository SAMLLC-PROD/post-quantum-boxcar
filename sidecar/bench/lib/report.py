"""S4 report: derive every number from a run's raw/ files. Stdlib only.

    python3 report.py run RUNDIR                 -> RUNDIR/summary.json, summary.md, results.jsonl
    python3 report.py compare OUT.md RUNDIR...   -> one comparison table over several runs
                                                    (A-D deltas when those configs are present)

Statistics (fixed here so every number is computed the same way):
  percentiles   nearest rank over one run's samples: p(q) = sorted[ceil(q*n) - 1]
  across runs   the median of the per-run values, and the spread = [min, max] of them
  CPU / 1000 hs (utime+stime of the sidecar process across one handshake run)
                / (handshakes in that run incl. warm-up) * 1000
Every value in summary.json carries "evidence": the raw file(s) it came from.

Gates (results.jsonl `result`; `run` exits 4 when any check FAILs, after writing every file):
  emulated      hardware.emulated true or unknown -> the run is NOT MEASURED: every line NOT RUN,
                no value (packet Do 5: no QEMU number is ever published)
  negotiated    group, server_sigalg, client_sigalg and cipher in every sidecar log must equal the
                config's EXPECT_* (env.json "expect"); a mismatch or a missing log FAILs every line
  bytes         the capture's verdict (pcapsize.py: complete, no holes, key shares match the
                reference sizes, client share present) gates bytes-handshake and key-share-check
  rss           each held-link RSS sample must fall inside the hold (ready file seen, sample taken
                after t_ready and finished before t_release); else FAIL, UNVERIFIED if not recorded
"""
from __future__ import annotations

import glob
import json
import math
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from envinfo import norm_arch  # noqa: E402
from pcapsize import verdict as bytes_verdict  # noqa: E402

MIB = 1 << 20
NEG_FIELDS = ("group", "server_sigalg", "client_sigalg", "cipher")


def pct(v: list, q: float) -> float:
    s = sorted(v)
    return s[max(0, math.ceil(q * len(s)) - 1)]


def agg(vals: list, digits: int = 1) -> dict:
    vals = [x for x in vals if x is not None]
    if not vals:
        return {"median": None, "min": None, "max": None, "runs": 0}
    r = lambda x: round(x, digits)  # noqa: E731
    return {"median": r(statistics.median(vals)), "min": r(min(vals)), "max": r(max(vals)), "runs": len(vals)}


def jl(p: str):
    return json.load(open(p))


def rel(rundir: str, files) -> list:
    return [os.path.relpath(f, rundir) for f in (files if isinstance(files, list) else [files])]


def cpu_delta(before: dict, after: dict) -> dict:
    return {pid: round(after[pid]["cpu_s"] - before[pid]["cpu_s"], 3) for pid in before if pid in after}


def role_of(pids: dict) -> dict:
    return {v: k for k, v in pids.items() if v}


def run(rundir: str) -> dict:
    raw = os.path.join(rundir, "raw")
    env = jl(os.path.join(raw, "env.json"))
    s = {"config": env["config"], "desc": env["desc"], "label": env.get("label"), "date_utc": env["date_utc"],
         "mode": env["mode"], "git_rev": env["git_rev"], "git_dirty": env["git_dirty"], "params": env["params"],
         "hardware": {k: env["hardware"][k] for k in ("cpu_model", "cpus", "mem_total_kib", "kernel", "arch",
                                                      "emulated", "governor")},
         "images": env["images"], "loadavg_start": env.get("loadavg_start"), "loadavg_end": env.get("loadavg_end"),
         "evidence_env": "raw/env.json"}
    s["hardware"]["arch"] = norm_arch(s["hardware"]["arch"])
    nr = os.path.join(raw, "not-runnable.json")
    if os.path.exists(nr):
        s["result"] = "NOT RUNNABLE"
        s["not_runnable"] = jl(nr)
        s["not_runnable"]["evidence"] = rel(rundir, sorted(glob.glob(os.path.join(raw, "check-*.txt"))))
        return _write(rundir, s)
    s["result"] = "MEASURED" if s["hardware"]["emulated"] is False else "NOT MEASURED (emulated)"
    roles = {}
    pj = os.path.join(raw, "pids.jsonl")
    if os.path.exists(pj):  # the sidecars restart per phase: every pid maps to its role
        for line in open(pj):
            roles.update(role_of({k: v for k, v in json.loads(line).items() if k != "phase"}))

    # handshakes
    hs_files = sorted(glob.glob(os.path.join(raw, "hs-run*.txt")), key=lambda f: int(os.path.basename(f)[6:-4]))
    if hs_files:
        per = []
        cpu = {r: [] for r in roles.values()}
        client_cpu = []
        for f in hs_files:
            v = [float(x) for x in open(f) if x.strip()]
            meta = jl(f[:-4] + ".json")
            c = meta["client"]
            per.append({"n": len(v), "p50": pct(v, .5), "p95": pct(v, .95), "p99": pct(v, .99),
                        "mean": statistics.fmean(v), "failures": c["failures"]})
            total = c["n"] + c["warmup"] + c["failures"]
            for pid, d in cpu_delta(meta["sidecar_before"], meta["sidecar_after"]).items():
                cpu[roles[pid]].append(d / total * 1000)
            client_cpu.append(c["client_cpu_s"] / total * 1000)
        s["handshake_us"] = {k: agg([p[k] for p in per]) for k in ("p50", "p95", "p99", "mean")}
        s["handshake_us"]["per_run"] = per
        s["handshake_us"]["evidence"] = rel(rundir, hs_files)
        s["handshake_us"]["negotiated_client_side"] = jl(hs_files[0][:-4] + ".json")["client"].get("negotiated")
        s["cpu_s_per_1000_handshakes"] = {r: agg(v, 3) for r, v in cpu.items()}
        s["cpu_s_per_1000_handshakes"]["bench_client"] = agg(client_cpu, 3)
        s["cpu_s_per_1000_handshakes"]["evidence"] = rel(rundir, [f[:-4] + ".json" for f in hs_files])

    # bytes
    bj = os.path.join(raw, "bytes.json")
    if os.path.exists(bj):
        b = jl(bj)
        s["bytes"] = {k: v for k, v in b.items() if k != "per_connection"}
        s["bytes"]["check"] = bytes_verdict(b)  # recomputed: a bytes.json from an older pcapsize has none
        s["bytes"]["evidence"] = rel(rundir, [bj] + ([os.path.join(raw, "hs.pcap")]
                                                      if os.path.exists(os.path.join(raw, "hs.pcap")) else []))

    # bulk
    for d in ("down", "up"):
        fs = sorted(glob.glob(os.path.join(raw, f"bulk-{d}-run*.json")))
        if not fs:
            continue
        rows = [jl(f) for f in fs]
        out = {"MBps": agg([r["client"]["MBps"] for r in rows]), "bytes": rows[0]["client"]["bytes"],
               "evidence": rel(rundir, fs)}
        peak, cpug = {}, {}
        for r in rows:  # pids differ per phase (sidecars restart): use the ones in this run's record
            gib = r["client"]["bytes"] / (1 << 30)
            for pid, dcpu in cpu_delta(r["sidecar_before"], r["sidecar_after"]).items():
                cpug.setdefault(roles[pid], []).append(dcpu / gib)
                peak.setdefault(roles[pid], []).append(r["peak"]["peak_rss_kib"].get(pid, 0) / 1024)
        for role in sorted(peak):
            out[f"peak_rss_mib_{role}"] = agg(peak[role])
            out[f"cpu_s_per_gib_{role}"] = agg(cpug[role], 3)
        s[f"bulk_{d}"] = out

    # http
    for f0 in sorted(glob.glob(os.path.join(raw, "http-c*-run1.json"))):
        c = os.path.basename(f0).split("-")[1]
        fs = sorted(glob.glob(os.path.join(raw, f"http-{c}-run*.json")))
        rows = [jl(f) for f in fs]
        util = agg([r["client"]["client_cpu_util"] for r in rows], 3)
        s[f"http_{c}"] = {"rps": agg([r["client"]["rps"] for r in rows]), "client_cpu_util": util,
                          "client_bound": (util["median"] or 0) >= 0.9, "evidence": rel(rundir, fs)}

    # memory
    mi = os.path.join(raw, "mem-idle.json")
    if os.path.exists(mi) and roles:
        m = jl(mi)
        s["rss_mib"] = {"idle": {roles[p]: round(v["rss_kib"] / 1024, 1) for p, v in m.items()},
                        "note": "fresh sidecar processes; idle then 100 then 1000 links held, before any other phase",
                        "evidence": ["raw/mem-idle.json"]}
        for f in sorted(glob.glob(os.path.join(raw, "mem-hold*.json"))):
            h = jl(f)
            s["rss_mib"][f"hold_{h['n']}"] = {roles[p]: round(v["rss_kib"] / 1024, 1) for p, v in h["sidecar"].items()}
            s["rss_mib"][f"hold_{h['n']}"]["alive_after_hold"] = h["client"]["alive_after_hold"]
            s["rss_mib"][f"hold_{h['n']}"]["sample_inside_hold"] = hold_window(h)
            s["rss_mib"]["evidence"].append(rel(rundir, f)[0])

    # negotiated (server sidecar log) + log health
    for role in ("server", "client"):
        p = os.path.join(raw, f"sidecar-{role}-log.json")
        if os.path.exists(p):
            L = jl(p)
            s.setdefault("sidecar_logs", {})[role] = {"negotiated": L["negotiated"], "events": L["events"],
                                                      "warn_error_lines": len(L["warn_error_lines"]),
                                                      "evidence": rel(rundir, p)}
    if "expect" in env:
        s["negotiated_check"] = negotiated_check(env["expect"], s.get("sidecar_logs", {}))
    elif os.path.exists(nc := os.path.join(raw, "negotiated-check.json")):  # runs before the fix round
        s["negotiated_check"] = jl(nc)
    s["checks_failed"] = failed(s)
    return _write(rundir, s)


def hold_window(h: dict) -> bool | None:
    """True when the RSS sample was taken while all n links were held; None when not recorded."""
    c = h.get("client", {})
    if "ready_seen" not in h or "t_ready" not in c:
        return None
    return bool(h["ready_seen"] and c["t_ready"] <= h["sample_t0"] and h["sample_t1"] <= c["t_release"]
                and c.get("alive_after_hold") == h["n"])


def negotiated_check(expect: dict, logs: dict) -> dict:
    want = {k: v for k, v in expect.items() if k in NEG_FIELDS and v}
    out = {"expected": want, "seen": {}, "mismatch": {}, "ok": True}
    if not want:
        return out
    if "server" not in logs:
        out.update(ok=False, mismatch={"server_log": "missing"})
        return out
    for role, v in logs.items():
        got = v.get("negotiated") or {}
        out["seen"][role] = {k: got.get(k) for k in want}
        for k, w in want.items():
            if got.get(k) != w:
                out["mismatch"].setdefault(k, {})[role] = got.get(k)
    out["ok"] = not out["mismatch"]
    return out


def failed(s: dict) -> list:
    """Every check of the run that FAILs (empty = none)."""
    out = []
    if s.get("result") == "NOT RUNNABLE":
        return out
    if not s.get("negotiated_check", {"ok": True}).get("ok"):
        out.append("negotiated")
    if "bytes" in s and not s["bytes"]["check"]["ok"]:
        out.append("bytes")
    for k, v in s.get("rss_mib", {}).items():
        if k.startswith("hold_") and v.get("sample_inside_hold") is False:
            out.append(f"rss {k}")
    return out


def _write(rundir: str, s: dict) -> dict:
    json.dump(s, open(os.path.join(rundir, "summary.json"), "w"), indent=1)
    open(os.path.join(rundir, "summary.md"), "w").write(md(s))
    lines = jsonl(s, rundir)
    with open(os.path.join(rundir, "results.jsonl"), "w") as f:
        f.write("".join(json.dumps(x, separators=(",", ":")) + "\n" for x in lines))
    return s


def _base(s: dict, check: str, rundir: str) -> dict:
    img = s["images"]["sidecar"]
    return {"section": "s4", "check": f"{s['config']}-{check}", "date": s["date_utc"][:10],
            "arch": norm_arch(s["hardware"]["arch"]), "emulated": s["hardware"]["emulated"],
            "sidecar": s["git_rev"][:7] + ("+dirty" if s["git_dirty"] else ""), "image_digest": img["id"],
            "openssl": img.get("openssl"), "peer": "bench (local docker bridge)", "peer_version": "n/a",
            "external_host": False, "ron_go": None, "label": s.get("label"), "hardware": s["hardware"]["cpu_model"],
            "run_dir": os.path.relpath(rundir, _results_root(rundir))}


def _results_root(rundir: str) -> str:
    p = os.path.abspath(rundir)
    while os.path.basename(p) not in ("s4", "/") and p != "/":
        p = os.path.dirname(p)
    return p if os.path.basename(p) == "s4" else os.path.dirname(os.path.abspath(rundir))


def jsonl(s: dict, rundir: str) -> list:
    out = []
    if s["result"] == "NOT RUNNABLE":
        x = _base(s, "run", rundir)
        x.update(result="NOT RUN", negotiated=None, evidence=s["not_runnable"]["evidence"],
                 detail=f"--check exit {s['not_runnable']['check_exit']} on the {s['not_runnable']['role']} config")
        return [x]
    neg = (s.get("sidecar_logs", {}).get("server") or {}).get("negotiated") or s.get("handshake_us", {}).get(
        "negotiated_client_side")
    emu = s["hardware"]["emulated"] is not False
    neg_ok = s.get("negotiated_check", {"ok": True}).get("ok")
    bytes_ok = s.get("bytes", {}).get("check", {}).get("ok")

    def add(check, val, unit, ev, ok=True):
        x = _base(s, check, rundir)
        if emu:  # packet Do 5: never published, whatever was measured
            x.update(result="NOT RUN", negotiated=neg, value=None, unit=unit, evidence=ev,
                     detail="emulated or unproven-native run (hardware.emulated "
                            f"{s['hardware']['emulated']}): not a measurement")
        else:
            res = "FAIL" if (not neg_ok or ok is False) else "UNVERIFIED" if ok is None else "PASS"
            x.update(result=res, negotiated=neg, value=val, unit=unit, evidence=ev)
            if not neg_ok:
                x["detail"] = f"negotiated parameters differ from the config: {s['negotiated_check']['mismatch']}"
            elif ok is not True:
                x["detail"] = f"check {'failed' if ok is False else 'not recorded'}"
        out.append(x)
    if "handshake_us" in s:
        for k in ("p50", "p95", "p99"):
            add(f"handshake-{k}", s["handshake_us"][k], "us", s["handshake_us"]["evidence"])
        for r, v in s["cpu_s_per_1000_handshakes"].items():
            if r != "evidence":
                add(f"cpu-per-1000-hs-{r}", v, "cpu_s", s["cpu_s_per_1000_handshakes"]["evidence"])
    if "bytes" in s:
        b = s["bytes"]
        add("bytes-handshake", {k: b[k]["median"] for k in ("c2s_handshake", "s2c_handshake", "client_hello",
                                                            "server_hello", "c2s_encrypted", "s2c_encrypted")},
            "bytes (median over captured connections)", b["evidence"], bytes_ok)
        add("key-share-check", b.get("key_share_check"), "bytes", b["evidence"], bytes_ok)
    for d in ("down", "up"):
        if f"bulk_{d}" in s:
            add(f"bulk-{d}", s[f"bulk_{d}"]["MBps"], "MB/s", s[f"bulk_{d}"]["evidence"])
    for k in sorted(x for x in s if x.startswith("http_c")):
        add(k.replace("_", "-"), {**s[k]["rps"], "client_bound": s[k]["client_bound"]}, "req/s", s[k]["evidence"])
    if "rss_mib" in s:
        win = [v.get("sample_inside_hold") for k, v in s["rss_mib"].items() if k.startswith("hold_")]
        ok = False if False in win else None if None in win else True
        add("rss", {k: v for k, v in s["rss_mib"].items() if k not in ("evidence", "note")}, "MiB",
            s["rss_mib"]["evidence"], ok)
    return out


def f_agg(a: dict | None, unit: str = "") -> str:
    if not a or a.get("median") is None:
        return "n/a"
    return f"{a['median']}{unit} [{a['min']}–{a['max']}] (runs {a['runs']})"


def md(s: dict) -> str:
    L = [f"# S4 run: {s['config']}", "", f"{s['desc']}", ""]
    if s["result"].startswith("NOT MEASURED"):
        L += [f"**{s['result']}**: hardware.emulated is {s['hardware']['emulated']}. No number from this run "
              "is published or compared (packet Do 5); results.jsonl lines are NOT RUN.", ""]
    if s.get("label"):
        L += [f"**Label:** {s['label']}", ""]
    h = s["hardware"]
    L += [f"- date (UTC) {s['date_utc']}, git `{s['git_rev'][:10]}`{' (dirty)' if s['git_dirty'] else ''}, "
          f"mode `{s['mode']}`",
          f"- hardware: {h['cpu_model']}, {h['cpus']} logical CPUs, {h['mem_total_kib'] // 1024} MiB RAM, kernel "
          f"{h['kernel']}, {h['arch']}, emulated: {h['emulated']}, governor {h['governor']}",
          f"- sidecar image `{s['images']['sidecar']['ref']}` id `{s['images']['sidecar']['id'][:19]}…`, "
          f"{s['images']['sidecar'].get('openssl')}, Python {s['images']['sidecar'].get('python')}",
          f"- load average start {s.get('loadavg_start')} end {s.get('loadavg_end')}",
          f"- parameters: {json.dumps(s['params'])}", ""]
    if s["result"] == "NOT RUNNABLE":
        n = s["not_runnable"]
        L += [f"**NOT RUNNABLE on this tree**: the {n['role']} sidecar config fails `--check` "
              f"(exit {n['check_exit']}). Evidence: {', '.join(n['evidence'])}.", ""]
        return "\n".join(L)
    L += ["Values: median of runs [min–max of runs] (run count). Every value traces to the files listed.", "",
          "| measure | value | evidence |", "|---|---|---|"]
    if "handshake_us" in s:
        hs = s["handshake_us"]
        for k in ("p50", "p95", "p99"):
            L.append(f"| handshake {k} (µs, wall to first app byte) | {f_agg(hs[k])} | `raw/hs-run*.txt` |")
        for r, v in s["cpu_s_per_1000_handshakes"].items():
            if r != "evidence":
                L.append(f"| CPU s / 1000 handshakes, {r} | {f_agg(v)} | `raw/hs-run*.json` |")
    if "bytes" in s:
        b = s["bytes"]
        for k in ("client_hello", "server_hello", "c2s_encrypted", "s2c_encrypted", "c2s_handshake", "s2c_handshake",
                  "wire_c2s", "wire_s2c"):
            if k in b:
                L.append(f"| bytes {k} (median of {b['connections']} conns, [min–max]) | {b[k]['median']} "
                         f"[{b[k]['min']}–{b[k]['max']}] | `raw/bytes.json` |")
        for c in b.get("key_share_check", []):
            L.append(f"| key share {c.get('group')} client/server | {c.get('client')}/{c.get('server')} "
                     f"(expected {c.get('expected')}, {c.get('source', '')}): {'OK' if c.get('ok') else 'MISMATCH'} "
                     f"| `raw/bytes.json` |")
    for d in ("down", "up"):
        if f"bulk_{d}" in s:
            bd = s[f"bulk_{d}"]
            L.append(f"| bulk {d} {bd['bytes'] // MIB} MiB, MB/s | {f_agg(bd['MBps'])} | `raw/bulk-{d}-run*.json` |")
            for k, v in bd.items():
                if k.startswith(("peak_rss", "cpu_s_per_gib")):
                    L.append(f"| bulk {d}: {k} | {f_agg(v)} | `raw/bulk-{d}-run*.json`, `.samples` |")
    for k in sorted(x for x in s if x.startswith("http_c")):
        L.append(f"| HTTP req/s via whoami, concurrency {k[6:]} | {f_agg(s[k]['rps'])}"
                 f"{' **client-bound**' if s[k]['client_bound'] else ''} | `raw/http-{k[5:]}-run*.json` |")
        L.append(f"| HTTP bench client CPU utilisation, c={k[6:]} | {f_agg(s[k]['client_cpu_util'])} | same |")
    if "rss_mib" in s:
        for k, v in s["rss_mib"].items():
            if k not in ("evidence", "note"):
                L.append(f"| RSS MiB {k} | {json.dumps(v)} | `raw/mem-*.json` |")
    for role, v in s.get("sidecar_logs", {}).items():
        L.append(f"| {role} sidecar negotiated | {json.dumps(v['negotiated'])} | `{v['evidence'][0]}` |")
        L.append(f"| {role} sidecar warn/error log lines | {v['warn_error_lines']} | same |")
    if "negotiated_check" in s:
        L.append(f"| expected negotiated parameters check | {json.dumps(s['negotiated_check'])} | "
                 f"`raw/env.json` expect + `raw/sidecar-*-log.json` |")
    if "bytes" in s:
        L.append(f"| capture check (complete, no holes, key shares) | {json.dumps(s['bytes']['check'])} | `raw/bytes.json` |")
    L.append(f"| **checks failed** | {', '.join(s.get('checks_failed') or []) or 'none'} | above |")
    return "\n".join(L) + "\n"


def compare(out: str, dirs: list) -> None:
    S = {}
    for d in dirs:
        p = os.path.join(d, "summary.json")
        if os.path.exists(p):
            S[jl(p)["config"]] = (d, jl(p))
    L = ["| config | result | hs p50 µs | hs p99 µs | CPU s/1000 hs (server sidecar) | c2s / s2c handshake bytes "
         "| bulk down MB/s | HTTP c10 req/s | HTTP c100 req/s | RSS idle / 1000 held (server, MiB) | run dir |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
    for cfg, (d, s) in S.items():
        if s["result"] != "MEASURED":
            L.append(f"| {cfg} | {s['result']} | | | | | | | | | `{os.path.relpath(d, os.path.dirname(out))}` |")
            continue
        hs = s.get("handshake_us", {})
        b = s.get("bytes", {})
        rss = s.get("rss_mib", {})
        cpu = s.get("cpu_s_per_1000_handshakes", {}).get("server_sidecar")
        L.append("| " + " | ".join([
            cfg, "MEASURED", f_agg(hs.get("p50")), f_agg(hs.get("p99")), f_agg(cpu),
            f"{b['c2s_handshake']['median']} / {b['s2c_handshake']['median']}" if b.get("connections") else "n/a",
            f_agg(s.get("bulk_down", {}).get("MBps")),
            f_agg(s.get("http_c10", {}).get("rps")) + (" (client-bound)" if s.get("http_c10", {}).get("client_bound") else ""),
            f_agg(s.get("http_c100", {}).get("rps")) + (" (client-bound)" if s.get("http_c100", {}).get("client_bound") else ""),
            f"{rss.get('idle', {}).get('server_sidecar', 'n/a')} / {rss.get('hold_1000', {}).get('server_sidecar', 'n/a')}",
            f"`{os.path.relpath(d, os.path.dirname(out))}`"]) + " |")
    deltas = []
    def p50(c):
        return S[c][1].get("handshake_us", {}).get("p50", {}).get("median") if c in S and S[c][1]["result"] == "MEASURED" else None
    for a, b, what in (("B", "A", "proxy + classical TLS cost (B − A)"), ("C-ecdsa", "B", "PQC cost, web-hybrid (C-ecdsa − B)"),
                       ("C-mldsa65", "B", "PQC cost, web-hybrid + ML-DSA-65 (C-mldsa65 − B)"),
                       ("D", "B", "PQC cost, CNSA (D − B)"), ("Dh0", "Bh0", "v0 half-pair PQC cost (Dh0 − Bh0)"),
                       ("D0", "A", "v0 pair total cost (D0 − A)")):
        if p50(a) is not None and p50(b) is not None:
            deltas.append(f"| {what} | {round(p50(a) - p50(b), 1)} µs (p50 medians {p50(a)} − {p50(b)}) |")
    txt = "\n".join(L) + "\n"
    if deltas:
        txt += "\n| handshake delta (median of run p50s) | value |\n|---|---|\n" + "\n".join(deltas) + "\n"
    open(out, "w").write(txt)
    print(txt)


if __name__ == "__main__":
    if sys.argv[1] == "run":
        r = run(sys.argv[2])
        print(json.dumps(r.get("result")) + (f" CHECKS FAILED: {r['checks_failed']}" if r.get("checks_failed") else ""))
        sys.exit(4 if r.get("checks_failed") else 0)
    elif sys.argv[1] == "compare":
        compare(sys.argv[2], sys.argv[3:])
    else:
        raise SystemExit("usage: report.py run RUNDIR | compare OUT.md RUNDIR...")
