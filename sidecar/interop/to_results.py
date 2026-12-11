"""Turn a run's raw lab records into ICD I-13 lines and a summary.

  python3 to_results.py OUT RUN_ID TREE_REV LABEL LAB_IMAGE_ID OPENSSL ARCH OQS_CURL OQS_NGINX BROWSER_IMG

Appends one I-13 line per case to OUT/results.jsonl, plus NOT RUN lines for the
external-host checks this local harness never runs (they need a maintainer GO, I-13
ron_go), and writes OUT/runs/RUN_ID/summary.md. Exit 1 if any case FAILed.
Stdlib only.
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

out, run_id, tree_rev, label, lab_img, openssl, arch, oqs_curl, oqs_nginx, browser_img = sys.argv[1:11]
OUT = Path(out)
RUN = OUT / "runs" / run_id
recs = [json.loads(l) for l in (RUN / "records.jsonl").read_text().splitlines() if l.strip()]
date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(arch, arch)

# Checks that need an external host: never run here (packet S2, Do 2; C8).
EXTERNAL = [
    ("cf-outbound-web-compatible", "Cloudflare-fronted HTTPS site the maintainer names", "outbound"),
    ("cf-origin-web-compatible", "Cloudflare edge (AKE) -> throwaway origin VM", "inbound"),
    ("cf-aop-mldsa", "Cloudflare Authenticated Origin Pulls, ML-DSA client cert", "inbound"),
    ("cf-cots-mldsa-ca", "Cloudflare Custom Origin Trust Store, ML-DSA CA (needs ACM)", "outbound"),
    ("oqs-public-test-server", "Open Quantum Safe public test server", "outbound"),
]

# Peers the packet names that this harness did not run (packet S2, Do 1: Chrome stable, Firefox stable).
# A NOT RUN line each, unless the run has a browser-stable/<name>/... case of its own.
NOT_RUN_PEERS = [
    ("browser-stable/google-chrome", "Google Chrome stable (headless)",
     "not run: the browser cases used the Playwright builds (Chrome for Testing, Firefox), see peer_version on the "
     "browser/* lines; stable builds need S2_BROWSER_IMAGE (sidecar/interop/README.md)"),
    ("browser-stable/mozilla-firefox", "Mozilla Firefox stable (headless)",
     "not run: the browser cases used the Playwright builds (Chrome for Testing, Firefox), see peer_version on the "
     "browser/* lines; stable builds need S2_BROWSER_IMAGE (sidecar/interop/README.md)"),
]


def peer_image(peer: str) -> str | None:
    if peer.startswith("OQS curl"):
        return oqs_curl
    if peer.startswith("OQS nginx"):
        return oqs_nginx
    if peer.startswith(("Chromium", "Firefox")):
        return browser_img
    return None


lines = []
for r in recs:
    sc = (r.get("observed") or {}).get("sidecar") or {}
    pv = (r.get("observed") or {}).get("peer") or {}
    neg = None
    if r.get("outcome") == "connected":
        neg = {"group": sc.get("group"), "sigalg": sc.get("server_sigalg")}
    elif "ake_group" in (r.get("expect") or {}) and r.get("result") == "PASS" and sc.get("group"):
        neg = {"group": sc["group"], "sigalg": None}  # the AKE row: the group F8's order settles on (no handshake of its own)
    line = {"section": "s2", "check": r["id"], "date": date, "arch": arch, "emulated": False,
            "sidecar": tree_rev + (f" ({label})" if label else ""), "image_digest": lab_img, "openssl": openssl,
            "peer": r["peer"], "peer_version": r.get("peer_version") or "n/a", "result": r["result"],
            "negotiated": neg,
            "negotiated_peer_side": {k: pv[k] for k in ("group", "sigalg", "server_key", "verify") if pv.get(k)} or None,
            "evidence": f"results/s2/runs/{run_id}/" + (r.get("peer_log") or (sc.get("log") or "records.jsonl")),
            "external_host": False, "ron_go": None,
            "run": run_id, "variant": r.get("variant"), "profile": r.get("effective") or r.get("profile"),
            "config_path": r.get("path"), "classical_fallback": r.get("fallback"), "direction": r.get("direction"),
            "offer": r.get("offer"), "expected": r.get("expect"), "outcome": r.get("outcome"),
            "detail": r.get("detail") or None}
    if pi := peer_image(r["peer"]):
        line["peer_image"] = pi
    lines.append(line)
for check, peer, direction in EXTERNAL:
    lines.append({"section": "s2", "check": check, "date": date, "arch": arch, "emulated": False,
                  "sidecar": tree_rev + (f" ({label})" if label else ""), "image_digest": None, "openssl": openssl,
                  "peer": peer, "peer_version": "n/a", "result": "NOT RUN", "negotiated": None,
                  "evidence": "results/s2/README.md", "external_host": True, "ron_go": None, "run": run_id,
                  "direction": direction,
                  "detail": "external host: wave 2 (2027-01-04..08), each run only with a recorded maintainer GO; the local "
                            "harness never contacts it"})
for check, peer, why in NOT_RUN_PEERS:
    if any(r["id"].startswith(check + "/") for r in recs):
        continue
    lines.append({"section": "s2", "check": check, "date": date, "arch": arch, "emulated": False,
                  "sidecar": tree_rev + (f" ({label})" if label else ""), "image_digest": None, "openssl": openssl,
                  "peer": peer, "peer_version": "n/a", "result": "NOT RUN", "negotiated": None,
                  "evidence": "results/s2/README.md", "external_host": False, "ron_go": None, "run": run_id,
                  "direction": "inbound", "detail": why})
with open(OUT / "results.jsonl", "a") as f:
    for l in lines:
        f.write(json.dumps(l, separators=(",", ":")) + "\n")

# --- summary.md ----------------------------------------------------------
cnt = Counter(l["result"] for l in lines)
by_peer = defaultdict(Counter)
for l in lines:
    by_peer[l["peer"]][l["result"]] += 1
st = json.loads((RUN / "state.json").read_text())
md = [f"# S2 local interop run {run_id}", "",
      f"Tree `{tree_rev}`{' (' + label + ')' if label else ''}; lab image `{lab_img[:19]}…` (OpenSSL {openssl}); "
      f"arch {arch}; no host contacted (loopback in the lab's network namespace).", "",
      "## Variants (one sidecar process each)", "", "| variant | profile asked | fallback | config path | effective | status |",
      "|---|---|---|---|---|---|"]
for name, v in st["variants"].items():
    md.append(f"| {name} | {v['profile']} | {v['fallback']} | {v['path'] or '-'} | {v['effective'] or '-'} | "
              f"{v['status']}{': ' + v['why'].strip() if v['status'] != 'started' and v['why'] else ''} |")
md += ["", "## Results", "", "| " + " | ".join(["peer"] + sorted(cnt)) + " |", "|---" * (len(cnt) + 1) + "|"]
for p, c in sorted(by_peer.items()):
    md.append("| " + " | ".join([p] + [str(c.get(k, 0)) for k in sorted(cnt)]) + " |")
md.append("| **total** | " + " | ".join(str(cnt[k]) for k in sorted(cnt)) + " |")
md += ["", "## Cases (sidecar's view: group / server sigalg; peer's view where observable)", "",
       "| result | check | expected | outcome | sidecar | peer | detail |", "|---|---|---|---|---|---|---|"]
for l, r in zip(lines, recs + [None] * (len(lines) - len(recs))):
    if r is None:
        md.append(f"| {l['result']} | {l['check']} | | | | | {l['detail']} |")
        continue
    e = r.get("expect") or {}
    exp = e.get("outcome", "") + (f" {e.get('group')}/{e.get('sigalg')}" if e.get("group") else "") \
        + (f" AKE={e['ake_group']}" if "ake_group" in e else "")
    sc = (r.get("observed") or {}).get("sidecar") or {}
    pv = (r.get("observed") or {}).get("peer") or {}
    side = f"{sc.get('event', '')} {sc.get('group') or ''}/{sc.get('server_sigalg') or ''}".strip(" /")
    if sc.get("error") or sc.get("reason"):
        side += f" ({sc.get('error') or sc.get('reason')})"
    peer = "/".join(str(pv[k]) for k in ("group", "sigalg", "server_key") if pv.get(k))
    if pv.get("net_error"):
        peer += f" net_error {pv['net_error']}"
    md.append(f"| {l['result']} | `{l['check']}` | {exp} | {r.get('outcome') or ''} | {side} | {peer} | "
              f"{(r.get('detail') or '').replace('|', '/')} |")
(RUN / "summary.md").write_text("\n".join(md) + "\n")
print(f"run {run_id}: " + ", ".join(f"{k} {v}" for k, v in sorted(cnt.items())) + f"  -> {RUN / 'summary.md'}")
sys.exit(1 if cnt.get("FAIL") else 0)
