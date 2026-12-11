"""Tests for the S2 fix round (the S2 second-family review). Each test names the finding it covers."""
from __future__ import annotations

import json
import os
import re
import secrets
import stat
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent.parent          # sidecar/interop
REPO = HERE.parent.parent
RESULTS = REPO / "results"


def _sserver_page(psk: str, sid: str, master: str) -> str:
    """A `openssl s_server -www` page as OpenSSL 3.5.10 writes it (shape copied from a wave-1 run)."""
    return (
        "HTTP/1.0 200 ok\r\nContent-type: text/html\r\n\r\n<HTML><BODY BGCOLOR=\"#ffffff\">\n<pre>\n\n"
        "s_server -accept 127.0.0.1:4441 -tls1_3 -www -cert /w/pki/server-mldsa87.crt -key /w/pki/server-mldsa87.key "
        "-dcert /w/pki/server-p384.crt -dkey /w/pki/server-p384.key -groups SecP384r1MLKEM1024 \n"
        "---\nCiphers common between both SSL end points:\nTLS_AES_256_GCM_SHA384\n"
        "Signature Algorithms: id-ml-dsa-87\nShared Signature Algorithms: id-ml-dsa-87\n"
        "Supported groups: SecP384r1MLKEM1024:MLKEM1024\nShared groups: SecP384r1MLKEM1024\n---\n"
        "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nSSL-Session:\n    Protocol  : TLSv1.3\n"
        f"    Cipher    : TLS_AES_256_GCM_SHA384\n    Session-ID: {sid}\n    Session-ID-ctx: 01000000\n"
        f"    Resumption PSK: {psk}\n    Master-Key: {master}\n    PSK identity: None\n"
        "    TLS session ticket lifetime hint: 7200 (seconds)\n    TLS session ticket:\n"
        "    0000 - 3c 2f 1a 9e 5d 77 01 aa-bb cc dd ee ff 00 11 22   </..]w.........\"\n"
        "    0010 - 99 88 77 66 55 44 33 22-11 00 ab cd ef 01 23 45   ..wfUD3\"......#E\n"
        "    Verify return code: 0 (ok)\n---\n   2 server accepts (SSL_accept())\n</pre></BODY></HTML>\n")


# --- High: session secrets in the s_server evidence ----------------------------------------
def test_capture_redacts_session_secrets():
    import secret_scan
    psk, sid, master = (secrets.token_hex(48).upper(), secrets.token_hex(32).upper(), secrets.token_hex(48).upper())
    page = _sserver_page(psk, sid, master)
    assert secret_scan.find(page), "the scanner must see the planted secrets"
    out = secret_scan.redact(page)
    for s in (psk, sid, master, "3c 2f 1a 9e", "/w/pki/server-mldsa87.key", "/w/pki/server-p384.key"):
        assert s not in out
    assert secret_scan.find(out) == []
    # what the harness parses must survive
    for keep in ("Shared groups: SecP384r1MLKEM1024", "Shared Signature Algorithms: id-ml-dsa-87",
                 "Supported groups: SecP384r1MLKEM1024:MLKEM1024", "Verify return code: 0 (ok)"):
        assert keep in out


def test_lab_writes_peer_logs_redacted(tmp_path, monkeypatch):
    import lab
    monkeypatch.setattr(lab, "LOGS", tmp_path)
    psk = secrets.token_hex(48).upper()
    rel = lab.write_peer_log("local/openssl-s_server/cnsa2-off/outbound/x", _sserver_page(psk, "AB" * 32, "CD" * 48))
    text = (tmp_path / "peers" / "local_openssl-s_server_cnsa2-off_outbound_x.txt").read_text()
    assert rel == "logs/peers/local_openssl-s_server_cnsa2-off_outbound_x.txt"
    assert psk not in text and "Resumption PSK: <redacted>" in text


def _result_files():
    for p in sorted(RESULTS.rglob("*")):
        if p.is_file():
            yield p


def test_no_session_or_key_material_in_any_results_file():
    """Fails if a PSK, session id, master key, session ticket, key-log line or PEM private key is in any
    file under results/ (every section)."""
    import secret_scan
    hits = []
    for p in _result_files():
        text = p.read_bytes().decode("utf-8", errors="replace")
        hits += [f"{p.relative_to(REPO)}:{ln} {kind}" for kind, ln in secret_scan.find(text)]
    assert not hits, f"{len(hits)} secret(s) in results files:\n" + "\n".join(hits[:40])


# --- Major: run-local.sh exits 0 when the matrix crashes ------------------------------------
FAKE_DOCKER = r'''#!/usr/bin/env python3
import json, os, sys
st = os.environ["FAKE_STATE"]
a = sys.argv[1:]
def run_dir():
    return open(st).read().strip()
if a[:2] == ["image", "inspect"]:
    print("sha256:" + "0" * 64); sys.exit(0)
if a[0] == "run":
    if "-d" in a:
        for i, x in enumerate(a):
            if x == "-v" and a[i + 1].endswith(":/w"):
                open(st, "w").write(a[i + 1][:-3])
        print("fakeid"); sys.exit(0)
    if "openssl" in a:
        print("OpenSSL 3.5.10 1 Jul 2026"); sys.exit(0)
    sys.exit(0)
if a[0] == "exec":
    cmd = a[a.index("/src/interop/lab.py") + 1]
    w = run_dir()
    if cmd == "setup":
        os.makedirs(w + "/logs/peers", exist_ok=True)
        json.dump({"variants": {}}, open(w + "/state.json", "w"))
        open(w + "/records.jsonl", "w").write(json.dumps({"id": "local/x", "peer": "openssl s_client", "result": "PASS",
                                                           "outcome": "refused"}) + "\n")
        sys.exit(0)
    if cmd == "local":
        page = os.environ.get("FAKE_PEER_LOG")
        if page:
            open(w + "/logs/peers/local_x.txt", "w").write(page)
        sys.exit(int(os.environ.get("FAKE_LOCAL_RC", "0")))
    sys.exit(0)
sys.exit(0)
'''


def _run_local(tmp_path, **env):
    fake = tmp_path / "bin"
    fake.mkdir(exist_ok=True)
    (fake / "docker").write_text(FAKE_DOCKER)
    (fake / "docker").chmod(0o755)
    out = tmp_path / "out"
    e = dict(os.environ, PATH=f"{fake}:{os.environ['PATH']}", FAKE_STATE=str(tmp_path / "state"), **env)
    r = subprocess.run(["bash", str(HERE / "run-local.sh"), "--only", "local", "--out", str(out)],
                       capture_output=True, text=True, env=e, timeout=60)
    return r, out


def test_run_local_green_when_matrix_completes(tmp_path):
    r, _ = _run_local(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr


def test_run_local_fails_when_matrix_crashes(tmp_path):
    r, _ = _run_local(tmp_path, FAKE_LOCAL_RC="1")
    assert r.returncode != 0, "lab local exited 1, run-local.sh still exited 0:\n" + r.stdout + r.stderr


def test_run_local_refuses_to_archive_secrets(tmp_path):
    """Defence in depth: if a peer log in the run still holds a secret, nothing is copied out and the run fails."""
    r, out = _run_local(tmp_path, FAKE_PEER_LOG=_sserver_page("AA" * 48, "BB" * 32, "CC" * 48))
    assert r.returncode != 0, r.stdout + r.stderr
    leaked = [p for p in out.rglob("*") if p.is_file() and "AAAAAAAA" in p.read_text(errors="replace")]
    assert not leaked


def test_reap_kills_a_server_that_ignores_sigterm():
    import lab
    p = subprocess.Popen(["sh", "-c", "trap '' TERM; sleep 30"], start_new_session=True)
    import time
    time.sleep(0.3)
    lab.reap(p, grace=0.5)        # must not raise subprocess.TimeoutExpired
    assert p.poll() is not None


# --- Medium: PASS must not ignore the peer's signature ---------------------------------------
EXP = {"outcome": "connected", "group": "SecP384r1MLKEM1024", "sigalg": "mldsa87"}
SC_IN = {"event": "tls_accepted", "group": "SecP384r1MLKEM1024", "server_sigalg": "mldsa87"}


def test_peer_sigalg_mismatch_fails_inbound():
    import lab
    peer = {"app_response": True, "group": "SecP384r1MLKEM1024", "sigalg": "ecdsa_secp384r1_sha384", "verify": "OK"}
    assert lab.evaluate(EXP, SC_IN, peer, "inbound", 1)[1] == "FAIL"
    peer = dict(peer, sigalg="mldsa87")
    assert lab.evaluate(EXP, SC_IN, peer, "inbound", 1)[1] == "PASS"


def test_peer_server_key_mismatch_fails_inbound():
    import lab
    peer = {"app_response": True, "group": "SecP384r1MLKEM1024", "server_key": "mldsa44", "verify": "OK"}
    assert lab.evaluate(EXP, SC_IN, peer, "inbound", 1)[1] == "FAIL"
    assert lab.evaluate(EXP, SC_IN, dict(peer, server_key="mldsa87"), "inbound", 1)[1] == "PASS"


def test_peer_verify_failure_fails():
    import lab
    peer = {"app_response": True, "group": "SecP384r1MLKEM1024", "sigalg": "mldsa87", "verify": "20"}
    assert lab.evaluate(EXP, SC_IN, peer, "inbound", 1)[1] == "FAIL"


def test_sserver_shared_sigalgs_checked_outbound():
    import lab
    page = _sserver_page("AA" * 48, "BB" * 32, "CC" * 48)
    pv = lab.parse_sserver_page(page)
    assert pv["shared_sigalgs"] == ["mldsa87"] and pv["sigalg"] == "mldsa87"
    sc = {"event": "tls_connected", "group": "SecP384r1MLKEM1024", "server_sigalg": "mldsa87"}
    assert lab.evaluate(EXP, sc, pv, "outbound", None)[1] == "PASS"
    pv2 = lab.parse_sserver_page(page.replace("Shared Signature Algorithms: id-ml-dsa-87",
                                              "Shared Signature Algorithms: ECDSA+SHA384"))
    assert pv2["shared_sigalgs"] == ["ecdsa_secp384r1_sha384"]
    assert lab.evaluate(EXP, sc, pv2, "outbound", None)[1] == "FAIL"


# --- Low: OQS curl verification, AKE group, Dockerfile comment ---------------------------------
def test_parse_curl_reads_oqs_verify_ok():
    import lab
    text = ("* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / SecP384r1MLKEM1024 / mldsa87\n"
            "*  SSL certificate verify ok.\n{\"app\": \"echo\"}\n")
    assert lab.parse_curl(text)["verify"] == "OK"


def _to_results(tmp_path, recs):
    out = tmp_path / "out"
    run = out / "runs" / "R1"
    run.mkdir(parents=True)
    (run / "records.jsonl").write_text("".join(json.dumps(r) + "\n" for r in recs))
    (run / "state.json").write_text(json.dumps({"variants": {}}))
    subprocess.run([sys.executable, str(HERE / "to_results.py"), str(out), "R1", "abc", "", "sha256:x", "3.5.10",
                    "x86_64", "oqs-curl", "oqs-nginx", "browsers"], check=True, capture_output=True)
    return [json.loads(l) for l in (out / "results.jsonl").read_text().splitlines()]


def test_ake_line_carries_negotiated_group(tmp_path):
    lines = _to_results(tmp_path, [{"id": "cf-emul/ake-outcome/cnsa2-on", "peer": "Cloudflare AKE (emulated)",
                                    "result": "PASS", "outcome": "secp384r1", "expect": {"ake_group": "secp384r1"},
                                    "observed": {"sidecar": {"group": "secp384r1"}}}])
    ake = [l for l in lines if l["check"] == "cf-emul/ake-outcome/cnsa2-on"][0]
    assert ake["negotiated"] == {"group": "secp384r1", "sigalg": None}


def test_stable_browsers_have_not_run_lines_when_not_run(tmp_path):
    lines = _to_results(tmp_path, [])
    stable = {l["check"]: l for l in lines if l["check"].startswith("browser-stable/")}
    assert set(stable) == {"browser-stable/google-chrome", "browser-stable/mozilla-firefox"}
    assert all(l["result"] == "NOT RUN" and l["detail"] for l in stable.values())


def test_image_build_comments_match_readme():
    readme = (HERE / "README.md").read_text()
    for df in sorted((HERE / "images").glob("*.Dockerfile")):
        cmds = re.findall(r"^#\s+(docker build .*)$", df.read_text(), re.M)
        assert cmds, df
        for c in cmds:
            assert c in readme, f"{df.name}: '{c}' is not the README's build command"


# --- Round 2 (the S2 second-family review, round 2) --------------------------------------------------
S2 = RESULTS / "s2"


def _tracked(prefix: Path) -> set[str]:
    out = subprocess.run(["git", "-C", str(REPO), "ls-files", "--", str(prefix.relative_to(REPO))],
                         capture_output=True, text=True, check=True).stdout
    return set(out.split())


@pytest.mark.skipif(not (S2 / "results.jsonl").is_file(), reason="no recorded S2 results in this tree")
def test_every_cited_s2_evidence_path_is_committed():
    """Medium (R2): an I-13 `evidence` path or a README link that .gitignore hides is a claim with no
    committed file behind it. Every one must be tracked by git, not just present on this disk."""
    tracked = _tracked(RESULTS)
    cited = []
    for line in (S2 / "results.jsonl").read_text().splitlines():
        ev = json.loads(line).get("evidence")
        if ev:
            cited.append(ev if ev.startswith("results/") else f"results/{ev}")
    for link in re.findall(r"\]\(([^)#]+)\)", (S2 / "README.md").read_text()):
        if "://" in link:
            continue
        p = (S2 / link).resolve()
        if p.is_dir():
            continue
        cited.append(str(p.relative_to(REPO)))
    untracked = sorted({c for c in cited if c not in tracked})
    assert not untracked, f"{len(untracked)} cited path(s) not committed:\n" + "\n".join(untracked[:200])


def test_reap_never_raises_when_the_kill_does_not_finish(monkeypatch):
    """Low (R2): the docstring says reap never raises TimeoutExpired; the wait after SIGKILL had no handler."""
    import lab

    class Stuck:
        pid = 999999999
        def poll(self): return None
        def terminate(self): pass
        def kill(self): pass
        def wait(self, timeout=None): raise subprocess.TimeoutExpired("s_server", timeout)

    monkeypatch.setattr(lab.os, "killpg", lambda pid, sig: None)
    lab.reap(Stuck(), grace=0.01)


def test_redacted_pem_block_is_not_a_hit():
    """Low (R2): redact() turns a PEM private key body into <redacted>; find() must then report nothing."""
    import secret_scan
    dash = "-" * 5      # built from parts: a full marker literal would itself trip the results scan via logs
    pem = f"{dash}BEGIN PRIVATE KEY{dash}\nAAAA\n{dash}END PRIVATE KEY{dash}\n"
    assert secret_scan.find(pem) == [("PEM private key", 1)]
    assert secret_scan.find(secret_scan.redact(pem)) == []
