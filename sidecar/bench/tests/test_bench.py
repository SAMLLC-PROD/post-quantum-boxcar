"""Unit tests for the S4 bench harness (sidecar/bench/lib). Stdlib + pytest, host python3:

    python3 -m pytest -q sidecar/bench/tests

One test (or group) per finding of the second-family the S4 second-family review (fix round).
"""
from __future__ import annotations

import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parents[1]
LIB = BENCH / "lib"
sys.path.insert(0, str(LIB))

import benchtool  # noqa: E402
import pcapsize  # noqa: E402
import report  # noqa: E402


# ------------------------------------------------------------------ synthetic pcap
def _hs_msg(typ: int, body: bytes) -> bytes:
    return bytes([typ]) + len(body).to_bytes(3, "big") + body


def _ext(t: int, data: bytes) -> bytes:
    return struct.pack("!HH", t, len(data)) + data


def client_hello(shares: list[tuple[int, int]]) -> bytes:
    ks = b"".join(struct.pack("!HH", g, n) + b"\x01" * n for g, n in shares)
    exts = _ext(51, struct.pack("!H", len(ks)) + ks)
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x02" + b"\x01\x00"
    body += struct.pack("!H", len(exts)) + exts
    return _rec(22, _hs_msg(1, body))


def server_hello(group: int, n: int) -> bytes:
    exts = _ext(51, struct.pack("!HH", group, n) + b"\x02" * n)
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x13\x02" + b"\x00"
    body += struct.pack("!H", len(exts)) + exts
    return _rec(22, _hs_msg(2, body))


def _rec(typ: int, body: bytes) -> bytes:
    return struct.pack("!BHH", typ, 0x0303, len(body)) + body


def app1() -> bytes:  # the bench's 1-byte app record (inner 1 + 1 + 16 tag)
    return _rec(23, b"\x00" * 18)


def _frame(src: int, sport: int, dst: int, dport: int, seq: int, flags: int, pl: bytes) -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + pl
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0,
                     src.to_bytes(4, "big"), dst.to_bytes(4, "big")) + tcp
    return b"\x00" * 12 + b"\x08\x00" + ip


def write_pcap(path: Path, c2s: list[bytes], s2c: list[bytes], drop_s2c: set[int] = frozenset()) -> None:
    """One connection to port 9443; each list item is one TCP segment. drop_s2c: indexes not captured."""
    cli, srv, cp, sp = 0x0A000002, 0x0A000003, 40000, 9443
    frames = [_frame(cli, cp, srv, sp, 1000, 0x02, b""), _frame(srv, sp, cli, cp, 5000, 0x12, b"")]
    seq = 1001
    for seg in c2s:
        frames.append(_frame(cli, cp, srv, sp, seq, 0x18, seg))
        seq += len(seg)
    seq = 5001
    for i, seg in enumerate(s2c):
        if i not in drop_s2c:
            frames.append(_frame(srv, sp, cli, cp, seq, 0x18, seg))
        seq += len(seg)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for fr in frames:
            f.write(struct.pack("<IIII", 0, 0, len(fr), len(fr)) + fr)


P384 = 0x0018


def run_pcapsize(path: Path) -> tuple[int, dict]:
    p = subprocess.run([sys.executable, str(LIB / "pcapsize.py"), str(path), "--port", "9443",
                        "--json", str(path) + ".json"], capture_output=True, text=True)
    return p.returncode, json.load(open(str(path) + ".json"))


# ------------------------------------------------------------------ Major 2: pcap gap / empty client share
def test_pcap_complete_capture_passes(tmp_path):
    f = tmp_path / "ok.pcap"
    write_pcap(f, [client_hello([(P384, 97)]), app1()],
               [server_hello(P384, 97), _rec(23, b"\x00" * 100), app1()])
    rc, d = run_pcapsize(f)
    assert rc == 0, d
    assert d["complete"] == 1 and d["key_share_check"][0]["ok"] is True


def test_pcap_hole_in_stream_fails(tmp_path):
    """A dropped segment must not be concatenated over: the capture is incomplete, exit != 0."""
    f = tmp_path / "gap.pcap"
    write_pcap(f, [client_hello([(P384, 97)]), app1()],
               [server_hello(P384, 97), _rec(23, b"\x00" * 100), app1()], drop_s2c={1})
    rc, d = run_pcapsize(f)
    assert rc != 0
    assert d["complete"] == 0
    assert d["per_connection"][0]["s2c_gaps"] == 1


def test_pcap_missing_client_share_fails(tmp_path):
    """Server answered secp384r1 but no client share for it was seen: not a passing check."""
    f = tmp_path / "noshare.pcap"
    write_pcap(f, [client_hello([(0x001D, 32)]), app1()], [server_hello(P384, 97), app1()])
    rc, d = run_pcapsize(f)
    ck = d["key_share_check"][0]
    assert ck["ok"] is False
    assert rc != 0


# ------------------------------------------------------------------ report fixtures
def make_run(tmp_path: Path, *, emulated=False, arch="x86_64", expect=None, neg=None, bytes_json=None,
             hold=None) -> Path:
    rd = tmp_path / "run"
    raw = rd / "raw"
    raw.mkdir(parents=True)
    env = {"config": "Dh0", "desc": "test", "label": "t", "date_utc": "2026-12-05T00:00:00Z", "mode": "source",
           "git_rev": "0123456789abcdef", "git_dirty": False,
           "params": {"runs": 1}, "expect": expect or {},
           "hardware": {"cpu_model": "cpu", "cpus": 1, "mem_total_kib": 1024, "kernel": "k", "arch": arch,
                        "emulated": emulated, "governor": "g"},
           "images": {"sidecar": {"ref": "img", "id": "sha256:00", "openssl": "OpenSSL 3.5.10"}}}
    json.dump(env, open(raw / "env.json", "w"))
    (raw / "pids.jsonl").write_text(json.dumps({"phase": "start", "server_sidecar": "11", "client_sidecar": ""}) + "\n")
    (raw / "hs-run1.txt").write_text("100.0\n200.0\n")
    snap = {"11": {"cpu_s": 1.0, "rss_kib": 1024}}
    json.dump({"run": 1, "client": {"n": 2, "warmup": 0, "failures": 0, "client_cpu_s": 0.1,
                                    "negotiated": None},
               "sidecar_before": snap, "sidecar_after": {"11": {"cpu_s": 2.0, "rss_kib": 1024}}},
              open(raw / "hs-run1.json", "w"))
    if neg is not None:
        json.dump({"events": {}, "negotiated": neg, "warn_error_lines": []}, open(raw / "sidecar-server-log.json", "w"))
    if bytes_json is not None:
        json.dump(bytes_json, open(raw / "bytes.json", "w"))
    if hold is not None:
        json.dump({"11": {"rss_kib": 1024, "cpu_s": 0}}, open(raw / "mem-idle.json", "w"))
        json.dump(hold, open(raw / "mem-hold100.json", "w"))
    return rd


def rows(rd: Path) -> list[dict]:
    return [json.loads(x) for x in open(rd / "results.jsonl")]


NEG_OK = {"tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "group": "SecP384r1MLKEM1024",
          "server_sigalg": "mldsa87", "client_sigalg": "mldsa87"}
EXPECT = {"group": "SecP384r1MLKEM1024", "server_sigalg": "mldsa87", "client_sigalg": "mldsa87",
          "cipher": "TLS_AES_256_GCM_SHA384"}


def test_report_bytes_check_failure_is_FAIL(tmp_path):
    bj = {"connections": 10, "complete": 9, "gaps": 1,
          **{k: {"median": 1, "min": 1, "max": 1} for k in ("c2s_handshake", "s2c_handshake", "client_hello",
                                                            "server_hello", "c2s_encrypted", "s2c_encrypted")},
          "key_share_check": [{"group": "SecP384r1MLKEM1024", "client": [], "server": 1665,
                               "expected": [1665, 1665], "ok": False}]}
    rd = make_run(tmp_path, expect=EXPECT, neg=NEG_OK, bytes_json=bj)
    report.run(str(rd))
    r = {x["check"]: x for x in rows(rd)}
    assert r["Dh0-key-share-check"]["result"] == "FAIL"
    assert r["Dh0-bytes-handshake"]["result"] == "FAIL"
    assert report.failed(json.load(open(rd / "summary.json")))


def test_report_bytes_check_ok_is_PASS(tmp_path):
    bj = {"connections": 1, "complete": 1, "gaps": 0,
          **{k: {"median": 1, "min": 1, "max": 1} for k in ("c2s_handshake", "s2c_handshake", "client_hello",
                                                            "server_hello", "c2s_encrypted", "s2c_encrypted")},
          "key_share_check": [{"group": "SecP384r1MLKEM1024", "client": [1665], "server": 1665,
                               "expected": [1665, 1665], "ok": True}]}
    rd = make_run(tmp_path, expect=EXPECT, neg=NEG_OK, bytes_json=bj)
    report.run(str(rd))
    assert all(x["result"] == "PASS" for x in rows(rd))


# ------------------------------------------------------------------ Major 1: emulated never published
def test_envinfo_detects_emulation():
    import envinfo
    assert envinfo.emulated("x86_64", ["arm64"]) is True
    assert envinfo.emulated("x86_64", ["amd64", "amd64"]) is False
    assert envinfo.emulated("aarch64", ["arm64"]) is False
    assert envinfo.emulated("x86_64", ["amd64", ""]) is None  # unknown image arch: not proven native


@pytest.mark.parametrize("emu", [True, None])
def test_report_emulated_or_unknown_is_not_published(tmp_path, emu):
    rd = make_run(tmp_path, emulated=emu, expect=EXPECT, neg=NEG_OK)
    report.run(str(rd))
    for x in rows(rd):
        assert x["emulated"] is not False
        assert x["result"] == "NOT RUN"
        assert x.get("value") is None


# ------------------------------------------------------------------ Low 6: one arch vocabulary
def test_report_arch_vocabulary(tmp_path):
    rd = make_run(tmp_path, arch="aarch64", expect=EXPECT, neg=NEG_OK)
    report.run(str(rd))
    assert {x["arch"] for x in rows(rd)} == {"arm64"}


# ------------------------------------------------------------------ Medium 1: sigalgs + cipher gated
@pytest.mark.parametrize("field,bad", [("server_sigalg", "ecdsa_secp384r1_sha384"),
                                       ("client_sigalg", "ecdsa_secp384r1_sha384"),
                                       ("cipher", "TLS_AES_128_GCM_SHA256"),
                                       ("group", "X25519MLKEM768")])
def test_report_negotiated_mismatch_is_FAIL(tmp_path, field, bad):
    rd = make_run(tmp_path, expect=EXPECT, neg={**NEG_OK, field: bad})
    s = report.run(str(rd))
    assert s["negotiated_check"]["ok"] is False
    assert field in s["negotiated_check"]["mismatch"]
    assert all(x["result"] == "FAIL" for x in rows(rd))
    assert report.failed(s)


def test_report_negotiated_missing_log_is_FAIL(tmp_path):
    rd = make_run(tmp_path, expect=EXPECT, neg=None)
    s = report.run(str(rd))
    assert s["negotiated_check"]["ok"] is False


def test_configs_expect_sigalgs_and_cipher():
    """Every config with a TLS path names the group, both sigalgs and the cipher it must negotiate."""
    for f in sorted((BENCH / "configs").glob("*.conf")):
        txt = f.read_text()
        if "CLIENT=direct" in txt:
            continue
        for k in ("EXPECT_GROUP", "EXPECT_SERVER_SIGALG", "EXPECT_CLIENT_SIGALG", "EXPECT_CIPHER"):
            assert re.search(rf"^{k}=\S+", txt, re.M), f"{f.name}: no {k}"


# ------------------------------------------------------------------ Medium 2: RSS sample inside the hold
def _hold(ready_seen=True, t_ready=10.0, t_release=20.0, s0=12.0, s1=13.0):
    return {"n": 100, "ready_seen": ready_seen, "sample_t0": s0, "sample_t1": s1,
            "client": {"kind": "hold", "n": 100, "alive_after_hold": 100, "t_ready": t_ready,
                       "t_release": t_release},
            "sidecar": {"11": {"rss_kib": 4096, "cpu_s": 0}}}


@pytest.mark.parametrize("hold,ok", [(_hold(), True), (_hold(ready_seen=False), False),
                                     (_hold(s1=21.0), False), (_hold(s0=9.0), False)])
def test_report_rss_sample_must_fall_inside_hold(tmp_path, hold, ok):
    rd = make_run(tmp_path, expect=EXPECT, neg=NEG_OK, hold=hold)
    report.run(str(rd))
    r = {x["check"]: x for x in rows(rd)}
    assert r["Dh0-rss"]["result"] == ("PASS" if ok else "FAIL")


def test_hold_client_reports_window(tmp_path):
    srv = _ping_server()
    a = _args(target=f"127.0.0.1:{srv}", n=3, secs=0.05, ready_file=str(tmp_path / "held"))
    res = benchtool.hold(a)
    assert res["t_ready"] <= res["t_release"]
    assert res["t_release"] - res["t_ready"] >= 0.045  # rounded to ms


# ------------------------------------------------------------------ Medium 3: no name lookup on the clock
def _ping_server() -> int:
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(64)

    def loop():
        while True:
            c, _ = ls.accept()
            threading.Thread(target=_pong, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return ls.getsockname()[1]


def _pong(c):
    with c:
        while (b := c.recv(1)) == b"P":
            c.sendall(b"p")


class _args:
    def __init__(self, **kw):
        self.tls = False
        self.out = None
        self.sni = "sidecar"
        self.ready_file = None
        self.__dict__.update(kw)


def test_hs_resolves_target_once(monkeypatch):
    port = _ping_server()
    calls = []
    real = socket.getaddrinfo

    def counting(*a, **k):
        calls.append(a[0])
        # The ping server listens on IPv4 only; where "localhost" resolves to ::1 first
        # (CI runners, Alpine), keep the IPv4 answers so the connect reaches it.
        return [r for r in real(*a, **k) if r[0] == socket.AF_INET]
    monkeypatch.setattr(socket, "getaddrinfo", counting)
    res = benchtool.hs(_args(target=f"localhost:{port}", n=20, warmup=2))
    assert res["n"] == 20
    assert len(calls) <= 1, f"{len(calls)} name lookups (one per timed connect)"
    assert res["target_resolved"].startswith("127.0.0.1") or res["target_resolved"].startswith("::1")


# ------------------------------------------------------------------ Medium 4: never pull
def test_every_docker_run_has_pull_never():
    for f in (BENCH / "run.sh", BENCH / "smoke.sh"):
        text = re.sub(r"\\\n\s*", " ", f.read_text())
        for m in re.finditer(r"docker run\b[^\n]*", text):
            assert "--pull=never" in m.group(0), f"{f.name}: {m.group(0)[:100]}"


# ------------------------------------------------------------------ Low 4: private keys stay 0600
def test_mkpki_key_modes(tmp_path):
    import mkpki
    (tmp_path / "leaf.key").write_text("k")
    (tmp_path / "leaf.crt").write_text("c")
    (tmp_path / "pins.txt").write_text("p")
    for f in tmp_path.iterdir():
        f.chmod(0o600)
    mkpki.set_modes(tmp_path)
    assert (tmp_path / "leaf.key").stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "leaf.crt").stat().st_mode & 0o777 == 0o644
    assert (tmp_path / "pins.txt").stat().st_mode & 0o777 == 0o644


# ------------------------------------------------------------------ Medium 2 (live finding): settle < hold
def test_run_sh_settle_is_bounded_by_hold():
    """The fix-round smoke (--hold-secs 1) sampled RSS 40 ms after the hold ended because run.sh
    slept a fixed 1 s; the settle must be a fraction of the hold."""
    text = (BENCH / "run.sh").read_text()
    seg = text[text.index("ready_seen=false"):text.index('t0=$(now); s=$(snap)')]
    assert not re.search(r"^\s*sleep 1\s*$", seg, re.M), "fixed 1 s settle before the RSS sample"
    m = re.search(r"SETTLE=\$\(python3 -c \"print\((.*)\)\"\)", text)
    assert m, "no SETTLE derived from HOLD_SECS"
    for hold in (1, 2, 5):
        settle = eval(m.group(1).replace("float('$HOLD_SECS')", str(float(hold))))  # noqa: S307
        assert settle <= hold / 4
