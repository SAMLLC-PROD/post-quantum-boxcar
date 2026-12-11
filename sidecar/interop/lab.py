"""S2 interop lab: runs INSIDE the lab container (sidecar-test:s2-interop,
OpenSSL 3.5.10), on loopback only (--network none). run-local.sh drives it.

Mounts: /src/sidecar = the sidecar tree under test (ro),
/src/interop = this directory (ro), /w = the run directory (rw, a fresh dir
under ~/.cache on the host; it holds the ephemeral PKI and is deleted after the
run except for logs/ and records.jsonl).

  lab.py setup                start the echo app and one sidecar per variant
  lab.py local [--only ...]   the local matrix: openssl s_client/s_server, curl,
                              and the Cloudflare-shaped probes
  lab.py begin ID             mark the sidecar logs before an external peer runs
  lab.py end ID PEER VARIANT OFFER [--expect-peer KEY]   (peer output on stdin)
  lab.py fetch-out ID PEER VARIANT OFFER SERVER_TIERS SERVER_SIG
                              plain request through a variant's outbound listener
                              to an external peer server (OQS nginx) already
                              listening on the variant's peer port
  lab.py stop

Every case appends one raw record to /w/records.jsonl; run-local.sh turns those
into ICD I-13 lines. Outputs of the sidecar (its JSON log lines) are kept as
evidence; nothing here prints key material or a config value. Every peer log
goes through write_peer_log, which redacts session and key material
(secret_scan.redact: `s_server -www` prints the session's Resumption PSK).
"""
from __future__ import annotations

import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, "/src/interop")
import expect as X  # noqa: E402
import secret_scan  # noqa: E402

W = Path("/w")
PKI = W / "pki"
LOGS = W / "logs"
RECORDS = W / "records.jsonl"
STATE = W / "state.json"
OPENSSL = "openssl"
APP = "127.0.0.1:8080"
ROOTS = PKI / "all-roots.pem"
GET = b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"

# name, profile, fallback, inbound port, outbound port, peer server port, admin port
VARIANTS = [
    ("cnsa2-off", "cnsa2", False, 8441, 9441, 4441, 9901),
    ("cnsa2-on", "cnsa2", True, 8442, 9442, 4442, 9902),
    ("web-off", "web-compatible", False, 8443, 9443, 4443, 9903),
    ("web-on", "web-compatible", True, 8444, 9444, 4444, 9904),
]
MTLS = ("cnsa2-mtls", "cnsa2", False, 8445, None, None, 9905)  # site-to-site: mutual TLS + SPKI pins
# Server identities (fixture PKI, ICD I-12). Web: ML-DSA-44 (F9's recommendation) + ECDSA P-256.
IDENT = {"cnsa2": ("server-mldsa87", "server-p384"), "web-compatible": ("server-mldsa44", "server-p256")}


def vinfo(name: str):
    for v in VARIANTS + [MTLS]:
        if v[0] == name:
            return v
    raise KeyError(name)


def load_state() -> dict:
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save_state(s: dict) -> None:
    STATE.write_text(json.dumps(s, indent=1))


# --- setup -------------------------------------------------------------------
def _config(v, path: str) -> str:
    """path = 'v1' (ICD I-1) or 'v0' (v0 file: profile = hybrid | pqc-only)."""
    name, prof, fb, pin, pout, ppeer, padm = v
    pq, cl = IDENT[prof]
    lines = ([f"config_version = 1"] if path == "v1" else []) + ["[admin]", f'listen = "127.0.0.1:{padm}"', ""]

    def crypto():
        if path == "v1":
            return [f'crypto_profile = "{prof}"', f"classical_fallback = {'true' if fb else 'false'}"]
        return [f'profile = "{"hybrid" if fb else "pqc-only"}"']

    lines += ["[[listener]]", 'name = "in"', 'mode = "inbound"', f'listen = "127.0.0.1:{pin}"',
              f'upstream = "{APP}"', *crypto(), f'cert = "{PKI}/{pq}.crt"', f'key = "{PKI}/{pq}.key"']
    if path == "v1" and prof == "web-compatible":
        # The maintainer's ruling on ICR-1-S2 (2026-12-08): the pq slot of a web-compatible inbound
        # listener is opt-in. These variants keep the ML-DSA-44 slot the model expects
        # (expect.py pq_sig); a classical-only default variant is S2's wave-2 re-run.
        lines.append("web_pq_cert = true")
    if fb or prof == "web-compatible":
        lines += [f'classical_cert = "{PKI}/{cl}.crt"', f'classical_key = "{PKI}/{cl}.key"']
    if name == "cnsa2-mtls":
        lines += [f'trust = ["{PKI}/root-mldsa87.crt"]', f'allowed_peers = "{PKI}/pins.txt"']
    lines.append("")
    if pout:
        trust = [str(PKI / f"root-{a}.crt") for a in ("mldsa87", "mldsa65", "mldsa44", "p384")]
        if (W / "oqs-pki" / "root.crt").exists():
            trust.append(str(W / "oqs-pki" / "root.crt"))
        lines += ["[[listener]]", 'name = "out"', 'mode = "outbound"', f'listen = "127.0.0.1:{pout}"',
                  f'upstream = "127.0.0.1:{ppeer}"', *crypto(), "trust = [" + ", ".join(f'"{t}"' for t in trust) + "]",
                  'server_name = "localhost"', ""]
    return "\n".join(lines)


def _env() -> dict:
    e = {k: v for k, v in os.environ.items() if not k.startswith("LATTICE_")}
    e.update(PYTHONPATH="/src/sidecar", PYTHONDONTWRITEBYTECODE="1")
    return e


def setup(_args) -> int:
    LOGS.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, "/src/sidecar/tests")
    from fixtures.pki import make_pki  # the shared fixture PKI (ICD I-12), from the tree under test
    make_pki(PKI)
    for leaf in ("server-mldsa87", "server-mldsa44"):  # Chromium allow-list form: base64(SHA-256(SPKI DER))
        pub = subprocess.run([OPENSSL, "x509", "-in", str(PKI / f"{leaf}.crt"), "-noout", "-pubkey"], check=True,
                             capture_output=True).stdout
        der = subprocess.run([OPENSSL, "pkey", "-pubin", "-outform", "DER"], input=pub, check=True,
                             capture_output=True).stdout
        import base64, hashlib
        with open(PKI / "mldsa-leaf-spki-sha256.txt", "a") as f:
            f.write(base64.b64encode(hashlib.sha256(der).digest()).decode() + "\n")
    ROOTS.write_text("".join((PKI / f"root-{a}.crt").read_text() for a in ("mldsa87", "mldsa65", "mldsa44", "p384")))
    st = {"variants": {}, "procs": {}}
    echo = subprocess.Popen([sys.executable, "/src/sidecar/tests/echo_app.py", APP], stdout=open(LOGS / "echo.log", "w"),
                            stderr=subprocess.STDOUT, start_new_session=True)
    st["procs"]["echo"] = echo.pid
    for v in VARIANTS + [MTLS]:
        name, prof = v[0], v[1]
        rec = {"profile": prof, "fallback": v[2], "path": None, "effective": None, "status": "not-run", "why": ""}
        for path in ("v1", "v0"):
            if path == "v0" and prof != "cnsa2":
                break
            cfg = W / f"{name}-{path}.toml"
            cfg.write_text(_config(v, path))
            env = dict(_env(), LATTICE_SIDECAR_CONFIG=str(cfg))
            chk = subprocess.run([sys.executable, "-m", "lattice_sidecar", "--check"], env=env, cwd="/src/sidecar",
                                 capture_output=True, text=True, timeout=60)
            (LOGS / f"{name}-{path}-check.log").write_text(chk.stdout + chk.stderr)
            if chk.returncode != 0:
                rec["why"] += f"{path} config: --check exit {chk.returncode}; "
                continue
            log = open(LOGS / f"{name}.log", "w")
            p = subprocess.Popen([sys.executable, "-m", "lattice_sidecar"], env=env, cwd="/src/sidecar", stdout=log,
                                 stderr=subprocess.STDOUT, start_new_session=True)
            st["procs"][name] = p.pid
            ok = _wait_event(LOGS / f"{name}.log", "ready", 0, 20)
            rec.update(path=path, effective=prof if path == "v1" else "cnsa2-v0compat",
                       status="started" if ok else "failed-to-start")
            if not ok:
                rec["why"] += f"{path} config passed --check but no 'ready' event; "
            break
        if rec["status"] == "not-run" and prof == "web-compatible":
            rec["why"] += "this tree has no web-compatible profile (S1 not merged)"
        st["variants"][name] = rec
        print(f"variant {name}: {rec['status']} path={rec['path']} effective={rec['effective']} {rec['why']}")
    save_state(st)
    return 0


def stop(_args) -> int:
    st = load_state()
    for name, pid in st.get("procs", {}).items():
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    time.sleep(1)
    return 0


# --- sidecar log reading ---------------------------------------------------
def _events(path: Path, start: int = 0) -> list[dict]:
    out = []
    if not path.exists():
        return out
    with open(path, "rb") as f:
        f.seek(start)
        for line in f.read().decode(errors="replace").splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def _wait_event(path: Path, event: str, start: int, timeout: float) -> bool:
    t = time.monotonic() + timeout
    while time.monotonic() < t:
        if any(e.get("event") == event for e in _events(path, start)):
            return True
        time.sleep(0.1)
    return False


def _size(path: Path) -> int:
    return path.stat().st_size if path.exists() else 0


def write_peer_log(cid: str, text: str) -> str:
    """Write a peer's output as evidence, redacted (secret_scan). -> path relative to the run dir."""
    (LOGS / "peers").mkdir(parents=True, exist_ok=True)
    name = f"{cid.replace('/', '_')}.txt"
    (LOGS / "peers" / name).write_text(secret_scan.redact(text))
    return f"logs/peers/{name}"


def reap(proc: subprocess.Popen, grace: float = 5) -> None:
    """Stop a peer server we started: SIGTERM, then SIGKILL its process group after GRACE seconds.
    Never raises TimeoutExpired (a stuck s_server must not abort the rest of the matrix)."""
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(grace)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        try:
            proc.wait(grace)
        except subprocess.TimeoutExpired:
            # still not reaped after SIGKILL (uninterruptible sleep): leave it, keep the matrix going
            print(f"reap: pid {proc.pid} still alive {grace}s after SIGKILL", file=sys.stderr)


def marks() -> dict:
    return {p.name: _size(p) for p in LOGS.glob("*.log")}


TLS_KEYS = ("group", "kex", "server_sigalg", "client_sigalg", "cipher", "tls_version", "peer_key_alg", "error",
            "reason")


def sidecar_view(variant: str, listener: int, m: dict, settle: float = 0.6) -> dict:
    """What the sidecar logged for LISTENER since marks M (after a short settle)."""
    time.sleep(settle)
    f = LOGS / f"{variant}.log"
    evs = [e for e in _events(f, m.get(f.name, 0)) if e.get("listener") == listener]
    want = ("tls_accepted", "tls_connected", "tls_handshake_failed", "upstream_tls_failed", "peer_rejected",
            "upstream_failed", "conn_error")
    hs = [e for e in evs if e.get("event") in want]
    closed = [e for e in evs if e.get("event") == "conn_closed"]
    refused = [e for e in evs if e.get("event") == "log_field_refused"]
    v = {"events": [e["event"] for e in hs + closed], "log": f"logs/{f.name}",
         "log_bytes": [m.get(f.name, 0), _size(f)]}
    if hs:
        v.update({k: hs[0].get(k) for k in TLS_KEYS if hs[0].get(k) is not None})
        v["event"] = hs[0]["event"]
    if closed:
        v["bytes_out"] = closed[0].get("bytes_out")
    if refused:
        v["log_field_refused"] = len(refused)
    return v


def app_requests(m: dict) -> int:
    f = LOGS / "echo.log"
    return sum(1 for e in _events(f, m.get(f.name, 0)) if "app_request" in e)


# --- peer output parsers -----------------------------------------------------
SIG_NORMAL = {"id-ml-dsa-87": "mldsa87", "id-ml-dsa-65": "mldsa65", "id-ml-dsa-44": "mldsa44",
              "ml-dsa-87": "mldsa87", "ml-dsa-65": "mldsa65", "ml-dsa-44": "mldsa44"}


def parse_sclient(text: str) -> dict:
    p = {}
    if m := re.search(r"Negotiated TLS1\.3 group: (\S+)", text):
        p["group"] = m.group(1)
    elif m := re.search(r"Peer Temp Key: (?:ECDH, )?([A-Za-z0-9]+),", text):  # classical groups print this instead
        p["group"] = {"X25519": "x25519", "X448": "x448", "prime256v1": "secp256r1"}.get(m.group(1), m.group(1))
    if m := re.search(r"Signature type: (\S+)", text):
        p["sigalg"] = m.group(1)
    if m := re.search(r"Verification: (.+)", text):
        p["verify"] = m.group(1).strip()
    p["app_response"] = '"app": "echo"' in text
    if not p["app_response"]:
        errs = [l.strip() for l in text.splitlines() if re.search(r"error|alert|fail", l, re.I)]
        if errs:
            p["error"] = errs[0][:200]
    return p


def parse_curl(text: str) -> dict:
    p = {}
    if m := re.search(r"SSL connection using (TLSv[\d.]+) / (\S+) / (\S+) / (\S+)", text):
        p.update(tls_version=m.group(1), cipher=m.group(2), group=m.group(3),
                 server_key=SIG_NORMAL.get(m.group(4).lower(), m.group(4)))
    if m := re.search(r"verify result: (\d+)", text):
        p["verify"] = "OK" if m.group(1) == "0" else m.group(1)
    elif re.search(r"SSL certificate verify ok\.", text):  # curl builds that print no "verify result" (OQS curl 8.14)
        p["verify"] = "OK"
    p["app_response"] = '"app": "echo"' in text
    if not p["app_response"]:
        errs = [l.strip() for l in text.splitlines() if re.search(r"curl: \(|error|alert", l, re.I)]
        if errs:
            p["error"] = errs[0][:200]
    return p


def parse_chromium(text: str) -> dict:
    """stdin = dump-dom output, then a line 'NETLOG <path under /w>'."""
    p = {"app_response": '"app": "echo"' in text or "&quot;app&quot;: &quot;echo&quot;" in text}
    if m := re.search(r"^NETLOG (\S+)$", text, re.M):
        p.update(_chromium_netlog(W / m.group(1)))
    return p


_GROUP_CP = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024", 0x001D: "x25519",
             0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001E: "x448", 0x0200: "MLKEM512",
             0x0201: "MLKEM768", 0x0202: "MLKEM1024", 0x0100: "ffdhe2048", 0x0101: "ffdhe3072"}
_SIG_CP = {0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384", 0x0603: "ecdsa_secp521r1_sha512",
           0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512",
           0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512",
           0x0807: "ed25519", 0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87"}


def _cp(v, table):
    return table.get(v, f"0x{v:04x}")


def _grease(v: int) -> bool:
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def client_hello(raw: bytes) -> dict:
    """groups / key shares / signature_algorithms of a TLS ClientHello (handshake message bytes)."""
    import struct
    i = 4 + 2 + 32
    i += 1 + raw[i]
    i += 2 + struct.unpack(">H", raw[i:i + 2])[0]
    i += 1 + raw[i]
    end = i + 2 + struct.unpack(">H", raw[i:i + 2])[0]
    i += 2
    out = {}
    while i < end:
        et, ln = struct.unpack(">HH", raw[i:i + 4])
        d = raw[i + 4:i + 4 + ln]
        i += 4 + ln
        if et in (10, 13):
            n = struct.unpack(">H", d[:2])[0]
            vals = [struct.unpack(">H", d[2 + j:4 + j])[0] for j in range(0, n, 2)]
            key, tab = ("offer", _GROUP_CP) if et == 10 else ("sigalgs", _SIG_CP)
            out[key] = [_cp(v, tab) for v in vals if not _grease(v)]
        elif et == 51:
            j, ks = 2, []
            while j < len(d):
                g, l = struct.unpack(">HH", d[j:j + 4])
                if not _grease(g):
                    ks.append(_cp(g, _GROUP_CP))
                j += 4 + l
            out["keyshares"] = ks
    return out


_NET_ERR = {-100: "ERR_CONNECTION_CLOSED", -101: "ERR_CONNECTION_RESET", -107: "ERR_SSL_PROTOCOL_ERROR",
            -113: "ERR_SSL_VERSION_OR_CIPHER_MISMATCH", -202: "ERR_CERT_AUTHORITY_INVALID", -200: "ERR_CERT_COMMON_NAME_INVALID",
            -207: "ERR_CERT_INVALID"}


def _chromium_netlog(path: Path) -> dict:
    """Chromium NetLog: the first ClientHello the browser sent to the sidecar
    (what it offers), and how SSL_CONNECT ended (net_error, or the negotiated
    facts when it succeeded)."""
    import base64
    try:
        txt = path.read_text(errors="replace")
        data = json.loads(txt) if txt.rstrip().endswith("}") else json.loads(txt.rstrip().rstrip(",") + "]}")
    except (OSError, ValueError) as e:
        return {"netlog": f"unreadable ({type(e).__name__})"}
    types = {v: k for k, v in data.get("constants", {}).get("logEventTypes", {}).items()}
    out = {}
    for ev in data.get("events", []):
        t, prm = types.get(ev.get("type")), ev.get("params") or {}
        if t == "SSL_HANDSHAKE_MESSAGE_SENT" and prm.get("type") == 1 and "client_hello" not in out:
            try:
                out["client_hello"] = client_hello(base64.b64decode(prm["bytes"]))
            except (KeyError, ValueError, IndexError):
                out["client_hello"] = "unparsed"
        if t == "SSL_CONNECT" and ev.get("phase") == 2:
            if prm.get("net_error"):
                out["net_error"] = _NET_ERR.get(prm["net_error"], prm["net_error"])
            for k, tab in (("key_exchange_group", _GROUP_CP), ("peer_signature_algorithm", _SIG_CP)):
                if isinstance(prm.get(k), int):
                    out["group" if k.startswith("key") else "sigalg"] = _cp(prm[k], tab)
            if "version" in prm:
                out["tls_version"] = prm["version"]
        if t == "CERT_VERIFIER_JOB" and ev.get("phase") == 2 and prm.get("net_error"):
            out["cert_verify_error"] = _NET_ERR.get(prm["net_error"], prm["net_error"])
    return out


def parse_plain(text: str) -> dict:
    """Firefox: headless gives no handshake facts; stdin is its exit status line."""
    return {"app_response": None, "note": text.strip()[:200]}


PARSERS = {"openssl": parse_sclient, "curl": parse_curl, "oqs-curl": parse_curl, "chromium": parse_chromium,
           "firefox": parse_plain}


# --- evaluating and recording ----------------------------------------------
_ALIASES = {"prime256v1": "secp256r1", "p-256": "secp256r1", "p-384": "secp384r1", "p-521": "secp521r1"}


def _gname(g) -> str:
    """One spelling per group: OpenSSL, nginx ($ssl_curve) and OQS differ in case and P-256's name."""
    g = str(g).lower()
    return _ALIASES.get(g, g)


def _key_of(sigalg) -> str:
    """The key type a signature algorithm needs: mldsa87 -> mldsa87, ecdsa_secp384r1_sha384 -> ec, rsa_* -> rsa."""
    s = str(sigalg).lower()
    if s.startswith(("ecdsa", "id-ecpublickey", "ec")) or s in ("prime256v1", "secp384r1", "secp521r1"):
        return "ec"
    if s.startswith(("rsa", "id-rsa")):
        return "rsa"
    return SIG_NORMAL.get(s, s)


def _sig_notes(side_sig, peer: dict) -> list[str]:
    """The peer's view of the server signature, where the peer reports one, must agree with the sidecar's:
    the signature type (s_client, Chromium NetLog), the certificate key (curl), the shared list (s_server),
    and the peer's chain verification."""
    notes = []
    if peer.get("sigalg") and SIG_NORMAL.get(str(peer["sigalg"]).lower(), peer["sigalg"]) != side_sig:
        notes.append(f"peer saw sigalg {peer['sigalg']}, sidecar logged {side_sig}")
    if peer.get("server_key") and _key_of(peer["server_key"]) != _key_of(side_sig):
        notes.append(f"peer saw a {peer['server_key']} certificate, sidecar logged sigalg {side_sig}")
    if peer.get("shared_sigalgs") is not None and side_sig not in peer["shared_sigalgs"]:
        notes.append(f"sidecar logged sigalg {side_sig}, not in the peer's shared list {peer['shared_sigalgs']}")
    if peer.get("verify") and peer["verify"] not in ("OK", "0 (ok)"):
        notes.append(f"peer verification: {peer['verify']}")
    return notes


def evaluate(exp: dict, sc: dict, peer: dict, direction: str, app_n: int | None) -> tuple[str, str, str]:
    """-> (outcome, result, detail)"""
    ok_ev = "tls_accepted" if direction == "inbound" else "tls_connected"
    sidecar_ok = sc.get("event") == ok_ev
    data_ok = peer.get("app_response")
    if direction == "inbound" and app_n is not None and data_ok is None:
        data_ok = app_n > 0  # no peer-side observation (Firefox): the app saw the request
    if sidecar_ok and data_ok:
        outcome = "connected"
    elif not sidecar_ok and not data_ok:
        outcome = "refused"
    else:
        outcome = "inconsistent"
    notes = []
    if outcome != exp["outcome"]:
        why = [f"{k} {peer[k]}" for k in ("net_error", "cert_verify_error", "error") if peer.get(k)]
        if sc.get("error") or sc.get("reason"):
            why.append(f"sidecar: {sc.get('error') or sc.get('reason')}")
        notes.append(f"expected {exp['outcome']}, got {outcome}" + (f" ({'; '.join(why)})" if why else ""))
    if outcome == "connected" == exp["outcome"]:
        if sc.get("group") != exp["group"]:
            notes.append(f"group {sc.get('group')} != expected {exp['group']}")
        side_sig = sc.get("server_sigalg")
        if exp.get("sigalg") and side_sig != exp["sigalg"]:
            notes.append(f"server sigalg {side_sig} != expected {exp['sigalg']}")
        if peer.get("group") and _gname(peer["group"]) != _gname(sc.get("group")):
            notes.append(f"peer saw group {peer['group']}, sidecar logged {sc.get('group')}")
        notes += _sig_notes(sc.get("server_sigalg"), peer)
    if outcome == "refused" and direction == "inbound" and app_n:
        notes.append(f"app saw {app_n} request(s) on a refused handshake")
    return outcome, ("PASS" if not notes else "FAIL"), "; ".join(notes)


def record(rec: dict) -> None:
    with open(RECORDS, "a") as f:
        f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    s = rec.get("observed", {}).get("sidecar", {})
    print(f"{rec['result']:8} {rec['id']:58} {rec.get('outcome') or '':12} {s.get('group') or '':20} "
          f"{s.get('server_sigalg') or ''} {rec.get('detail') or ''}")


def not_run(cid: str, peer: str, peer_version: str, variant: str, direction: str, offer: str, why: str,
            result: str = "NOT RUN") -> None:
    st = load_state()["variants"].get(variant, {})
    record({"id": cid, "peer": peer, "peer_version": peer_version, "variant": variant, "profile": st.get("profile"),
            "fallback": st.get("fallback"), "path": st.get("path"), "effective": st.get("effective"),
            "direction": direction, "offer": offer, "result": result, "outcome": None, "detail": why})


def case_record(cid, peer, peer_version, variant, direction, offer, exp, sc, pv, app_n, extra=None):
    st = load_state()["variants"][variant]
    outcome, result, detail = evaluate(exp, sc, pv, direction, app_n)
    rec = {"id": cid, "peer": peer, "peer_version": peer_version, "variant": variant, "profile": st["profile"],
           "fallback": st["fallback"], "path": st["path"], "effective": st["effective"], "direction": direction,
           "offer": offer, "expect": exp, "outcome": outcome, "result": result, "detail": detail,
           "observed": {"sidecar": sc, "peer": pv}, "app_requests": app_n}
    rec.update(extra or {})
    record(rec)


def _running(variant: str) -> bool:
    return load_state()["variants"].get(variant, {}).get("status") == "started"


def _eff(variant: str) -> tuple[str, bool]:
    st = load_state()["variants"][variant]
    return st["effective"], st["fallback"]


# --- local peers -----------------------------------------------------------
def _ossl_version() -> str:
    return subprocess.run([OPENSSL, "version"], capture_output=True, text=True).stdout.split()[1]


def _curl_version() -> str:
    return subprocess.run(["curl", "--version"], capture_output=True, text=True).stdout.split()[1]


def run_sclient(port: int, groups: str | None, sigalgs: str | None = None, cert: str | None = None) -> str:
    cmd = [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "localhost", "-CAfile", str(ROOTS),
           "-verify_return_error", "-tls1_3", "-brief", "-ign_eof"]
    if groups:
        cmd += ["-groups", groups]
    if sigalgs:
        cmd += ["-sigalgs", sigalgs]
    if cert:
        cmd += ["-cert", str(PKI / f"{cert}.crt"), "-key", str(PKI / f"{cert}.key")]
    try:
        r = subprocess.run(cmd, input=GET, capture_output=True, timeout=15)
        return (r.stdout + r.stderr).decode(errors="replace") + f"\n[exit {r.returncode}]"
    except subprocess.TimeoutExpired:
        return "[timeout]"


def run_curl(port: int, groups: str | None) -> str:
    cmd = ["curl", "-sS", "-v", "--cacert", str(ROOTS), "--tlsv1.3", "--max-time", "10",
           f"https://localhost:{port}/"]
    if groups:
        cmd[1:1] = ["--curves", groups]
    r = subprocess.run(cmd, capture_output=True, timeout=20)
    return (r.stdout + r.stderr).decode(errors="replace") + f"\n[exit {r.returncode}]"


def inbound_case(cid, peer, pver, variant, offer, peer_model, run, parser):
    v = vinfo(variant)
    if not _running(variant):
        return not_run(cid, peer, pver, variant, "inbound", offer, load_state()["variants"][variant]["why"].strip())
    eff, fb = _eff(variant)
    exp = X.inbound(eff, fb, peer_model)
    m = marks()
    out = run(v[3])
    log = write_peer_log(cid, out)
    sc = sidecar_view(variant, 0, m)
    case_record(cid, peer, pver, variant, "inbound", offer, exp, sc, parser(out), app_requests(m),
                {"peer_log": log})


def plain_fetch(port: int, timeout: float = 15) -> str:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
            s.sendall(GET)
            buf = b""
            while chunk := s.recv(65536):
                buf += chunk
        return buf.decode(errors="replace")
    except OSError as e:
        return f"[plain client: {type(e).__name__}]"


def parse_sserver_page(page: str) -> dict:
    p = {"app_response": "Shared groups" in page or "Ciphers supported" in page}
    if m := re.search(r"Shared groups: (\S+)", page):
        sg = m.group(1).split(":")
        p["shared_groups"] = sg
        if len(sg) == 1:
            p["group"] = sg[0]
    if m := re.search(r"Supported groups: (\S+)", page):
        p["client_offer"] = m.group(1)  # = what the SIDECAR offered as a client
    if m := re.search(r"^Shared Signature Algorithms: (\S+)", page, re.M):
        ss = [_SSERVER_SIG.get(a, SIG_NORMAL.get(a.lower(), a)) for a in m.group(1).split(":")]
        p["shared_sigalgs"] = ss
        if len(ss) == 1:
            p["sigalg"] = ss[0]
    return p


# s_server prints TLS 1.3 sigalgs as KEY+HASH (ECDSA+SHA384 = ecdsa_secp384r1_sha384 in TLS 1.3)
_SSERVER_SIG = {"ECDSA+SHA256": "ecdsa_secp256r1_sha256", "ECDSA+SHA384": "ecdsa_secp384r1_sha384",
                "ECDSA+SHA512": "ecdsa_secp521r1_sha512", "RSA-PSS+SHA256": "rsa_pss_rsae_sha256",
                "RSA-PSS+SHA384": "rsa_pss_rsae_sha384", "RSA-PSS+SHA512": "rsa_pss_rsae_sha512",
                "Ed25519": "ed25519", "RSA+SHA256": "rsa_pkcs1_sha256"}


def outbound_sserver_case(cid, variant, offer, pver):
    v = vinfo(variant)
    if not _running(variant):
        return not_run(cid, "openssl s_server", pver, variant, "outbound", offer,
                       load_state()["variants"][variant]["why"].strip())
    eff, fb = _eff(variant)
    prof = load_state()["variants"][variant]["profile"]
    if prof == "cnsa2":
        ident = ["-cert", str(PKI / "server-mldsa87.crt"), "-key", str(PKI / "server-mldsa87.key"),
                 "-dcert", str(PKI / "server-p384.crt"), "-dkey", str(PKI / "server-p384.key")]
        sig = "mldsa87"
    else:  # a web server today: a classical ECDSA P-256 certificate only
        ident = ["-cert", str(PKI / "server-p256.crt"), "-key", str(PKI / "server-p256.key")]
        sig = "ecdsa_secp256r1_sha256"
    tiers = X.OPENSSL_DEFAULT_SERVER_TIERS if offer == "default" else ((offer,),)
    exp = X.outbound(eff, fb, tiers, sig)
    cmd = [OPENSSL, "s_server", "-accept", f"127.0.0.1:{v[5]}", "-tls1_3", "-www", *ident]
    if offer != "default":
        cmd += ["-groups", offer]
    srv = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    try:
        _wait_port(v[5])
        m = marks()
        page = plain_fetch(v[4])
        sc = sidecar_view(variant, 1, m)
    finally:
        reap(srv)
    pv = parse_sserver_page(page)
    log = write_peer_log(cid, page)
    case_record(cid, "openssl s_server", pver, variant, "outbound", offer, exp, sc, pv, None,
                {"peer_log": log, "peer_server_sigalg": sig})


def _wait_port(port: int, timeout: float = 10) -> None:
    t = time.monotonic() + timeout
    while time.monotonic() < t:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return
        except OSError:
            time.sleep(0.1)


def local(args) -> int:
    only = set(args[args.index("--only") + 1].split(",")) if "--only" in args else {"openssl", "curl", "sserver",
                                                                                   "mtls", "cf"}
    ov, cv = _ossl_version(), _curl_version()
    names = [v[0] for v in VARIANTS]
    for variant in names:
        for offer in X.OFFERS + ("default",):
            model = X.OPENSSL_DEFAULT if offer == "default" else X.single(offer)
            g = None if offer == "default" else offer
            if "openssl" in only:
                inbound_case(f"local/openssl-s_client/{variant}/inbound/{offer}", "openssl s_client", ov, variant,
                             offer, model, lambda port, g=g: run_sclient(port, g), parse_sclient)
            if "curl" in only:
                inbound_case(f"local/curl/{variant}/inbound/{offer}", "curl (OpenSSL)", f"{cv} / OpenSSL {ov}",
                             variant, offer, model, lambda port, g=g: run_curl(port, g), parse_curl)
            if "sserver" in only:
                outbound_sserver_case(f"local/openssl-s_server/{variant}/outbound/{offer}", variant, offer, ov)
    if "mtls" in only:
        for cert, offer in (("client-known", "SecP384r1MLKEM1024"), ("client-known", "default"),
                            ("client-unknown", "SecP384r1MLKEM1024")):
            model = X.OPENSSL_DEFAULT if offer == "default" else X.single(offer)
            cid = f"local/openssl-s_client-mtls/{MTLS[0]}/inbound/{offer}/{cert}"
            if not _running(MTLS[0]):
                not_run(cid, "openssl s_client (client cert)", ov, MTLS[0], "inbound", offer,
                        load_state()["variants"][MTLS[0]]["why"])
                continue
            eff, fb = _eff(MTLS[0])
            exp = X.inbound(eff, fb, model)
            if cert == "client-unknown" and exp["outcome"] == "connected":
                exp = {"outcome": "refused", "group": None, "sigalg": None, "why": "client pin not in allowed_peers (FC3)"}
            m = marks()
            out = run_sclient(MTLS[3], None if offer == "default" else offer, cert=cert)
            sc = sidecar_view(MTLS[0], 0, m)
            # a pin refusal happens AFTER a completed handshake: the client may see "connected" with no app data
            case_record(cid, "openssl s_client (client cert)", ov, MTLS[0], "inbound", offer, exp, sc,
                        parse_sclient(out), app_requests(m))
    if "cf" in only:
        cf_emulation(ov)
    return 0


def cf_emulation(ov: str) -> None:
    """Cloudflare-shaped probes (F8): exactly one group each, TLS 1.3, classical
    sigalgs, against every variant. Then the AKE outcome per variant."""
    for variant in [v[0] for v in VARIANTS]:
        acc = {}
        for g in X.CF_PROBES:
            cid = f"cf-emul/openssl-s_client/{variant}/inbound/{g}"
            model = X.single(g, sigalgs_pq=False)
            inbound_case(cid, "Cloudflare-shaped probe (openssl s_client)", ov, variant, g, model,
                         lambda port, g=g: run_sclient(port, g, sigalgs=X.CF_SIGALGS), parse_sclient)
            last = json.loads(RECORDS.read_text().splitlines()[-1])
            acc[g] = last.get("outcome") == "connected"
        if not _running(variant):
            not_run(f"cf-emul/ake-outcome/{variant}", "Cloudflare AKE (emulated)", "F8", variant, "inbound", "AKE order",
                    load_state()["variants"][variant]["why"].strip())
            continue
        eff, fb = _eff(variant)
        want = X.cf_ake({g: X.inbound(eff, fb, X.single(g, False))["outcome"] == "connected" for g in X.CF_PROBES})
        got = X.cf_ake(acc)
        st = load_state()["variants"][variant]
        record({"id": f"cf-emul/ake-outcome/{variant}", "peer": "Cloudflare AKE (emulated)", "peer_version": "F8",
                "variant": variant, "profile": st["profile"], "fallback": st["fallback"], "path": st["path"],
                "effective": eff, "direction": "inbound", "offer": "AKE order " + ">".join(X.CF_PROBES),
                "expect": {"ake_group": want}, "outcome": got or "no group: all TLS 1.3 to origin fail",
                "result": "PASS" if got == want else "FAIL", "detail": "" if got == want else f"expected {want}",
                "observed": {"sidecar": {"group": got}, "probes": acc}})


# --- external peers (driven by run-local.sh) -------------------------------
def begin(args) -> int:
    (W / "marks").mkdir(exist_ok=True)
    (W / "marks" / args[0].replace("/", "_")).write_text(json.dumps(marks()))
    return 0


def end(args) -> int:
    cid, peer, variant, offer = args[:4]
    kind = args[args.index("--parser") + 1]
    pver = args[args.index("--peer-version") + 1] if "--peer-version" in args else ""
    mname = args[args.index("--model") + 1] if "--model" in args else None
    model = getattr(X, mname) if mname and mname != "observed" else X.single(offer)
    text = sys.stdin.read()
    log = write_peer_log(cid, text)
    if not _running(variant):
        return not_run(cid, peer, pver, variant, "inbound", offer, load_state()["variants"][variant]["why"].strip()) or 0
    m = json.loads((W / "marks" / cid.replace("/", "_")).read_text())
    eff, fb = _eff(variant)
    pv = PARSERS[kind](text)
    ch = pv.get("client_hello")
    if "--model" in args and args[args.index("--model") + 1] == "observed":
        if not isinstance(ch, dict) or not ch.get("offer"):
            return not_run(cid, peer, pver, variant, "inbound", offer, "no ClientHello in the NetLog") or 0
        model = {"offer": tuple(ch["offer"]), "keyshares": tuple(ch.get("keyshares", ())),
                 "sigalgs_pq": any(a.startswith("mldsa") for a in ch.get("sigalgs", ()))}
    exp = X.inbound(eff, fb, model)
    sc = sidecar_view(variant, 0, m, settle=1.0)
    case_record(cid, peer, pver, variant, "inbound", offer, exp, sc, pv, app_requests(m),
                {"peer_log": log, "peer_model": model if isinstance(model, dict) else None})
    if isinstance(ch, dict) and ch.get("offer"):
        offer_check(peer, pver, ch)
    return 0


def offer_check(peer: str, pver: str, ch: dict) -> None:
    """Once per browser build: what it offered, against what the ICD assumes of
    browsers (F5: X25519MLKEM768 first, with a key share; I-2: browsers do not
    accept ML-DSA web certs, so they offer no ML-DSA sigalg)."""
    st = load_state()
    key = f"offer:{peer.split()[0]}:{pver}"
    if key in st.setdefault("done", []):
        return
    st["done"].append(key)
    save_state(st)
    notes = []
    if not ch.get("offer") or ch["offer"][0] != "X25519MLKEM768" or "X25519MLKEM768" not in ch.get("keyshares", []):
        notes.append("X25519MLKEM768 is not the first group with a key share (F5)")
    pq = [a for a in ch.get("sigalgs", []) if a.startswith("mldsa")]
    if pq:
        notes.append("offers ML-DSA signature algorithms " + ",".join(pq) + ": the ICD I-2 premise that browsers do not "
                     "accept ML-DSA web certs does not hold for this build (a listener with a PQ slot serves it the ML-DSA cert)")
    record({"id": f"browser/{peer.split()[0].lower()}/client-hello", "peer": peer, "peer_version": pver, "variant": None,
            "direction": "inbound", "offer": "browser default", "result": "PASS" if not notes else "FAIL",
            "outcome": "observed", "detail": "; ".join(notes),
            "expect": {"offer_first": "X25519MLKEM768", "mldsa_sigalgs": False}, "observed": {"peer": ch}})


def fetch_out(args) -> int:
    """Outbound through VARIANT to an external server already on the peer port.
    The server's page reports what IT negotiated (nginx: $ssl_curve)."""
    cid, peer, variant, offer, sig = args[:5]
    pver = args[args.index("--peer-version") + 1] if "--peer-version" in args else ""
    if not _running(variant):
        return not_run(cid, peer, pver, variant, "outbound", offer, load_state()["variants"][variant]["why"].strip()) or 0
    v = vinfo(variant)
    eff, fb = _eff(variant)
    exp = X.outbound(eff, fb, ((offer,),), sig)
    _wait_port(v[5])
    m = marks()
    page = plain_fetch(v[4])
    sc = sidecar_view(variant, 1, m)
    pv = {"app_response": "oqs-peer" in page}
    if mm := re.search(r"curve=(\S*) proto=(\S*) cipher=(\S*)", page):
        pv.update(group=mm.group(1) or None, tls_version=mm.group(2), cipher=mm.group(3))
    log = write_peer_log(cid, page)
    case_record(cid, peer, pver, variant, "outbound", offer, exp, sc, pv, None,
                {"peer_log": log, "peer_server_sigalg": sig})
    return 0


def skip(args) -> int:
    """lab.py skip ID PEER VARIANT DIRECTION OFFER REASON..."""
    cid, peer, variant, direction, offer = args[:5]
    not_run(cid, peer, "", variant, direction, offer, " ".join(args[5:]), result="SKIP")
    return 0


if __name__ == "__main__":
    cmd, rest = sys.argv[1], sys.argv[2:]
    sys.exit({"setup": setup, "stop": stop, "local": local, "begin": begin, "end": end, "fetch-out": fetch_out,
              "skip": skip}[cmd](rest) or 0)
