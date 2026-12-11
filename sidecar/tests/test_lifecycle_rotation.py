"""S5 rotation proof with real client software: OpenSSL `s_client` sessions
held open through the sidecar (ICD I-9 "rotation without dropping the link").

Two long-lived `openssl s_client` links (client-known, client-unknown) read a
counter the upstream app streams. Then: 3 cert rotations (each a new SPKI pin
for new handshakes, seen by a fresh `s_client`), 1 invalid rotation (the
previous cert keeps serving, /about last_reload=failed), and a pin removal
that closes exactly the revoked peer's link. Both links' counters keep rising
throughout and neither gets a conn_closed until the revocation.

This is the wave-1 half of results/s5/ROTATION.md. The packet's version with
S3's mosquitto subscriber and a psql session runs after S3 merges (S3 owns
sidecar/legacy/). LSC_S5_PROOF_DIR=<dir> writes rotation-transcript.json.
"""
from __future__ import annotations

import json
import os
import re
import ssl
import subprocess
import threading
import time
from pathlib import Path

import pytest

from fixtures.pki import openssl_cli
from test_lifecycle_common import (_addr, _start, about, env, inbound, install, pki, ready,  # noqa: F401
                                   reload_and_wait)


class SClient:
    """`openssl s_client` held open; stdout lines are the streamed counter."""

    def __init__(self, exe: str, sock: str, pki, client: str):
        self.p = subprocess.Popen([exe, "s_client", "-unix", sock, "-CAfile", str(pki["root-mldsa87.crt"]),
                                   "-servername", "sidecar", "-groups", "SecP384r1MLKEM1024", "-verify_return_error",
                                   "-cert", str(pki[f"{client}.crt"]), "-key", str(pki[f"{client}.key"]), "-quiet"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.last = 0
        self.exited = threading.Event()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        for ln in self.p.stdout:
            if ln.strip().isdigit():
                self.last = int(ln)
        self.exited.set()

    def rising(self, timeout: float = 5.0) -> bool:
        a = self.last
        end = time.time() + timeout
        while time.time() < end:
            if self.last >= a + 2:
                return True
            time.sleep(0.05)
        return False

    def stop(self) -> None:
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()


def one_shot_pin(exe: str, sock: str, pki) -> str:
    """A fresh s_client handshake; the SHA-384 SPKI pin of the cert it got."""
    r = subprocess.run([exe, "s_client", "-unix", sock, "-CAfile", str(pki["root-mldsa87.crt"]), "-servername",
                        "sidecar", "-groups", "SecP384r1MLKEM1024", "-verify_return_error", "-showcerts",
                        "-cert", str(pki["client-known.crt"]), "-key", str(pki["client-known.key"])],
                       input=b"", capture_output=True, timeout=20)
    m = re.search(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", r.stdout, re.S)
    assert m, r.stdout[-500:] + r.stderr[-500:]
    from lattice_sidecar import der
    return der.spki_pin(ssl.PEM_cert_to_DER_cert(m.group(0).decode()))


@pytest.mark.skipif(not openssl_cli(), reason="no OpenSSL >= 3.5 CLI")
def test_s_client_links_survive_three_rotations_and_one_invalid_then_one_revoked(env):
    exe = openssl_cli()
    pki, d = env.pki, env.d
    pins = d / "pins.txt"
    pins.write_text(f"{pki.pin('client-known.crt')} known\n{pki.pin('client-unknown.crt')} other\n")
    sc = _start(env, inbound(d, pki, upstream="ctr.sock", trust=[str(pki["root-mldsa87.crt"])],
                             allowed_peers=str(pins)))
    sock = str(d / "in.sock")
    steps = []
    links = {}
    try:
        for who in ("client-known", "client-unknown"):
            links[who] = SClient(exe, sock, pki, who)
            assert links[who].rising(), who
        conn = {who: c["conn"] for who, c in zip(("client-known", "client-unknown"), sc.events("tls_accepted"))}
        assert len(conn) == 2
        expect = {"rot-a": pki.pin("rot-a.crt"), "rot-b": pki.pin("rot-b.crt"), "rot-c": pki.pin("rot-c.crt")}
        p0 = one_shot_pin(exe, sock, pki)
        assert p0 == expect["rot-a"]
        steps.append({"step": "start", "generation": 1, "new_handshake_pin": p0[:16],
                      "counters": {w: l.last for w, l in links.items()}})
        for src in ("rot-c", "rot-b", "rot-c"):
            install(pki, src, d)
            out = reload_and_wait(sc)
            assert out["event"] == "reload_ok", out
            pin = one_shot_pin(exe, sock, pki)
            assert pin == expect[src], src
            for w, l in links.items():
                assert l.rising() and not l.exited.is_set(), (src, w)
            assert not [e for e in sc.events("conn_closed") if e["conn"] in conn.values()]
            steps.append({"step": f"rotate to {src}", "reload": out["event"], "generation": out["generation"],
                          "new_handshake_pin": pin[:16], "counters": {w: l.last for w, l in links.items()}})
        install(pki, "server-mismatch", d)
        out = reload_and_wait(sc)
        assert out["event"] == "reload_failed", out
        pin = one_shot_pin(exe, sock, pki)
        assert pin == expect["rot-c"], "the invalid rotation changed the serving cert"
        a = about(sc)
        assert a["last_reload"] == "failed" and a["generation"] == 4
        assert ready(sc)[0] == 200
        for w, l in links.items():
            assert l.rising(), w
        steps.append({"step": "invalid rotation (cert with another key)", "reload": out["event"],
                      "error": out["error"], "generation": a["generation"], "last_reload": a["last_reload"],
                      "new_handshake_pin": pin[:16], "counters": {w: l.last for w, l in links.items()}})
        install(pki, "rot-c", d)  # repair, then revoke one peer
        pins.write_text(f"{pki.pin('client-known.crt')} known\n")
        out = reload_and_wait(sc)
        assert out["event"] == "reload_ok" and "listener[0].allowed_peers" in out["changed"], out
        assert links["client-unknown"].exited.wait(5), "the revoked peer's s_client is still connected"
        revs = sc.events("peer_revoked")
        assert [r["conn"] for r in revs] == [conn["client-unknown"]]
        closed = sc.wait_event("conn_closed", conn=conn["client-unknown"])
        assert closed["closed_by"] == "reload_revoked"
        assert links["client-known"].rising() and not links["client-known"].exited.is_set()
        assert not sc.events("conn_closed", conn=conn["client-known"])
        steps.append({"step": "pin of client-unknown removed", "reload": out["event"], "generation": out["generation"],
                      "peer_revoked": len(revs), "closed_by": closed["closed_by"],
                      "counters": {w: l.last for w, l in links.items()},
                      "client-known still up": not links["client-known"].exited.is_set()})
    finally:
        for l in links.values():
            l.stop()
    if os.environ.get("LSC_S5_PROOF_DIR"):
        Path(os.environ["LSC_S5_PROOF_DIR"], "rotation-transcript.json").write_text(
            json.dumps({"openssl": subprocess.run([exe, "version"], capture_output=True, text=True).stdout.strip(),
                        "steps": steps}, indent=1) + "\n")
        Path(os.environ["LSC_S5_PROOF_DIR"], "rotation-sidecar.log").write_text(sc.text())
