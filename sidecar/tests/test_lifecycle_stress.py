"""S5 named risk: a reload race that briefly fails open or mixes generations.

10k handshakes during 100 reloads against a real sidecar process. Two
generation shapes alternate, and each is identifiable from the client side:

  A (odd generations)   server cert rot-a, allowed_peers = {client-known}
  B (even generations)  server cert rot-c, allowed_peers = {client-unknown}

A client that is relayed must have seen the server cert of the SAME shape that
pins its own identity: known + rot-a, or unknown + rot-c. A relayed known
client that saw rot-c (or an unknown one that saw rot-a) would be a handshake
that used one generation's context and another's pins (mixed), or a pin set
that was briefly empty or wrong (fail open). I-5's tls_accepted carries no
generation field, so the server cert seen by the client is the generation
marker. Every accepted connection must end in exactly one of conn_closed,
peer_revoked (pin removed while the handshake was in flight) or upstream_failed.

The server-side checks read the log once every accepted connection has
logged its end (bounded wait, _settled_logs): a client returns before the
sidecar logs conn_closed.

LSC_S5_STRESS_HANDSHAKES / LSC_S5_STRESS_RELOADS change the counts (default
10000 / 100). LSC_S5_PROOF_DIR=<dir> writes stress-summary.json there.
"""
from __future__ import annotations

import json
import os
import random
import threading
import time
from collections import Counter
from pathlib import Path

from test_lifecycle_common import config, env, inbound, install, pki, request, write_atomic  # noqa: F401

N = int(os.environ.get("LSC_S5_STRESS_HANDSHAKES", "10000"))
R = int(os.environ.get("LSC_S5_STRESS_RELOADS", "100"))
THREADS = 8
END_EVENTS = ("conn_closed", "upstream_failed", "peer_revoked")
SETTLE_TIMEOUT = 60.0  # seconds; bounded, so a connection that really never ends still fails below


def _settled_logs(sc) -> list[dict]:
    """The server log once every tls_accepted connection has an end event, or
    after SETTLE_TIMEOUT. A client thread returns as soon as it has its echo
    and has closed its socket; the sidecar logs conn_closed only after the
    peer EOF has crossed both pumps and the upstream has closed. Under QEMU
    (C2 ARM64, round 5) the last links' conn_closed landed ~1.1 s after the
    client threads joined, with closed_by=peer and full byte counts: reading
    the log right away reported them as "never ended". The wait does not
    weaken the check: a link with no end event after the timeout still fails."""
    deadline = time.time() + SETTLE_TIMEOUT
    while True:
        recs = sc.logs()
        accepted = {r["conn"] for r in recs if r["event"] == "tls_accepted"}
        ended = {r["conn"] for r in recs if r["event"] in END_EVENTS}
        if accepted <= ended or time.time() >= deadline:
            return recs
        time.sleep(0.1)


def test_handshakes_during_reloads_never_mix_or_fail_open(env):
    pki, d = env.pki, env.d
    install(pki, "rot-a", d, "a")
    install(pki, "rot-c", d, "c")
    (d / "pins-a.txt").write_text(f"{pki.pin('client-known.crt')}\n")
    (d / "pins-c.txt").write_text(f"{pki.pin('client-unknown.crt')}\n")
    trust = [str(pki["root-mldsa87.crt"])]
    shape = {
        "A": config(d, inbound(d, pki, cert=f"{d}/a.crt", key=f"{d}/a.key", trust=trust,
                               allowed_peers=str(d / "pins-a.txt"))),
        "B": config(d, inbound(d, pki, cert=f"{d}/c.crt", key=f"{d}/c.key", trust=trust,
                               allowed_peers=str(d / "pins-c.txt"))),
    }
    sc = env.run(shape["A"])
    cfg = Path(sc.proc.args[sc.proc.args.index("--config") + 1])
    addr = f"unix:{d}/in.sock"
    pin_a, pin_c = pki.pin("rot-a.crt"), pki.pin("rot-c.crt")
    results: list[tuple[str, str | None, bool]] = []
    lock = threading.Lock()
    done = threading.Event()
    reload_errors: list[str] = []

    def client(seed: int) -> None:
        rng = random.Random(seed)
        while True:
            with lock:
                if len(results) >= N:
                    return
                results.append(("pending", None, False))
                slot = len(results) - 1
            who = rng.choice(("client-known", "client-unknown"))
            r = request(addr, pki, client=who, payload=b"x" * rng.randint(1, 64))
            results[slot] = (who, r["pin"], r["relayed"])

    def reloader() -> None:
        outcomes = 0
        for i in range(1, R + 1):
            while len(results) < i * N // (R + 1) and not done.is_set():
                time.sleep(0.002)
            write_atomic(cfg, shape["B" if i % 2 else "A"])
            sc.sighup()
            deadline = time.time() + 20
            while time.time() < deadline:
                text = sc.text()
                n = text.count('"event":"reload_ok"') + text.count('"event":"reload_failed"') + \
                    text.count('"event":"reload_requires_restart"')
                if n > outcomes:
                    outcomes = n
                    break
                time.sleep(0.005)
            else:
                reload_errors.append(f"reload {i}: no outcome")
                return

    t0 = time.time()
    rl = threading.Thread(target=reloader)
    rl.start()
    workers = [threading.Thread(target=client, args=(k,)) for k in range(THREADS)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    done.set()
    rl.join()
    elapsed = time.time() - t0
    assert not reload_errors, reload_errors

    recs = _settled_logs(sc)
    oks =[r for r in recs if r["event"] == "reload_ok"]
    assert [r["generation"] for r in oks] == list(range(2, R + 2)), "generations must rise by one per reload"
    assert not [r for r in recs if r["event"] in ("reload_failed", "reload_requires_restart")]

    bad = []
    stats = Counter()
    for who, pin, relayed in results:
        assert who != "pending"
        if pin is not None:
            assert pin in (pin_a, pin_c), "a handshake saw a cert of no generation"
            stats[f"handshake:{'A' if pin == pin_a else 'B'}"] += 1
        if relayed:
            want = pin_a if who == "client-known" else pin_c
            stats[f"relayed:{who}"] += 1
            if pin != want:
                bad.append((who, "A" if pin == pin_a else "B"))
        else:
            stats[f"refused:{who}"] += 1
    assert not bad, f"{len(bad)} relayed connections mixed generations / failed open: {bad[:10]}"
    assert len(results) == N and stats["relayed:client-known"] > 0 and stats["relayed:client-unknown"] > 0, stats

    # server side: every accepted connection ends exactly one way
    accepted = {r["conn"] for r in recs if r["event"] == "tls_accepted"}
    ended = Counter()
    for r in recs:
        if r["event"] in END_EVENTS:
            ended[r["conn"]] += 1
    revoked_inflight = {r["conn"] for r in recs if r["event"] == "peer_revoked"} - \
        {r["conn"] for r in recs if r["event"] == "conn_closed"}
    assert all(ended[c] >= 1 for c in accepted), "an accepted connection never ended"
    assert not [c for c in accepted if ended[c] > 2]
    relayed_server = sum(1 for r in recs if r["event"] == "conn_closed")
    # Upstream dials = relayed links + links revoked while their dial was in flight (closed right
    # after the dial, before any byte). Never more than that.
    assert relayed_server <= env.echo.connections <= relayed_server + len(revoked_inflight), \
        (env.echo.connections, relayed_server, len(revoked_inflight))
    assert len(accepted) == relayed_server + len(revoked_inflight) + \
        sum(1 for r in recs if r["event"] == "upstream_failed")
    rejected = sum(1 for r in recs if r["event"] == "peer_rejected")
    summary = {"handshakes_requested": N, "reloads": R, "threads": THREADS, "seconds": round(elapsed, 1),
               "client": dict(stats), "server": {"tls_accepted": len(accepted), "conn_closed": relayed_server,
                                                  "peer_revoked_in_flight": len(revoked_inflight),
                                                  "upstream_dials": env.echo.connections,
                                                  "peer_revoked_total": sum(1 for r in recs
                                                                            if r["event"] == "peer_revoked"),
                                                  "peer_rejected": rejected,
                                                  "tls_handshake_failed": sum(1 for r in recs if r["event"] ==
                                                                              "tls_handshake_failed")},
               "generations": [oks[0]["generation"], oks[-1]["generation"]], "mixed_or_fail_open": len(bad)}
    if os.environ.get("LSC_S5_PROOF_DIR"):
        Path(os.environ["LSC_S5_PROOF_DIR"], "stress-summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps(summary))
