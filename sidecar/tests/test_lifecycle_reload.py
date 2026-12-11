"""S5: reload and rotation (ICD I-9), against a real sidecar process.

Every reloadable field, every restart-only field, partial failure (the second
listener's new cert is bad, so the first listener must not change either),
generation numbers in /ready and /about, live links kept across rotations,
the file watch (off by default), and the planted-secret check on the SIGHUP
path (I-4). v1 config keys that only S1's schema accepts (`max_connection_age`,
`crypto_profile`, `classical_fallback`, `[profile.*]`, `[reload]`) are tested
with `v1_change("S1")`: strict expected failures until S1 merges.
"""
from __future__ import annotations

import asyncio
import json
import random
import re
import shutil
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from fixtures import secrets as planted
from test_lifecycle_common import (HYBRID, Link, _addr, _rewrite, _start, env, pki, about, config, inbound, install, ready, reload_and_wait, request,
                                   short_dir, start, tls_connect, write_atomic)


# ------------------------------------------------------------------ rotation

def test_three_rotations_keep_live_link_new_handshakes_get_new_cert(env):
    """I-9 acceptance item: a live link keeps passing data across 3 cert
    rotations (no conn_closed), new handshakes see the new SPKI pin, and an
    invalid rotation leaves the previous cert serving with last_reload=failed."""
    pki = env.pki
    lst = inbound(env.d, pki, upstream="ctr.sock")
    sc = _start(env, lst)
    link = env.link(_addr(env))
    assert link.rising()
    pins = {"rot-a": pki.pin("rot-a.crt"), "rot-b": pki.pin("rot-b.crt"), "rot-c": pki.pin("rot-c.crt")}
    assert pins["rot-a"] == pins["rot-b"] != pins["rot-c"]  # b re-issues a's key
    seen = [tls_connect(_addr(env), pki)[1]["pin"]]
    assert seen[0] == pins["rot-a"]
    for gen, src in enumerate(("rot-c", "rot-b", "rot-c"), start=2):
        install(pki, src, env.d)
        out = reload_and_wait(sc)
        assert out["event"] == "reload_ok" and out["generation"] == gen, out
        assert "listener[0].cert" in out["changed"] and "listener[0].key" in out["changed"], out
        t, facts = tls_connect(_addr(env), pki)
        t.close()
        assert facts["pin"] == pins[src], (src, facts)
        assert link.rising(), f"live link stalled after rotation to {src}"
        assert ready(sc) == (200, {"ready": True, "generation": gen})
    # an invalid rotation: a cert with someone else's key
    install(pki, "server-mismatch", env.d)
    out = reload_and_wait(sc)
    assert out["event"] == "reload_failed" and out["generation"] == 4, out
    t, facts = tls_connect(_addr(env), pki)
    t.close()
    assert facts["pin"] == pins["rot-c"], "an invalid rotation must leave the previous cert serving"
    a = about(sc)
    assert a["generation"] == 4 and a["last_reload"] == "failed"
    assert ready(sc) == (200, {"ready": True, "generation": 4}), "a failed reload does not flip /ready (I-5)"
    assert link.rising()
    link_conn = sc.events("tls_accepted", listener=0)[0]["conn"]  # the link was the first connection
    assert not sc.events("conn_closed", conn=link_conn), "the live link was closed"


def test_classical_slot_rotation(env):
    pki = env.pki
    lst = inbound(env.d, pki, profile="hybrid", classical_cert=f"{env.d}/cl.crt", classical_key=f"{env.d}/cl.key")
    install(pki, "server-p384", env.d, "cl")
    sc = _start(env, lst)
    kw = dict(groups="secp384r1", sigalgs="ecdsa_secp384r1_sha384", ca="root-p384.crt")
    t, before = tls_connect(_addr(env), pki, **kw)
    t.close()
    assert before["pin"] == pki.pin("server-p384.crt")
    install(pki, "s5-p384-b", env.d, "cl")
    out = reload_and_wait(sc)
    assert out["event"] == "reload_ok", out
    assert set(out["changed"]) >= {"listener[0].classical_cert", "listener[0].classical_key"}, out
    t, after = tls_connect(_addr(env), pki, **kw)
    t.close()
    assert after["pin"] == pki.pin("s5-p384-b.crt")
    t, pq = tls_connect(_addr(env), pki)  # the PQ slot is untouched
    t.close()
    assert pq["pin"] == pki.pin("rot-a.crt")


def test_trust_change_applies_to_new_handshakes_only(env):
    """I-9: a trust change does not re-verify live connections (v1)."""
    pki = env.pki
    lst = inbound(env.d, pki, upstream="ctr.sock", trust=[str(pki["root-mldsa87.crt"])])
    sc = _start(env, lst)
    link = env.link(_addr(env), client="client-known")
    assert link.rising()
    assert request(_addr(env), pki, client="client-known")["relayed"]
    lst["trust"] = [str(pki["s5-root2.crt"])]
    _rewrite(env, lst)
    out = reload_and_wait(sc)
    assert out["event"] == "reload_ok" and out["changed"] == ["listener[0].trust"], out
    t, f = tls_connect(_addr(env), pki, client="client-known")
    if t is not None:  # TLS 1.3: the client may see the server's alert only on first read
        try:
            t.sendall(b"x")
            assert not t.recv(10)
        except OSError:
            pass
        t.close()
    sc.wait_event("tls_handshake_failed", listener=0)
    assert request(_addr(env), pki, client="s5-client2")["relayed"]
    assert link.rising(), "a trust change must not drop a live link (I-9)"
    assert not sc.events("peer_revoked")


def test_pin_added_and_removed(env):
    pki = env.pki
    both = env.d / "pins.txt"
    lst = inbound(env.d, pki, trust=[str(pki["root-mldsa87.crt"])], allowed_peers=str(both))
    sc = _start(env, lst)
    assert request(_addr(env), pki, client="client-unknown")["relayed"] is False
    both.write_text(both.read_text() + f"{pki.pin('client-unknown.crt')} unknown\n")
    out = reload_and_wait(sc)
    assert out["event"] == "reload_ok" and out["changed"] == ["listener[0].allowed_peers"], out
    assert request(_addr(env), pki, client="client-unknown")["relayed"] is True
    assert about(sc)["listeners"][0]["pinned_peers"] == 2


def test_handshake_timeout_and_name_reload(env):
    pki = env.pki
    lst = inbound(env.d, pki)
    sc = _start(env, lst)
    assert about(sc)["listeners"][0]["handshake_timeout"] == 10.0
    lst.update(handshake_timeout=3, name="renamed")
    _rewrite(env, lst)
    out = reload_and_wait(sc)
    assert out["event"] == "reload_ok", out
    assert sorted(out["changed"]) == ["listener[0].handshake_timeout", "listener[0].name"], out
    assert about(sc)["listeners"][0]["handshake_timeout"] == 3.0
    assert request(_addr(env), pki)["relayed"]


def test_sighup_with_nothing_changed_is_a_new_generation(env):
    sc = _start(env, inbound(env.d, env.pki))
    out = reload_and_wait(sc)
    assert out == {**out, "event": "reload_ok", "generation": 2, "trigger": "sighup", "changed": []}
    started = sc.events("reload_started")
    assert started and started[-1]["generation"] == 2 and started[-1]["trigger"] == "sighup"


# ------------------------------------------------------------- restart-only

def _outbound(env, **kw):
    base = {"name": "out", "mode": "outbound", "listen": f"unix:{env.d}/out.sock", "upstream": f"unix:{env.d}/in.sock",
            "server_name": "sidecar", "profile": "pqc-only", "trust": [str(env.pki["root-mldsa87.crt"])]}
    base.update(kw)
    return base


RESTART_CASES = {
    "listen": lambda e, l: l.update(listen=f"unix:{e.d}/moved.sock"),
    "upstream": lambda e, l: l.update(upstream=f"unix:{e.d}/ctr.sock"),
    "mode": lambda e, l: l.update(mode="outbound", trust=[str(e.pki["root-mldsa87.crt"])], server_name="sidecar",
                                  cert=None, key=None),
    "profile": lambda e, l: l.update(profile="hybrid"),
    "hybrid": lambda e, l: l.update(hybrid=True),  # v0 spelling; reported as the profile it maps to
}


@pytest.mark.parametrize("field", sorted(RESTART_CASES))
def test_restart_only_field_refused(env, field):
    pki = env.pki
    lst = inbound(env.d, pki)
    sc = _start(env, lst)
    RESTART_CASES[field](env, lst)
    _rewrite(env, lst)
    out = reload_and_wait(sc)
    want = "listener[0].profile" if field == "hybrid" else f"listener[0].{field}"
    assert out["event"] == "reload_requires_restart" and want in out["changed"], out
    assert out["generation"] == 1
    assert ready(sc) == (200, {"ready": True, "generation": 1})
    assert about(sc)["last_reload"] == "failed"
    assert request(_addr(env), pki)["relayed"], "the previous generation keeps serving"


def test_restart_only_server_name(env):
    pki = env.pki
    sc = _start(env, inbound(env.d, pki), _outbound(env))
    _rewrite(env, inbound(env.d, pki), _outbound(env, server_name="localhost"))
    out = reload_and_wait(sc)
    assert out["event"] == "reload_requires_restart" and out["changed"] == ["listener[1].server_name"], out


@pytest.mark.parametrize("what", ["add", "remove", "admin"])
def test_restart_only_listener_set_and_admin(env, what):
    pki = env.pki
    a, b = inbound(env.d, pki), inbound(env.d, pki, name="in2")
    sc = _start(env, a, b)
    if what == "add":
        _rewrite(env, a, b, inbound(env.d, pki, name="in3"))
    elif what == "remove":
        _rewrite(env, a)
    else:
        _rewrite(env, a, b, admin="admin2.sock")
    out = reload_and_wait(sc)
    assert out["event"] == "reload_requires_restart", out
    assert out["changed"] == (["admin"] if what == "admin" else ["listeners"]), out
    assert request(_addr(env, "in2"), pki)["relayed"]


# ----------------------------------------------------------- partial failure

def test_partial_failure_second_listener_bad_cert_first_unchanged(env):
    """The whole reload is rejected: listener 0's valid new cert is NOT applied
    because listener 1's new cert is bad (FC7, no partial apply)."""
    pki = env.pki
    install(pki, "rot-a", env.d, "live1")
    l0 = inbound(env.d, pki)
    l1 = inbound(env.d, pki, name="in1", cert=f"{env.d}/live1.crt", key=f"{env.d}/live1.key")
    sc = _start(env, l0, l1)
    install(pki, "rot-c", env.d)  # listener 0: a valid rotation
    install(pki, "server-mismatch", env.d, "live1")  # listener 1: key does not match cert
    out = reload_and_wait(sc)
    assert out["event"] == "reload_failed" and out["generation"] == 1, out
    assert out["error"].startswith("listener[1].cert"), out
    for name in ("in", "in1"):
        t, f = tls_connect(_addr(env, name), pki)
        t.close()
        assert f["pin"] == pki.pin("rot-a.crt"), (name, "partial apply")
    install(pki, "rot-c", env.d, "live1")  # fix listener 1: now both apply together
    out = reload_and_wait(sc)
    assert out["event"] == "reload_ok" and out["generation"] == 2, out
    for name in ("in", "in1"):
        t, f = tls_connect(_addr(env, name), pki)
        t.close()
        assert f["pin"] == pki.pin("rot-c.crt")


def test_partial_failure_second_listener_bad_pin_file(env):
    pki = env.pki
    pins1 = env.d / "pins1.txt"
    shutil.copyfile(pki["pins.txt"], pins1)
    l0 = inbound(env.d, pki)
    l1 = inbound(env.d, pki, name="in1", trust=[str(pki["root-mldsa87.crt"])], allowed_peers=str(pins1))
    sc = _start(env, l0, l1)
    install(pki, "rot-c", env.d)
    pins1.write_text("# all pins removed by mistake\n")
    out = reload_and_wait(sc)
    assert out["event"] == "reload_failed" and "listener[1]" in out["error"] and "empty" in out["error"], out
    t, f = tls_connect(_addr(env), pki)
    t.close()
    assert f["pin"] == pki.pin("rot-a.crt")
    assert request(_addr(env, "in1"), pki, client="client-known")["relayed"]


# ------------------------------------------------------ planted secret (I-4)

def test_no_secret_on_the_sighup_path(env):
    """I-4 on the SIGHUP path: start clean (redaction off), move the secret into
    one field after another and SIGHUP each time, then a good reload. Nothing
    printed (logs, /about, /ready) may contain a 12-character run of it.
    Waits for each reload's own outcome (cf. ICR-2-S5)."""
    pki = env.pki
    rng = random.Random(planted.seed() ^ 0x55)
    gate = {"LATTICE_SIDECAR_TEST_NO_REDACT": "1"}
    l0 = inbound(env.d, pki, trust=[str(pki["root-mldsa87.crt"])], allowed_peers=str(env.d / "pins.txt"))
    out_l = _outbound(env, listen=f"unix:{env.d}/out.sock", upstream=f"unix:{env.d}/in.sock")
    sc = env.run(config(env.d, l0, out_l), env=gate)
    cfg = Path(sc.proc.args[sc.proc.args.index("--config") + 1])
    texts = []
    for kind, S in planted.secrets_for_run(rng):
        scan = planted.Scanner(S)
        for field, val in (("cert", S), ("key", f"/pki/{S}"), ("upstream", f"unix:/x/{S}"), ("name", S),
                           ("allowed_peers", S), ("trust", [S]), ("listen", f"unix:{env.d}/{S[:40]}"),
                           ("server_name", S), ("handshake_timeout", f"1{S}")):
            a, b = dict(l0), dict(out_l)
            (b if field == "server_name" else a)[field] = val
            write_atomic(cfg, config(env.d, a, b))
            outcome = reload_and_wait(sc)
            assert outcome["event"] in ("reload_failed", "reload_requires_restart", "reload_ok"), outcome
            texts.append(json.dumps(outcome))
        write_atomic(cfg, config(env.d, l0, out_l))
        assert reload_and_wait(sc)["event"] == "reload_ok"
        texts += [sc.admin("/about")[1], sc.admin("/ready")[1]]
        assert request(_addr(env), pki, client="client-known")["relayed"]
        out = sc.text() + "\n".join(texts)
        hits = scan.hits(out)
        assert not hits, (kind, scan.snippet(out, hits[0]))
        assert "Traceback" not in out


# --------------------------------------------------------------- file watch

def test_file_watch_is_off_by_default(env):
    pki = env.pki
    sc = _start(env, inbound(env.d, pki))
    install(pki, "rot-c", env.d)
    time.sleep(6.5)  # the watch loop wakes every 5 s while off
    assert not sc.events("reload_started")
    t, f = tls_connect(_addr(env), pki)
    t.close()
    assert f["pin"] == pki.pin("rot-a.crt")


def test_file_watch_in_process(env, capsys, monkeypatch):
    """The watch mechanism with S1's [reload] settings injected (the v0 config
    has no [reload] table): a content change triggers one reload with
    trigger=watch; an unchanged file triggers none; no digest is printed."""
    monkeypatch.setenv("LATTICE_SIDECAR_TEST", "1")
    from lattice_sidecar import config as cfgmod
    from lattice_sidecar.reload import Reloader, build_generation
    pki = env.pki
    cfg_path = env.d / "w.toml"
    cfg_path.write_text(config(env.d, inbound(env.d, pki), admin=None))
    watch = SimpleNamespace(on_sighup=True, watch_files=True, watch_interval=1)

    def loader(path):
        c = cfgmod.load(path, env={})
        c.reload = watch
        return c

    async def scenario():
        gen = build_generation(loader(str(cfg_path)), 1)
        state: dict = {}
        r = Reloader(str(cfg_path), gen, state, loader=loader)
        task = asyncio.create_task(r.watch())
        await asyncio.sleep(2.5)
        assert r.current.number == 1, "no change, no reload"
        install(pki, "rot-c", env.d)
        for _ in range(60):
            await asyncio.sleep(0.1)
            if r.current.number == 2:
                break
        await asyncio.sleep(1.5)
        task.cancel()
        return r.current.number, state

    number, state = asyncio.run(scenario())
    out = capsys.readouterr().out
    recs = [json.loads(x) for x in out.splitlines() if x.strip()]
    oks = [x for x in recs if x["event"] == "reload_ok"]
    assert number == 2 and len(oks) == 1 and oks[0]["trigger"] == "watch", recs
    assert state["generation"] == 2 and state["last_reload"] == "ok"
    assert not re.search(r"[0-9a-f]{96}", out), "a SHA-384 digest was printed (I-4)"


# ------------------------------------------------------------ v1 (S1) keys

def _v1(env, extra_listener: str = "", top: str = "") -> str:
    pki, d = env.pki, env.d
    return (f'config_version = 1\n{top}\n[admin]\nlisten = "unix:{d}/admin.sock"\n\n[[listener]]\nmode = "inbound"\n'
            f'listen = "unix:{d}/in.sock"\nupstream = "unix:{d}/ctr.sock"\ncert = "{d}/live.crt"\n'
            f'key = "{d}/live.key"\n{extra_listener}\n')


@pytest.mark.v1_change("S1", "max_connection_age is an S1 config key (I-1); S5 enforces it (I-9)")
def test_v1_max_connection_age_closes_old_links(env):
    sc = env.run(_v1(env, "max_connection_age = 2"))
    link = env.link(_addr(env))
    assert link.closed.wait(8), "link older than max_connection_age was not closed"
    sc.wait_event("conn_closed", listener=0, closed_by="max_age")


@pytest.mark.v1_change("S1", "crypto_profile / classical_fallback are S1 config keys (I-1); restart-only (I-9)")
@pytest.mark.parametrize("line", ['crypto_profile = "web-compatible"', "classical_fallback = true"])
def test_v1_restart_only_profile_keys(env, line):
    sc = env.run(_v1(env))
    cfg = Path(sc.proc.args[sc.proc.args.index("--config") + 1])
    if "web-compatible" in line:
        # The new config must be valid under S1 (an inbound web-compatible
        # listener needs a classical identity, and its pq slot needs the
        # web_pq_cert opt-in: the maintainer's ruling on ICR-1-S2), so the outcome is the
        # restart rule, not a validation failure.
        p = env.pki
        line += (f'\nclassical_cert = "{p["server-p256.crt"]}"\nclassical_key = "{p["server-p256.key"]}"'
                 '\nweb_pq_cert = true')
    write_atomic(cfg, _v1(env, line))
    out = reload_and_wait(sc)
    assert out["event"] == "reload_requires_restart", out


@pytest.mark.v1_change("S1", "[profile.*] custom profiles are S1's (I-2); their algorithm lists are reloadable (I-9)")
def test_v1_custom_profile_lists_reload(env):
    prof = '[profile.p]\nbase = "cnsa2"\ngroups = ["SecP384r1MLKEM1024"]\n'
    sc = env.run(_v1(env, 'crypto_profile = "custom:p"') + prof)
    cfg = Path(sc.proc.args[sc.proc.args.index("--config") + 1])
    # a second, different hybrid group (S1 refuses a group listed twice)
    write_atomic(cfg, _v1(env, 'crypto_profile = "custom:p"') + prof.replace('"]', '", "X25519MLKEM768"]'))
    out = reload_and_wait(sc)
    assert out["event"] == "reload_ok" and out["changed"] == ["profiles"], out


@pytest.mark.v1_change("S1", "[reload] watch_files is S1's config key (I-1); S5 runs the watch (I-9)")
def test_v1_file_watch_on(env):
    sc = env.run(_v1(env, top="\n[reload]\nwatch_files = true\nwatch_interval = 5\n"))
    install(env.pki, "rot-c", env.d)
    sc.wait_event("reload_ok", timeout=15, trigger="watch")
    t, f = tls_connect(_addr(env), env.pki)
    t.close()
    assert f["pin"] == env.pki.pin("rot-c.crt")


@pytest.mark.v1_change("S1", "[reload] on_sighup is S1's config key (I-1)")
def test_v1_sighup_off_ignores_sighup(env):
    sc = env.run(_v1(env, top="\n[reload]\non_sighup = false\n"))
    sc.sighup()
    time.sleep(1)
    assert sc.proc.poll() is None and not sc.events("reload_started")
