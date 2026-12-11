"""S5: the fail-closed table (ICD I-8), one test per FC row, against a real
sidecar process (in-process only where the row needs an S1 field that the v0
config cannot set yet; those rows also have a `v1_change("S1")` process test).
"""
from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from fixtures.apps import HttpEcho
from fixtures.sidecar import clean_env
from test_lifecycle_common import (HYBRID, PlainLink, _addr, _rewrite, _start, about, config, env, inbound, install,
                                   pki, reload_and_wait, request, short_dir, tls_connect, write_atomic)

SIDECAR_DIR = Path(__file__).resolve().parents[1]


def _main(args: list[str], pre: str = "", env: dict | None = None, timeout: float = 30) -> subprocess.CompletedProcess:
    """Run __main__.main(ARGS) in a fresh interpreter after PRE (a patch)."""
    code = f"import sys, ssl\n{pre}\nfrom lattice_sidecar.__main__ import main\nsys.exit(main({args!r}))"
    return subprocess.run([sys.executable, "-c", code], cwd=SIDECAR_DIR, env=clean_env(env), capture_output=True,
                          text=True, timeout=timeout)


def _pinned(env, **kw):
    return inbound(env.d, env.pki, trust=[str(env.pki["root-mldsa87.crt"])], allowed_peers=str(env.d / "pins.txt"),
                   **kw)


def _outbound(env, **kw):
    base = {"name": "out", "mode": "outbound", "listen": f"unix:{env.d}/out.sock", "upstream": f"unix:{env.d}/in.sock",
            "server_name": "sidecar", "profile": "pqc-only", "trust": [str(env.pki["root-mldsa87.crt"])]}
    base.update(kw)
    return base


def _plain(addr: str, data: bytes = b"GET /fc HTTP/1.0\r\nHost: x\r\n\r\n", timeout: float = 5) -> bytes:
    import socket
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    try:
        s.connect(addr[5:])
        s.sendall(data)
        out = b""
        while chunk := s.recv(65536):
            out += chunk
        return out
    except OSError:
        return b""
    finally:
        s.close()


# FC1 ----------------------------------------------------------------------

def test_fc1_peer_chain_does_not_verify(env):
    """Inbound: a client cert from a CA the listener does not trust. Outbound:
    a server cert from a CA the dialer does not trust. No relay either way."""
    pki = env.pki
    sc = _start(env, _pinned(env), _outbound(env, trust=[str(pki["s5-root2.crt"])], listen=f"unix:{env.d}/o.sock"))
    n = env.echo.connections
    r = request(_addr(env), pki, client="s5-client2")
    assert not r["relayed"], r
    sc.wait_event("tls_handshake_failed", listener=0)
    assert _plain(f"unix:{env.d}/o.sock", b"hello") == b""
    sc.wait_event("upstream_tls_failed", listener=1)
    assert env.echo.connections == n, "a peer whose chain does not verify reached the app"
    assert not sc.events("tls_accepted") and not sc.events("tls_connected")


# FC2 ----------------------------------------------------------------------

def test_fc2_no_classical_fallback_refuses_classical_only_peer(env):
    """v0 spelling: profile = "pqc-only" (= classical_fallback = false)."""
    sc = _start(env, inbound(env.d, env.pki))
    n = env.echo.connections
    t, f = tls_connect(_addr(env), env.pki, groups="secp384r1")
    assert t is None, f
    sc.wait_event("tls_handshake_failed", listener=0)
    assert env.echo.connections == n
    assert request(_addr(env), env.pki, groups=HYBRID)["relayed"]


# FC3 ----------------------------------------------------------------------

def test_fc3_unpinned_peer_closed_before_upstream_dial_and_before_app_bytes(env):
    pki = env.pki
    remote = HttpEcho(f"unix:{env.d}/http.sock")
    try:
        sc = _start(env, _pinned(env), inbound(env.d, pki, name="srv", upstream="http.sock"),
                    _outbound(env, upstream=f"unix:{env.d}/srv.sock", allowed_peers=str(env.d / "pins.txt")))
        n = env.echo.connections
        r = request(_addr(env), pki, client="client-unknown")  # chain valid, pin not listed
        assert not r["relayed"], r
        ev = sc.wait_event("peer_rejected", listener=0)
        assert ev["peer_pin"] == pki.pin("client-unknown.crt") and ev["peer_key_alg"] == "ML-DSA-87"
        time.sleep(0.2)
        assert env.echo.connections == n, "inbound: the upstream was dialled for a refused peer"
        # outbound: the remote's pin (rot-a) is not in pins.txt -> no app byte is forwarded
        assert _plain(f"unix:{env.d}/out.sock") == b""
        sc.wait_event("peer_rejected", listener=2)
        assert remote.requests == [], "outbound: app bytes reached a peer whose pin is not allowed"
        assert request(_addr(env), pki, client="client-known")["relayed"]
    finally:
        remote.close()


# FC4 ----------------------------------------------------------------------

@pytest.mark.parametrize("check", [True, False], ids=["--check", "startup"])
def test_fc4_any_invalid_listener_means_exit_2_and_no_listener(env, check):
    d = env.d
    text = config(d, inbound(d, env.pki), inbound(d, env.pki, name="bad", cert=f"{d}/missing.crt"))
    cfg = d / "fc4.toml"
    cfg.write_text(text)
    r = _main(["--config", str(cfg)] + (["--check"] if check else []))
    assert r.returncode == 2, r.stdout + r.stderr
    assert '"event":"config_error"' in r.stdout and "listener[1].cert" in r.stdout
    assert not (d / "in.sock").exists() and "listener_started" not in r.stdout


# FC5 ----------------------------------------------------------------------

def test_fc5_profile_algorithm_unknown_to_openssl_exits_3(env):
    """A built-in profile names a group this OpenSSL lacks: the running
    OpenSSL's group list (profile._known_groups, which S1's validate() checks
    every profile against) is patched to drop SecP384r1MLKEM1024, as on an
    OpenSSL built without it. The listener is refused with exit 3, not started
    without it. (The custom-profile case is the v1 test below.)"""
    d = env.d
    cfg = d / "fc5.toml"
    cfg.write_text(config(d, inbound(d, env.pki)))
    pre = ("from lattice_sidecar import profile\n"
           "_g = {k: v for k, v in profile._known_groups().items() if k != 'secp384r1mlkem1024'}\n"
           "profile._known_groups = lambda: _g")
    for args in (["--check"], []):
        r = _main(["--config", str(cfg), *args], pre=pre)
        assert r.returncode == 3, r.stdout + r.stderr
        assert '"event":"config_error"' in r.stdout and "Traceback" not in r.stdout + r.stderr
        assert "groups[0]" in r.stdout and "SecP384r1MLKEM1024" not in r.stdout, r.stdout
        assert not (d / "in.sock").exists()


@pytest.mark.v1_change("S1", "custom profiles are S1's config (I-2); an unknown name exits 3 (I-2 rule 2, I-6)")
def test_fc5_v1_custom_profile_unknown_group_exits_3(env):
    d = env.d
    cfg = d / "fc5v1.toml"
    cfg.write_text(f'config_version = 1\n\n[[listener]]\nmode = "inbound"\nlisten = "unix:{d}/in.sock"\n'
                   f'upstream = "unix:{d}/app.sock"\ncrypto_profile = "custom:x"\ncert = "{d}/live.crt"\n'
                   f'key = "{d}/live.key"\n\n[profile.x]\nbase = "cnsa2"\ngroups = ["NoSuchGroupS5"]\n')
    r = _main(["--check", "--config", str(cfg)])
    assert r.returncode == 3, r.stdout + r.stderr


# FC6 ----------------------------------------------------------------------

def test_fc6_upstream_unreachable(env):
    sc = _start(env, inbound(env.d, env.pki, upstream="nobody-listens.sock"))
    t, f = tls_connect(_addr(env), env.pki)
    assert t is not None, f
    t.sendall(b"hello")
    try:
        data = t.recv(100)
    except OSError:
        data = b""
    t.close()
    assert data == b"", "bytes were synthesised for an unreachable upstream"
    sc.wait_event("upstream_failed", listener=0)
    assert not sc.events("conn_closed")


# FC7 ----------------------------------------------------------------------

def _garbage(env):
    (env.d / "live.crt").write_text("not a certificate\n")


def _mismatch(env):
    install(env.pki, "server-mismatch", env.d)


def _pins_unreadable(env):
    os.replace(env.d / "pins.txt", env.d / "pins.bak")
    (env.d / "pins.txt").mkdir()  # a directory: unreadable as a pin file, even for root


def _pins_empty(env):
    (env.d / "pins.txt").write_text("# every pin removed\n")


def _cert_missing(env):
    (env.d / "live.crt").unlink()


def _broken_toml(env):
    env.cfg.write_text(env.cfg.read_text() + "\n[[listener\n")


FC7_CASES = {"bad-cert": _garbage, "mismatched-key": _mismatch, "pin-file-unreadable": _pins_unreadable,
             "pin-file-empty": _pins_empty, "cert-missing": _cert_missing, "broken-toml": _broken_toml}


@pytest.mark.parametrize("case", sorted(FC7_CASES))
def test_fc7_invalid_reload_rejected_whole_previous_generation_serves(env, case):
    pki = env.pki
    sc = _start(env, _pinned(env), inbound(env.d, pki, name="in2"))
    FC7_CASES[case](env)
    out = reload_and_wait(sc)
    assert out["event"] == "reload_failed" and out["generation"] == 1, out
    a = about(sc)
    assert a["generation"] == 1 and a["last_reload"] == "failed"
    for name in ("in", "in2"):
        t, f = tls_connect(_addr(env, name), pki, client="client-known")
        assert f["pin"] == pki.pin("rot-a.crt"), (name, f)
        t.close()
    assert request(_addr(env), pki, client="client-known")["relayed"], "the previous pins stopped serving"
    assert not request(_addr(env), pki, client="client-unknown")["relayed"], "the pin set went empty (fail open)"


@pytest.mark.v1_change("S1", "custom profiles are S1's (I-2); an unknown algorithm at reload is FC7")
def test_fc7_v1_unknown_algorithm_at_reload(env):
    d = env.d
    head = (f'config_version = 1\n\n[admin]\nlisten = "unix:{d}/admin.sock"\n\n[[listener]]\nmode = "inbound"\n'
            f'listen = "unix:{d}/in.sock"\nupstream = "unix:{d}/app.sock"\ncrypto_profile = "custom:x"\n'
            f'cert = "{d}/live.crt"\nkey = "{d}/live.key"\n\n[profile.x]\nbase = "cnsa2"\n')
    sc = env.run(head + 'groups = ["SecP384r1MLKEM1024"]\n')
    cfg = Path(sc.proc.args[sc.proc.args.index("--config") + 1])
    write_atomic(cfg, head + 'groups = ["NoSuchGroupS5"]\n')
    assert reload_and_wait(sc)["event"] == "reload_failed"
    assert request(_addr(env), env.pki)["relayed"]


# FC8 ----------------------------------------------------------------------

def test_fc8_pin_removed_closes_exactly_that_peers_links(env):
    pki = env.pki
    pins = env.d / "pins.txt"
    pins.write_text(f"{pki.pin('client-known.crt')} known\n{pki.pin('client-unknown.crt')} other\n")
    sc = _start(env, _pinned(env, upstream="ctr.sock"))
    keep = env.link(_addr(env), client="client-known")
    gone = env.link(_addr(env), client="client-unknown")
    assert keep.rising() and gone.rising()
    accepted = {e["peer_pin_index"]: e["conn"] for e in sc.events("tls_accepted", listener=0)}
    pins.write_text(f"{pki.pin('client-known.crt')} known\n")
    out = reload_and_wait(sc)
    assert out["event"] == "reload_ok" and out["changed"] == ["listener[0].allowed_peers"], out
    assert gone.closed.wait(5), "the revoked peer's link is still up"
    rev = sc.wait_event("peer_revoked", listener=0)
    assert len(sc.events("peer_revoked")) == 1 and isinstance(rev["peer_pin_index_was"], int)
    closed = sc.wait_event("conn_closed", conn=rev["conn"])
    assert closed["closed_by"] == "reload_revoked" and closed["duration_ms"] >= 0
    assert rev["conn"] in accepted.values()
    assert keep.rising() and not keep.closed.is_set(), "the other peer's link was dropped"
    assert not request(_addr(env), pki, client="client-unknown")["relayed"]


def test_fc8_pin_file_edit_with_watch_on_revokes(env):
    """I-9 file watch + FC8: with `[reload] watch_files = true` and no SIGHUP,
    removing a pin from the pin FILE reloads (trigger=watch) and closes
    exactly the links that pin admitted. S1's Listener carries the pin set
    (`allowed_peers`, `allowed_peers_source = "file"`), not the pin file's
    path, so the watch compares the pin set (S5 review round 2 Medium)."""
    pki, d = env.pki, env.d
    pins = d / "pins.txt"
    pins.write_text(f"{pki.pin('client-known.crt')} known\n{pki.pin('client-unknown.crt')} other\n")
    sc = env.run(f'config_version = 1\n\n[reload]\nwatch_files = true\nwatch_interval = 5\n\n'
                 f'[admin]\nlisten = "unix:{d}/admin.sock"\n\n[[listener]]\nmode = "inbound"\n'
                 f'listen = "unix:{d}/in.sock"\nupstream = "unix:{d}/ctr.sock"\ncert = "{d}/live.crt"\n'
                 f'key = "{d}/live.key"\ntrust = ["{pki["root-mldsa87.crt"]}"]\nallowed_peers = "{pins}"\n')
    keep = env.link(_addr(env), client="client-known")
    gone = env.link(_addr(env), client="client-unknown")
    assert keep.rising() and gone.rising()
    accepted = {e["peer_pin_index"]: e["conn"] for e in sc.events("tls_accepted", listener=0)}
    write_atomic(pins, f"{pki.pin('client-known.crt')} known\n")
    out = sc.wait_event("reload_ok", timeout=20, trigger="watch")
    assert out["generation"] == 2 and out["changed"] == ["listener[0].allowed_peers"], out
    assert gone.closed.wait(5), "the revoked peer's link is still up"
    rev = sc.wait_event("peer_revoked", listener=0)
    assert len(sc.events("peer_revoked")) == 1 and rev["conn"] in accepted.values()
    assert sc.wait_event("conn_closed", conn=rev["conn"])["closed_by"] == "reload_revoked"
    assert keep.rising() and not keep.closed.is_set(), "the other peer's link was dropped"
    assert not request(_addr(env), pki, client="client-unknown")["relayed"]
    # an unchanged pin file triggers no further reload
    time.sleep(6)
    assert len(sc.events("reload_started")) == 1, sc.events("reload_started")
    # FC7 through the watch: an emptied pin file is refused once (not once per
    # poll) and the previous generation keeps serving
    write_atomic(pins, "# emptied\n")
    bad = sc.wait_event("reload_failed", timeout=20, trigger="watch")
    assert bad["generation"] == 2 and "allowed_peers" in bad["error"], bad
    time.sleep(11)  # two more polls
    assert len(sc.events("reload_failed")) == 1, sc.events("reload_failed")
    assert request(_addr(env), pki, client="client-known")["relayed"]
    assert keep.rising()


def test_fc8_outbound_server_pin_removed_closes_link(env):
    pki = env.pki
    spins = env.d / "server-pins.txt"
    spins.write_text(f"{pki.pin('rot-a.crt')}\n")
    sc = _start(env, inbound(env.d, pki, upstream="ctr.sock"), _outbound(env, allowed_peers=str(spins)))
    link = PlainLink(f"unix:{env.d}/out.sock")
    try:
        assert link.rising()
        spins.write_text(f"{pki.pin('rot-c.crt')}\n")
        assert reload_and_wait(sc)["event"] == "reload_ok"
        assert link.closed.wait(5)
        rev = sc.wait_event("peer_revoked", listener=1)
        assert sc.wait_event("conn_closed", conn=rev["conn"])["closed_by"] == "reload_revoked"
    finally:
        link.close()


def test_fc8_handshake_in_flight_at_swap_is_revoked_before_dial(pki):
    """A connection accepted under generation N whose pin generation N+1 removed
    is refused before the upstream dial, even if its handshake completes after
    the swap (no fail-open window)."""
    from lattice_sidecar import config as cfgmod
    from lattice_sidecar.proxy import Conn, ListenerRuntime
    from lattice_sidecar.reload import build_generation
    d = short_dir()
    install(pki, "rot-a", d)
    pins = d / "pins.txt"
    pins.write_text(f"{pki.pin('client-known.crt')}\n{pki.pin('client-unknown.crt')}\n")
    text = config(d, inbound(d, pki, trust=[str(pki["root-mldsa87.crt"])], allowed_peers=str(pins)), admin=None)
    (d / "c.toml").write_text(text)
    g1 = build_generation(cfgmod.load(str(d / "c.toml"), env={}), 1)
    pins.write_text(f"{pki.pin('client-known.crt')}\n")
    g2 = build_generation(cfgmod.load(str(d / "c.toml"), env={}), 2)

    class R:
        current = g2

    rt = ListenerRuntime(0, R, [None])
    old = Conn(1, {"listener": 0, "conn": 1, "peer": "unix"}, g1.listeners[0])
    assert rt._admit(old, pki.pin("client-unknown.crt")), "generation 1 admits it"
    assert rt._revoked_by_current(old), "generation 2 must revoke it before the dial"
    old2 = Conn(2, {"listener": 0, "conn": 2, "peer": "unix"}, g1.listeners[0])
    assert rt._admit(old2, pki.pin("client-known.crt")) and not rt._revoked_by_current(old2)
    # admitted under generation 1 and still dialling the upstream (not relaying yet) when the swap
    # happens: on_swap closes it too, and it is revoked once only
    rt.conns = {1: old, 2: old2}
    assert not old.relaying
    rt.on_swap()
    rt.on_swap()
    assert old.closed_by == "reload_revoked" and old2.closed_by is None


# FC9 ----------------------------------------------------------------------

def test_fc9_expired_own_cert_no_special_mode_peers_refuse(env):
    pki = env.pki
    install(pki, "server-expired", env.d)
    sc = _start(env, inbound(env.d, pki))
    ev = sc.wait_event("cert_expiring", listener=0, slot="pq")
    assert ev["days_left"] < 0
    t, f = tls_connect(_addr(env), pki)
    assert t is None and f["error"] == "SSLCertVerificationError", f
    assert sc.proc.poll() is None, "no special mode: the sidecar keeps running"
    assert about(sc)["cert_days_left"] == [{"listener": 0, "slot": "pq", "days_left": ev["days_left"]}]


@pytest.mark.parametrize("days,warn", [(40, False), (20, True), (5, True)])
def test_fc9_cert_expiring_thresholds(env, days, warn):
    pki = env.pki
    import datetime as dt
    end = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days, hours=1)).strftime("%Y%m%d%H%M%SZ")
    name = f"s5-exp-{days}"
    if not (pki.dir / f"{name}.crt").exists():
        pki.issue(name, "root-mldsa87", alg="mldsa87", not_after=end)
    install(pki, name, env.d)
    sc = _start(env, inbound(env.d, pki))
    time.sleep(0.3)
    evs = sc.events("cert_expiring")
    assert bool(evs) is warn, evs
    if warn:
        assert len(evs) == 1 and evs[0]["days_left"] == days and evs[0]["slot"] == "pq"
    assert about(sc)["cert_days_left"] == [{"listener": 0, "slot": "pq", "days_left": days}]
    assert request(_addr(env), pki)["relayed"]


def test_fc9_expiry_watch_warns_once_per_threshold():
    from lattice_sidecar.reload import ExpiryWatch
    from types import SimpleNamespace as NS
    seen = []

    class W(ExpiryWatch):
        pass

    import lattice_sidecar.reload as rl
    orig_table, orig_log = rl.expiry_table, rl.log
    days = {"v": 31}
    rl.expiry_table = lambda gen, now=None: [{"listener": 0, "slot": "pq", "days_left": days["v"]}]
    rl.log = lambda ev, level="info", **f: seen.append((ev, f["days_left"]))
    try:
        gen = NS(listeners=[NS(lst=NS(cert="/x/cert"))], hashes={"/x/cert": "h1"})
        w, state = W(), {}
        for d in (31, 30, 29, 8, 7, 6, 2, 1, 0, -1):
            days["v"] = d
            w.check(gen, state)
        assert seen == [("cert_expiring", 30), ("cert_expiring", 7), ("cert_expiring", 1)], seen
        gen2 = NS(listeners=[NS(lst=NS(cert="/x/cert"))], hashes={"/x/cert": "h2"})  # rotated cert
        days["v"] = 20
        w.check(gen2, state)
        assert seen[-1] == ("cert_expiring", 20)
    finally:
        rl.expiry_table, rl.log = orig_table, orig_log


# FC10 ---------------------------------------------------------------------

def test_fc10_outbound_hostname_check_always_on(env):
    """v0/v1 outbound contexts check the hostname. A server_name the server
    cert does not carry is refused (no relay)."""
    remote = HttpEcho(f"unix:{env.d}/http.sock")
    try:
        sc = _start(env, inbound(env.d, env.pki, name="srv", upstream="http.sock"),
                    _outbound(env, upstream=f"unix:{env.d}/srv.sock", server_name="wrong.example"))
        assert _plain(f"unix:{env.d}/out.sock") == b""
        ev = sc.wait_event("upstream_tls_failed", listener=1)
        assert ev["error"].startswith("SSLCertVerificationError"), ev
        assert remote.requests == []
    finally:
        remote.close()


@pytest.mark.v1_change("S1", 'trust = "system" is S1\'s (I-1, I-3); FC10: its hostname check cannot be disabled')
def test_fc10_v1_trust_system_hostname_check(tmp_path):
    from lattice_sidecar import config as cfgmod
    from lattice_sidecar.reload import build_context
    cfg = tmp_path / "c.toml"
    cfg.write_text('config_version = 1\n\n[[listener]]\nmode = "outbound"\nlisten = "127.0.0.1:18080"\n'
                   'upstream = "example.org:443"\ncrypto_profile = "web-compatible"\ntrust = "system"\n')
    lst = cfgmod.load(str(cfg), env={}).listeners[0]
    ctx = build_context(lst, 1)
    import ssl
    assert ctx.check_hostname is True and ctx.verify_mode == ssl.CERT_REQUIRED


# FC11 ---------------------------------------------------------------------

def test_fc11_admin_bind_failure_exits_1(env):
    d = env.d
    cfg = d / "fc11.toml"
    cfg.write_text(f'[admin]\nlisten = "unix:{d}/no-such-dir/admin.sock"\n\n' + config(d, inbound(d, env.pki), admin=None))
    r = _main(["--config", str(cfg)])
    assert r.returncode == 1, r.stdout + r.stderr
    assert '"event":"fatal"' in r.stdout and "listener_started" not in r.stdout and "Traceback" not in r.stderr
