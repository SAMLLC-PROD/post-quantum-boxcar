"""peer_pin_index follows allowlist order (ICD I-3, review R4 Low on reload._pin_order).

I-3: an accepted peer is printed as its 1-based entry index in allowed_peers:
the n-th pin line of the pin file ('#' and blank lines skipped), or the n-th
item of an inline list; a repeated pin keeps its first index. That is S1's
Listener.pin_index. reload._pin_order used to number sorted(frozenset), which
agrees with file order only by chance. Every pin list below is written in an
order that sorted order does NOT match.
"""
from __future__ import annotations

import time
from pathlib import Path

from lattice_sidecar import config as cfgmod
from lattice_sidecar import reload as rl

from test_lifecycle_common import (  # noqa: F401
    _addr, _start, env, inbound, pki, reload_and_wait, request, write_atomic)

# Three syntactically valid SHA-384 pins; file order F, 0, A is not sorted order (0, A, F).
P_F, P_0, P_A = "f" * 96, "0" * 96, "a" * 96


def _v1(d: Path, pki, allowed) -> str:
    peers = f'"{allowed}"' if isinstance(allowed, (str, Path)) else "[" + ", ".join(f'"{p}"' for p in allowed) + "]"
    return (f'config_version = 1\n\n[[listener]]\nmode = "inbound"\nlisten = "unix:{d}/in.sock"\n'
            f'upstream = "unix:{d}/app.sock"\ncert = "{d}/live.crt"\nkey = "{d}/live.key"\n'
            f'trust = ["{pki["root-mldsa87.crt"]}"]\nallowed_peers = {peers}\n')


def _gen_index(d: Path, text: str) -> dict:
    path = d / "order.toml"
    path.write_text(text)
    cfg = cfgmod.load(str(path), env={})
    gen = rl.build_generation(cfg, 1, builder=lambda lst, n: None)
    lg = gen.listeners[0]
    assert dict(lg.pin_index) == dict(cfg.listeners[0].pin_index), "the generation must carry S1's order"
    return dict(lg.pin_index)


def test_pin_file_order_with_comments_and_repeat(env):
    d = env.d
    (d / "order-pins.txt").write_text(f"# pins\n{P_F} first\n\n{P_0}\n# a comment between\n{P_A} third\n{P_F} again\n")
    idx = _gen_index(d, _v1(d, env.pki, d / "order-pins.txt"))
    assert idx == {P_F: 1, P_0: 2, P_A: 3}, idx
    assert idx != {p: i for i, p in enumerate(sorted(idx), 1)}  # the test would not catch sorting otherwise


def test_inline_list_order(env):
    idx = _gen_index(env.d, _v1(env.d, env.pki, [P_A, P_F, P_0]))
    assert idx == {P_A: 1, P_F: 2, P_0: 3}, idx


def test_listener_without_pin_index_keeps_sequence_order():
    """A Listener stand-in with no pin_index (the v0-shaped fallback): a list
    keeps its order; an unordered set is numbered sorted."""
    from types import SimpleNamespace
    assert dict(rl._pin_order(SimpleNamespace(allowed_peers=[P_F, P_0, P_F]))) == {P_F: 1, P_0: 2}
    assert dict(rl._pin_order(SimpleNamespace(allowed_peers=frozenset({P_F, P_0})))) == {P_0: 1, P_F: 2}


def test_live_peer_pin_index_is_file_line_and_follows_reload(env):
    """End to end: tls_accepted.peer_pin_index is the pin's position in the
    file, and a reload that reorders the file renumbers new connections."""
    pki, d = env.pki, env.d
    known, unknown = pki.pin("client-known.crt"), pki.pin("client-unknown.crt")
    first, second = sorted((known, unknown), reverse=True)  # file order = reverse of sorted order
    pins = d / "order-live.txt"
    pins.write_text(f"# reverse-sorted on purpose\n{first}\n{P_0}\n{second}\n")
    who = {known: "client-known", unknown: "client-unknown"}
    sc = _start(env, inbound(d, pki, trust=[str(pki["root-mldsa87.crt"])], allowed_peers=str(pins)))

    def index_of(pin: str) -> int:
        n = len(sc.events("tls_accepted", listener=0))
        assert request(_addr(env), pki, client=who[pin])["relayed"]
        deadline = time.time() + 10
        while len(evs := sc.events("tls_accepted", listener=0)) <= n and time.time() < deadline:
            time.sleep(0.05)
        assert len(evs) == n + 1, evs
        return evs[-1]["peer_pin_index"]

    assert index_of(first) == 1 and index_of(second) == 3
    write_atomic(pins, f"{second}\n{first}\n")
    out = reload_and_wait(sc)
    assert out["event"] == "reload_ok", out
    assert index_of(second) == 1 and index_of(first) == 2
