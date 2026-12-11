"""Generations and reload (ICD I-8 FC7/FC8/FC9, I-9). Owner: S5.

A *generation* is one immutable object: for every listener, the Listener it was
built from, its TLS context, its pin set and the per-listener knobs. The proxy
reads `Reloader.current` exactly once per accepted connection and uses only
that object for the whole connection (handshake, pin check, upstream dial), so
a handshake that races a reload gets the old generation or the new one, never
a mix of both.

A reload (SIGHUP, or the file watch when it is switched on) runs the same path
as `--check`: re-read the config file + env, build a TLS context for every
listener with `tlsctx.build(listener, generation + 1)`, and only if every
listener built cleanly swap the new generation in for new handshakes. Any
error rejects the whole reload and the previous generation keeps serving
unchanged (FC7). A change to a restart-only field is refused with
`reload_requires_restart`, also leaving the previous generation serving.
Live connections are never dropped by a cert, key or trust change; a pin
removed from `allowed_peers` closes the live links that were admitted by it
(FC8, done by the proxy on swap).

Nothing here prints a config value: events carry generation numbers, the
trigger, and `listener[i].<field>` names only. The file watch compares SHA-384
digests of file contents in memory and never logs them (I-4).
"""
from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Callable, Mapping

from . import der
from . import tlsctx
from .config import Config, Listener, load
from .errors import safe_reason
from .logs import log

# ICD I-9. A change to any of these needs a restart. `profile` and `hybrid` are
# v0's spellings of crypto_profile / classical_fallback (the v0-compat path).
# `server_name` goes with `upstream` (it defaults to the upstream host): ICR-2-S5.
RESTART_FIELDS = ("listen", "upstream", "mode", "crypto_profile", "classical_fallback", "profile", "hybrid",
                  "server_name")
# Bookkeeping attributes of Listener that are not operator fields, and S1's
# derived fields: pin_index follows allowed_peers, crypto follows profile,
# classical_fallback, the classical identity and [profile.*] (reported as
# "profiles"). Each change is reported once, under the field the operator
# edited.
_IGNORED = ("index", "labels", "allowed_peers_source", "pin_index", "crypto")
# Fields whose value is a path: a change of the file CONTENT at the same path
# is a change too (in-place rotation).
FILE_FIELDS = ("cert", "key", "classical_cert", "classical_key", "trust")
EXPIRY_THRESHOLDS = (1, 7, 30)  # days, ICD I-8 FC9
EXPIRY_RECHECK = 3600.0  # seconds between cert_expiring checks while running
SLOTS = (("pq", "cert"), ("classical", "classical_cert"))


# ------------------------------------------------------------------ contexts

def build_context(lst: Listener, generation: int) -> ssl.SSLContext:
    """ICD I-2 rule 6: tlsctx.build(listener, generation). Until S1's builder
    lands, a thin shim over v0's server_context / client_context (deleted at
    the rebase onto S1)."""
    build = getattr(tlsctx, "build", None)
    if build is not None:
        return build(lst, generation)
    return (tlsctx.server_context if lst.mode == "inbound" else tlsctx.client_context)(lst)


def _pin_order(lst: Listener) -> Mapping[str, int]:
    """pin -> peer_pin_index (1-based entry index in allowed_peers, I-3): the
    n-th pin line of the file / n-th list item, first occurrence wins. S1's
    Listener.pin_index already holds exactly that (config.load_pin_list), so
    it is the source; `allowed_peers` is a frozenset and has no order
    (review R4 Low: sorting it numbered pins by value, not by file position).
    The fallbacks are for a Listener without pin_index: an ordered sequence
    keeps its order; a bare set has none and is numbered sorted."""
    pins = lst.allowed_peers or ()
    index = getattr(lst, "pin_index", None)
    if isinstance(index, Mapping) and index:
        allowed = frozenset(pins)
        return MappingProxyType({p: int(i) for p, i in index.items() if p in allowed})
    seq = list(pins) if isinstance(pins, (list, tuple)) else sorted(pins)
    out: dict[str, int] = {}
    for i, p in enumerate(seq, 1):
        out.setdefault(p, i)
    return MappingProxyType(out)


def _opt(obj, name: str, default):
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


@dataclass(frozen=True)
class ListenerGen:
    """One listener's part of a generation. Never mutated after build."""
    lst: Listener
    ctx: ssl.SSLContext
    pins: frozenset
    pin_index: Mapping[str, int]
    handshake_timeout: float
    max_connection_age: float  # 0 = off
    crypto_profile: str

    def pin_ok(self, pin: str | None) -> bool:
        return not self.pins or pin in self.pins


@dataclass(frozen=True)
class Generation:
    number: int
    cfg: Config
    listeners: tuple[ListenerGen, ...]
    hashes: Mapping[str, str]  # file path -> SHA-384 of content. In memory only; never logged (I-4)


def _hash_file(path: str) -> str:
    try:
        with open(path, "rb") as f:
            return hashlib.sha384(f.read()).hexdigest()
    except OSError:
        return "unreadable"


def watched_files(cfg: Config) -> list[str]:
    """Every cert, key and CA file the config names (I-9 file watch). Pin
    files are watched through pin_sets: S1's Listener carries the pins it
    read (`allowed_peers`, with `allowed_peers_source = "file"`), not the pin
    file's path."""
    out: list[str] = []
    for lst in cfg.listeners:
        for f in FILE_FIELDS:
            v = getattr(lst, f, None)
            if isinstance(v, str) and v and v != "system":
                out.append(v)
            elif isinstance(v, (list, tuple)):
                out += [x for x in v if isinstance(x, str) and x]
    return list(dict.fromkeys(out))


def pin_sets(cfg: Config) -> tuple:
    """((listener index, frozenset of pins), ...) for every listener whose
    allowed_peers came from a pin file. In memory only; never logged (I-4)."""
    return tuple((lst.index, frozenset(lst.allowed_peers or ())) for lst in cfg.listeners
                 if getattr(lst, "allowed_peers_source", None) == "file")


def file_hashes(cfg: Config) -> dict[str, str]:
    return {p: _hash_file(p) for p in watched_files(cfg)}


def build_generation(cfg: Config, number: int,
                     builder: Callable[[Listener, int], ssl.SSLContext] = build_context) -> Generation:
    """Build every listener's context for generation NUMBER. Raises on the
    first failure (ConfigError / ProfileError / ssl.SSLError); nothing is
    swapped by a build that raised."""
    parts = []
    for lst in cfg.listeners:
        ctx = builder(lst, number)
        parts.append(ListenerGen(
            lst=lst, ctx=ctx, pins=frozenset(lst.allowed_peers or ()), pin_index=_pin_order(lst),
            handshake_timeout=float(lst.handshake_timeout),
            max_connection_age=float(getattr(lst, "max_connection_age", 0) or 0),
            crypto_profile=str(getattr(lst, "crypto_profile", None) or lst.profile)))
    return Generation(number=number, cfg=cfg, listeners=tuple(parts), hashes=MappingProxyType(file_hashes(cfg)))


# ---------------------------------------------------------------------- diff

def _fields(lst: Listener) -> list[str]:
    return [f.name for f in dataclasses.fields(lst) if f.name not in _IGNORED]


def diff(old: Generation, new_cfg: Config) -> tuple[list[str], list[str]]:
    """(changed reloadable fields, changed restart-only fields), as
    `listener[i].<field>` / `admin` / `listeners` names. Never values."""
    changed: list[str] = []
    restart: list[str] = []
    olds, news = old.cfg.listeners, new_cfg.listeners
    if len(olds) != len(news):
        restart.append("listeners")  # a listener added or removed
    if old.cfg.admin != new_cfg.admin:
        restart.append("admin")
    new_hashes = file_hashes(new_cfg)
    for a, b in zip(olds, news):
        for f in _fields(b):
            va, vb = getattr(a, f, None), getattr(b, f, None)
            moved = va != vb
            if not moved and f in FILE_FIELDS and vb:
                paths = vb if isinstance(vb, (list, tuple)) else [vb]
                moved = any(old.hashes.get(p) != new_hashes.get(p) for p in paths if isinstance(p, str))
            if moved:
                (restart if f in RESTART_FIELDS else changed).append(f"{b.label}.{f}")
    for k in ("profiles", "reload"):  # S1's [profile.*] lists and [reload] table: reloadable
        if getattr(old.cfg, k, None) != getattr(new_cfg, k, None):
            changed.append(k)
    return changed, restart


# ------------------------------------------------------------- cert expiry

def _not_after(cert_der: bytes) -> datetime:
    _, cs, ce = der._tlv(cert_der, 0)
    _, tbs, _ = der._children(cert_der, cs, ce)[0]
    _, ts, te = der._tlv(cert_der, tbs)
    fields = der._children(cert_der, ts, te)
    if fields and fields[0][0] == 0xA0:
        fields = fields[1:]
    _, vs, ve = der._tlv(cert_der, fields[3][1])  # validity
    tag, s, e = der._tlv(cert_der, der._children(cert_der, vs, ve)[1][1])  # notAfter
    text = cert_der[s:e].decode("ascii")
    fmt = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"
    return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)


def cert_days_left(path: str, now: float | None = None) -> int | None:
    """Whole days until the first certificate in PATH expires (negative once
    expired), or None if it cannot be read. A derived value (I-4)."""
    try:
        with open(path, "rb") as f:
            pem = f.read().decode("ascii", "replace")
        start = pem.index("-----BEGIN CERTIFICATE-----")
        end = pem.index("-----END CERTIFICATE-----", start) + len("-----END CERTIFICATE-----")
        when = _not_after(ssl.PEM_cert_to_DER_cert(pem[start:end]))
    except (OSError, ValueError, IndexError, UnicodeDecodeError):
        return None
    secs = when.timestamp() - (time.time() if now is None else now)
    return int(secs // 86400)


def expiry_table(gen: Generation, now: float | None = None) -> list[dict]:
    out = []
    for lg in gen.listeners:
        for slot, f in SLOTS:
            p = getattr(lg.lst, f, None)
            if p:
                d = cert_days_left(p, now)
                if d is not None:
                    out.append({"listener": lg.lst.index, "slot": slot, "days_left": d})
    return out


class ExpiryWatch:
    """cert_expiring once per threshold crossing (30, 7, 1 days) per listener,
    slot and certificate: a rotated cert starts afresh."""

    def __init__(self):
        self._warned: set[tuple] = set()

    def check(self, gen: Generation, state: dict, now: float | None = None) -> None:
        table = expiry_table(gen, now)
        state["cert_days_left"] = table
        for row in table:
            crossed = [t for t in EXPIRY_THRESHOLDS if row["days_left"] <= t]
            if not crossed:
                continue
            lst = gen.listeners[row["listener"]].lst
            path = getattr(lst, dict(SLOTS)[row["slot"]])
            key = (row["listener"], row["slot"], min(crossed), gen.hashes.get(path) or _hash_file(path))
            if key not in self._warned:
                self._warned.add(key)
                log("cert_expiring", level="warn", **row)


# -------------------------------------------------------------- the reloader

class Reloader:
    """Owns `current` (the serving generation) and the reload path. All of it
    runs on the event loop: the swap is one reference assignment."""

    def __init__(self, config_path: str | None, gen: Generation, state: dict,
                 on_swap: Callable[[Generation, Generation], None] | None = None,
                 loader: Callable[[str | None], Config] = load,
                 builder: Callable[[Listener, int], ssl.SSLContext] = build_context):
        self.config_path = config_path
        self.current = gen
        self.state = state
        self.on_swap = on_swap
        self._load = loader
        self._build = builder
        self._lock = asyncio.Lock()
        self.expiry = ExpiryWatch()
        self._seen_hashes = dict(gen.hashes)
        self._seen_pins: object = pin_sets(gen.cfg)
        state["generation"] = gen.number
        state.setdefault("last_reload", "none")

    # settings from S1's [reload] table (I-1); v0 configs have none: defaults
    def on_sighup(self) -> bool:
        return bool(_opt(getattr(self.current.cfg, "reload", None), "on_sighup", True))

    def watch_settings(self) -> tuple[bool, float]:
        rl = getattr(self.current.cfg, "reload", None)
        return bool(_opt(rl, "watch_files", False)), float(_opt(rl, "watch_interval", 30))

    async def reload(self, trigger: str) -> bool:
        async with self._lock:
            return self._reload(trigger)

    def _reload(self, trigger: str) -> bool:
        cur = self.current
        nxt = cur.number + 1
        log("reload_started", generation=nxt, trigger=trigger)
        try:
            cfg = self._load(self.config_path)
            changed, restart = diff(cur, cfg)
            if restart:
                self.state["last_reload"] = "failed"
                log("reload_requires_restart", level="warn", generation=cur.number, trigger=trigger,
                    changed=restart)
                return False
            gen = build_generation(cfg, nxt, self._build)
        except Exception as e:  # noqa: BLE001 - FC7: any error rejects the whole reload
            self.state["last_reload"] = "failed"
            log("reload_failed", level="error", generation=cur.number, trigger=trigger, error=safe_reason(e))
            return False
        self.current = gen  # the swap: new handshakes read this reference
        self._seen_hashes = dict(gen.hashes)
        self._seen_pins = pin_sets(gen.cfg)
        self.state["generation"] = gen.number
        self.state["last_reload"] = "ok"
        self.state["listeners"] = [lg.lst.summary() for lg in gen.listeners]
        log("reload_ok", generation=gen.number, trigger=trigger, changed=changed)
        if self.on_swap:
            self.on_swap(cur, gen)
        self.expiry.check(gen, self.state)
        return True

    def files_changed(self) -> bool:
        """For the watch: True once per change of any watched file's content."""
        now = file_hashes(self.current.cfg)
        if now != self._seen_hashes:
            self._seen_hashes = now
            return True
        return False

    def pins_changed(self) -> bool:
        """For the watch: True once per change of any pin file's pin set.
        Only when a serving listener reads its pins from a file: the config is
        loaded again (no context is built, nothing is swapped) and each such
        listener's `allowed_peers` is compared with the last one seen. A load
        that fails counts as a change once per distinct error, so the reload
        it triggers reports FC7 (`reload_failed`) once, not every poll."""
        if not pin_sets(self.current.cfg):
            return False
        try:
            now: object = pin_sets(self._load(self.config_path))
        except Exception as e:  # noqa: BLE001 - reported by the reload it triggers
            now = ("load_failed", safe_reason(e))
        if now != self._seen_pins:
            self._seen_pins = now
            return True
        return False

    async def watch(self) -> None:
        """Poll content hashes and pin sets every watch_interval seconds while
        the current generation has watch_files on (off by default, I-9)."""
        while True:
            on, interval = self.watch_settings()
            await asyncio.sleep(max(1.0, interval) if on else 5.0)
            on, _ = self.watch_settings()
            if not on:
                continue
            files, pins = self.files_changed(), self.pins_changed()  # both, so each records what it saw
            if files or pins:
                await self.reload("watch")

    async def expiry_loop(self) -> None:
        while True:
            await asyncio.sleep(EXPIRY_RECHECK)
            self.expiry.check(self.current, self.state)
