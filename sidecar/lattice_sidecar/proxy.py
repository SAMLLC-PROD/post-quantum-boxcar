"""The data plane: TLS 1.3 (PQC/hybrid) on one side, plaintext on the other.

inbound   peer --PQC/hybrid TLS--> [listen] sidecar --plaintext--> upstream app
outbound  app --plaintext--> [listen] sidecar --PQC/hybrid TLS--> upstream peer

The TLS handshake is driven explicitly (StreamWriter.start_tls) so every
failure is logged, and the pin check runs before a single byte is relayed: a
refused peer never reaches the app (inbound) / never gets app data (outbound).

Generations (ICD I-9, reload.py): each connection reads the serving generation
ONCE when it is accepted and uses only that object (context, pins, timeouts)
for its handshake and pin check. A reload therefore never mixes generations
inside one connection, and never drops a live link on a cert/key/trust change.
A pin that a newer generation no longer allows closes the links it admitted
(FC8, `peer_revoked`, closed_by=reload_revoked), including a handshake that
was still in flight under the old generation when the swap happened.
"""
from __future__ import annotations

import asyncio
import itertools
import os
import ssl
import time

from . import der
from . import profile as prof
from .config import Addr
from .errors import safe_reason
from .logs import log

_ids = itertools.count(1)
CHUNK = 64 * 1024
SHUTDOWN_GRACE = 10.0  # seconds, fixed in v1 (ICD I-6)
SWEEP_INTERVAL = 1.0  # max_connection_age resolution, seconds


def tls_info(sslobj: ssl.SSLObject, crypto_profile: str) -> tuple[dict, str | None]:
    """(printable handshake facts, peer SPKI pin or None). The pin is returned
    separately: it is printed only on a reject (I-3)."""
    info = {
        "tls_version": sslobj.version(),
        "cipher": sslobj.cipher()[0],
        "group": sslobj.group(),
        "server_sigalg": sslobj.server_sigalg(),
        "client_sigalg": sslobj.client_sigalg(),
        "crypto_profile": crypto_profile,
    }
    # S1's classification for every group (ICR-4-S8): any RFC 10024 hybrid,
    # including the ML-KEM-768 ones, is pqc-hybrid; pure MLKEM* is pqc.
    info["kex"] = prof.kex_class(info["group"])
    pin = None
    peer = sslobj.getpeercert(binary_form=True)
    if peer:
        info["peer_key_alg"] = der.spki_algorithm(peer)
        pin = der.spki_pin(peer)
    return info, pin


async def _open(addr: Addr, **kw):
    if addr.path:
        return await asyncio.open_unix_connection(addr.path, **kw)
    return await asyncio.open_connection(addr.host, addr.port, **kw)


class Conn:
    """One accepted connection: the generation part it was accepted under, the
    pin that admitted it, and how it ended."""

    __slots__ = ("cid", "base", "t0", "lg", "pin", "pin_index", "writers", "closed_by", "relaying")

    def __init__(self, cid: int, base: dict, lg):
        self.cid, self.base, self.lg = cid, base, lg
        self.t0 = time.monotonic()
        self.pin = None
        self.pin_index = None  # set once a pin check admitted the link
        self.writers: list[asyncio.StreamWriter] = []
        self.closed_by: str | None = None
        self.relaying = False

    def end(self, why: str) -> None:
        """First reason wins: peer / upstream (EOF) or reload_revoked / max_age / shutdown."""
        if self.closed_by is None:
            self.closed_by = why

    def kill(self, why: str) -> None:
        self.end(why)
        for w in self.writers:
            try:
                w.transport.abort()
            except (OSError, RuntimeError, AttributeError):
                pass


async def _pump(r: asyncio.StreamReader, w: asyncio.StreamWriter, counter: list, i: int, conn: Conn,
                side: str) -> None:
    try:
        while data := await r.read(CHUNK):
            if w.is_closing():
                # The other side is gone (a TLS transport closes on the peer's
                # EOF). Without this, an upstream that streams and ignores the
                # half-close keeps the link open, its bytes silently dropped.
                break
            counter[i] += len(data)
            w.write(data)
            await w.drain()
    except (ConnectionError, ssl.SSLError, asyncio.IncompleteReadError, OSError):
        pass
    finally:
        conn.end(side)
        try:
            if w.can_write_eof():
                w.write_eof()  # plaintext side: propagate half-close
            else:
                w.close()  # TLS side: asyncio has no TLS half-close
        except (OSError, RuntimeError):
            pass


async def _close(*writers) -> None:
    for w in writers:
        if w is None:
            continue
        try:
            w.close()
            await asyncio.wait_for(w.wait_closed(), 2)
        except (OSError, ssl.SSLError, asyncio.TimeoutError, RuntimeError):
            pass


class ListenerRuntime:
    """Listener INDEX across generations. The socket is bound once (listen,
    upstream and mode are restart-only, I-9); everything else comes from the
    generation each connection reads from `reloader.current`."""

    def __init__(self, index: int, reloader, stats: list):
        self.index = index
        self.reloader = reloader
        self.stats = stats[index] = {"listener": index, "handshakes": 0, "active": 0, "relayed": 0,
                                     "handshake_failed": 0, "peer_rejected": 0, "upstream_failed": 0}
        self.server: asyncio.base_events.Server | None = None
        self.conns: dict[int, Conn] = {}

    def _lg(self):
        return self.reloader.current.listeners[self.index]

    async def start(self) -> None:
        lst = self._lg().lst
        a = lst.listen
        if a.path:
            if os.path.exists(a.path):
                os.unlink(a.path)
            self.server = await asyncio.start_unix_server(self._handle, a.path)
        else:
            self.server = await asyncio.start_server(self._handle, a.host, a.port)
        log("listener_started", **{k: v for k, v in lst.summary().items() if k != "crypto"},
            groups=prof.groups(lst.profile))

    # ---- generation events -------------------------------------------------

    def _revoked_by_current(self, conn: Conn) -> bool:
        cur = self._lg()
        return conn.pin_index is not None and cur is not conn.lg and not cur.pin_ok(conn.pin)

    def _revoke(self, conn: Conn) -> None:
        if conn.closed_by is not None:  # already ending (an earlier reload, shutdown, max age)
            return
        log("peer_revoked", level="warn", **conn.base, peer_pin_index_was=conn.pin_index)
        conn.kill("reload_revoked")

    def on_swap(self) -> None:
        """Called right after a new generation is swapped in (FC8). Every link a
        removed pin admitted is closed: relaying ones, and ones still dialling
        the upstream (they stop right after the dial, before any byte)."""
        for conn in list(self.conns.values()):
            if self._revoked_by_current(conn):
                self._revoke(conn)

    def sweep_max_age(self, now: float | None = None) -> None:
        limit = self._lg().max_connection_age
        if limit <= 0:
            return
        now = time.monotonic() if now is None else now
        for conn in list(self.conns.values()):
            if conn.relaying and now - conn.t0 >= limit:
                conn.kill("max_age")

    async def sweeper(self) -> None:
        while True:
            await asyncio.sleep(SWEEP_INTERVAL)
            self.sweep_max_age()

    # ---- one connection ----------------------------------------------------

    def _admit(self, conn: Conn, pin: str | None) -> bool:
        lg = conn.lg
        if not lg.pin_ok(pin):
            return False
        conn.pin = pin
        if lg.pins:
            conn.pin_index = lg.pin_index.get(pin)
        return True

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        cid = next(_ids)
        lg = self._lg()  # the ONE generation this connection uses (I-9)
        lst = lg.lst
        peername = writer.get_extra_info("peername") or "unix"
        base = {"listener": self.index, "conn": cid, "peer": str(peername)}
        conn = Conn(cid, base, lg)
        conn.writers.append(writer)
        self.conns[cid] = conn
        up_w = None
        try:
            if lst.mode == "inbound":
                try:
                    await writer.start_tls(lg.ctx, ssl_handshake_timeout=lg.handshake_timeout)
                except (ssl.SSLError, OSError, asyncio.TimeoutError) as e:
                    self.stats["handshake_failed"] += 1
                    log("tls_handshake_failed", level="warn", **base, error=safe_reason(e))
                    return
                self.stats["handshakes"] += 1
                info, pin = tls_info(writer.get_extra_info("ssl_object"), lg.crypto_profile)
                if not self._admit(conn, pin):
                    self.stats["peer_rejected"] += 1
                    log("peer_rejected", level="warn", **base, reason="SPKI pin not in allowed_peers",
                        peer_pin=pin, **{k: info[k] for k in ("peer_key_alg",) if k in info})
                    return
                log("tls_accepted", **base, **info,
                    **({"peer_pin_index": conn.pin_index} if conn.pin_index is not None else {}))
                if self._revoked_by_current(conn):  # a reload removed the pin mid-handshake
                    self._revoke(conn)
                    return
                try:
                    up_r, up_w = await _open(lst.upstream)
                except OSError as e:
                    self.stats["upstream_failed"] += 1
                    log("upstream_failed", level="error", **base, error=safe_reason(e))
                    return
            else:
                try:
                    up_r, up_w = await asyncio.wait_for(
                        _open(lst.upstream, ssl=lg.ctx, server_hostname=lst.server_name,
                              ssl_handshake_timeout=lg.handshake_timeout),
                        lg.handshake_timeout + 5)
                except (ssl.SSLError, OSError, asyncio.TimeoutError) as e:
                    self.stats["upstream_failed"] += 1
                    log("upstream_tls_failed", level="warn", **base, error=safe_reason(e))
                    return
                self.stats["handshakes"] += 1
                info, pin = tls_info(up_w.get_extra_info("ssl_object"), lg.crypto_profile)
                if not self._admit(conn, pin):
                    self.stats["peer_rejected"] += 1
                    log("peer_rejected", level="warn", **base, reason="upstream SPKI pin not in allowed_peers",
                        peer_pin=pin, **{k: info[k] for k in ("peer_key_alg",) if k in info})
                    return
                log("tls_connected", **base, **info,
                    **({"peer_pin_index": conn.pin_index} if conn.pin_index is not None else {}))
                if self._revoked_by_current(conn):
                    self._revoke(conn)
                    return
            conn.writers.append(up_w)
            if conn.closed_by is not None:  # killed (revoked / shutdown) while dialling
                return
            conn.relaying = True
            self.stats["active"] += 1
            counter = [0, 0]
            try:
                await asyncio.gather(_pump(reader, up_w, counter, 0, conn, "peer"),
                                     _pump(up_r, writer, counter, 1, conn, "upstream"))
            finally:
                self.stats["active"] -= 1
            self.stats["relayed"] += 1
            log("conn_closed", **base, bytes_in=counter[0], bytes_out=counter[1],
                duration_ms=int((time.monotonic() - conn.t0) * 1000), closed_by=conn.closed_by or "peer")
        except Exception as e:  # never let one connection kill the listener
            log("conn_error", level="error", **base, error=safe_reason(e))
        finally:
            self.conns.pop(cid, None)
            await _close(up_w, writer)

    # ---- shutdown (ICD I-6) --------------------------------------------------

    def stop_accepting(self) -> None:
        if self.server:
            self.server.close()

    async def drain(self, deadline: float) -> None:
        """Wait for live links to end until DEADLINE (loop time), then close the
        rest (closed_by=shutdown) and wait briefly for their log lines."""
        loop = asyncio.get_running_loop()
        while self.conns and loop.time() < deadline:
            await asyncio.sleep(0.05)
        for conn in list(self.conns.values()):
            conn.kill("shutdown")
        end = loop.time() + 2
        while self.conns and loop.time() < end:
            await asyncio.sleep(0.02)
        if self.server:
            try:
                await asyncio.wait_for(self.server.wait_closed(), 2)
            except asyncio.TimeoutError:
                pass
