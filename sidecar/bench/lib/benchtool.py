"""S4 bench tool: the app server and the load clients (runs inside the test image).

Stdlib only. Every client subcommand prints ONE JSON object on stdout (the raw
output the report reads) and writes per-sample files when --out is given.

App protocol (port 8080, plain TCP, the "unmodified app" of the bench):
  b"P"            -> b"p"   (repeatable on one connection: ping / first app byte)
  b"B<n>\\n"       -> n bytes from the server, then the server closes (download)
  b"U<n>\\n" + n   -> b"k" once n bytes arrived (upload)
Every application record the client and the server write in the ping protocol is
one byte, so in a pcap the first 1-byte application record ends the handshake
(pcapsize.py relies on this).

Subcommands
  serve   --port P                       the app (threaded, blocking sockets)
  hs      --target H:P -n N --warmup W   N sequential new connections; wall time
                                         connect() start -> first app byte back
                                         (the target name is resolved once, before
                                         the clock: no lookup is ever timed)
  bulk    --target H:P --bytes N --dir down|up
  http    --target H:P --conc C --secs S [--procs P]
                                         HTTP/1.1 keep-alive GETs at fixed total concurrency,
                                         split over P client processes
  hold    --target H:P -n N --secs S     open N links (one ping each), hold them; reports
                                         t_ready / t_release (wall clock) so the RSS
                                         sample can be proven to fall inside the hold
TLS (half-pair configs: this tool is the TLS client, no outbound sidecar):
  --tls --groups G --sigalgs S --cert F --key F --trust F --sni NAME
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import resource
import socket
import socketserver
import ssl
import sys
import threading
import time

BUF = memoryview(b"\x5a" * (1 << 20))


# ---------------------------------------------------------------- app server
class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        s: socket.socket = self.request
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            while True:
                b = s.recv(1)
                if not b:
                    return
                if b == b"P":
                    s.sendall(b"p")
                    continue
                if b in (b"B", b"U"):
                    n = int(_readline(s))
                    if b == b"B":
                        while n > 0:
                            k = min(n, len(BUF))
                            s.sendall(BUF[:k])
                            n -= k
                        s.shutdown(socket.SHUT_WR)
                        while s.recv(65536):
                            pass
                        return
                    while n > 0:
                        d = s.recv(min(n, 1 << 20))
                        if not d:
                            return
                        n -= len(d)
                    s.sendall(b"k")
                    continue
                return
        except (ConnectionError, OSError):
            return


def _readline(s: socket.socket) -> bytes:
    out = b""
    while not out.endswith(b"\n"):
        c = s.recv(1)
        if not c:
            raise ConnectionError("eof in header")
        out += c
    return out.strip()


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 4096


def serve(a) -> None:
    srv = _Server(("0.0.0.0", a.port), _Handler)
    print(json.dumps({"serve": a.port}), flush=True)
    srv.serve_forever()


# ---------------------------------------------------------------- client side
def _target(t: str) -> tuple[str, int]:
    h, _, p = t.rpartition(":")
    return h, int(p)


def tls_context(a) -> ssl.SSLContext | None:
    if not a.tls:
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    if a.groups:
        ctx.set_groups(a.groups)
    if a.sigalgs:
        ctx.set_server_sigalgs(a.sigalgs)
        ctx.set_client_sigalgs(a.sigalgs)
    ctx.options |= ssl.OP_NO_TICKET
    for f in (a.trust or "").split(","):
        if f:
            ctx.load_verify_locations(cafile=f)
    if a.cert:
        ctx.load_cert_chain(a.cert, a.key)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _resolve(a) -> tuple:
    """Resolve --target ONCE, before any clock starts, and cache it on the args: the timed
    operation is TCP connect + TLS + first byte, never a name lookup (A and the half pairs
    dial the name `sidecar`, the pairs dial 127.0.0.1; all now time the same thing)."""
    if getattr(a, "_addr", None) is None:
        h, p = _target(a.target)
        fam, typ, proto, _, addr = socket.getaddrinfo(h, p, type=socket.SOCK_STREAM)[0]
        a._addr = (fam, typ, proto, addr)
    return a._addr


def _resolved(a) -> str:
    fam, _, _, addr = _resolve(a)
    return f"{addr[0]}:{addr[1]}" if fam == socket.AF_INET else f"[{addr[0]}]:{addr[1]}"


def _connect(a, ctx):
    fam, typ, proto, addr = _resolve(a)
    s = socket.socket(fam, typ, proto)
    s.settimeout(30)
    try:
        s.connect(addr)
    except OSError:
        s.close()
        raise
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if ctx is not None:
        s = ctx.wrap_socket(s, server_hostname=a.sni)
    return s


def _recv_exact(s, n: int) -> bytes:
    out = b""
    while len(out) < n:
        d = s.recv(n - len(out))
        if not d:
            raise ConnectionError(f"eof after {len(out)} of {n} bytes")
        out += d
    return out


def _cpu() -> float:
    r = resource.getrusage(resource.RUSAGE_SELF)
    return r.ru_utime + r.ru_stime


def _negotiated(s) -> dict | None:
    if not isinstance(s, ssl.SSLSocket):
        return None
    return {"tls_version": s.version(), "cipher": s.cipher()[0], "group": s.group(),
            "server_sigalg": s.server_sigalg(), "client_sigalg": s.client_sigalg()}


def hs(a) -> dict:
    ctx = tls_context(a)
    _resolve(a)  # outside the timed loop
    neg = None
    samples = []
    fails = 0
    for i in range(a.warmup + a.n):
        t0 = time.perf_counter_ns()
        try:
            s = _connect(a, ctx)
            s.sendall(b"P")
            if _recv_exact(s, 1) != b"p":
                raise ConnectionError("bad reply")
            t1 = time.perf_counter_ns()
            if neg is None:
                neg = _negotiated(s)
            s.close()
        except (OSError, ConnectionError, ssl.SSLError) as e:
            fails += 1
            if fails > max(5, a.n // 100):
                raise SystemExit(f"hs: too many failures ({fails}), last: {type(e).__name__}")
            continue
        if i >= a.warmup:
            samples.append((t1 - t0) / 1000.0)  # microseconds
    if a.out:
        with open(a.out, "w") as f:
            f.write("\n".join(f"{x:.1f}" for x in samples) + "\n")
    return {"kind": "hs", "n": len(samples), "warmup": a.warmup, "failures": fails, "unit": "us",
            "client_cpu_s": round(_cpu(), 3), "negotiated": neg, "samples_file": a.out,
            "target": a.target, "target_resolved": _resolved(a), "resolve": "once, before the timed loop"}


def bulk(a) -> dict:
    ctx = tls_context(a)
    s = _connect(a, ctx)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.sendall(b"P")
    _recv_exact(s, 1)  # handshake + first byte done before the clock starts
    c0 = _cpu()
    t0 = time.perf_counter()
    if a.dir == "down":
        s.sendall(b"B%d\n" % a.bytes)
        got = 0
        buf = bytearray(1 << 20)
        while True:
            k = s.recv_into(buf)
            if not k:
                break
            got += k
    else:
        s.sendall(b"U%d\n" % a.bytes)
        n = a.bytes
        while n > 0:
            k = min(n, len(BUF))
            s.sendall(BUF[:k])
            n -= k
        _recv_exact(s, 1)
        got = a.bytes
    dt = time.perf_counter() - t0
    s.close()
    if got != a.bytes:
        raise SystemExit(f"bulk: got {got} of {a.bytes} bytes")
    return {"kind": "bulk", "dir": a.dir, "bytes": got, "seconds": round(dt, 4),
            "MBps": round(got / 1e6 / dt, 2), "client_cpu_s": round(_cpu() - c0, 3)}


async def _http_conn(a, ctx, stop: list, counts: list, i: int, ready: asyncio.Event, opened: list) -> None:
    h, _ = _target(a.target)
    _, _, _, addr = _resolve(a)
    r, w = await asyncio.open_connection(addr[0], addr[1], ssl=ctx, server_hostname=a.sni if ctx else None)
    req = f"GET /bench HTTP/1.1\r\nHost: {a.sni or h}\r\n\r\n".encode()

    async def one() -> None:
        w.write(req)
        head = await r.readuntil(b"\r\n\r\n")
        cl = None
        for line in head.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                cl = int(line.split(b":", 1)[1])
        if cl is None:
            raise RuntimeError("response without Content-Length")
        await r.readexactly(cl)

    await one()  # warm-up request: handshake done before the clock
    opened[0] += 1
    if opened[0] == a.conc:
        ready.set()
    await ready.wait()
    while not stop[0]:
        await one()
        counts[i] += 1
    w.close()


async def _http(a) -> dict:
    ctx = tls_context(a)
    stop, counts, opened = [False], [0] * a.conc, [0]
    ready = asyncio.Event()
    tasks = [asyncio.create_task(_http_conn(a, ctx, stop, counts, i, ready, opened)) for i in range(a.conc)]
    await asyncio.wait_for(ready.wait(), 120)
    c0, t0 = _cpu(), time.perf_counter()
    base = sum(counts)
    await asyncio.sleep(a.secs)
    done, dt, c1 = sum(counts) - base, time.perf_counter() - t0, _cpu()
    stop[0] = True
    await asyncio.wait(tasks, timeout=30)
    for t in tasks:
        if t.done() and t.exception():
            raise SystemExit(f"http: {type(t.exception()).__name__}")
    return {"kind": "http", "conc": a.conc, "seconds": round(dt, 3), "requests": done,
            "rps": round(done / dt, 1), "client_cpu_s": round(c1 - c0, 3),
            "client_cpu_util": round((c1 - c0) / dt, 3)}


def _http_worker(a, conc, q) -> None:
    a.conc = conc
    try:
        q.put(asyncio.run(_http(a)))
    except BaseException as e:  # noqa: BLE001 - reported to the parent
        q.put({"error": f"{type(e).__name__}: {e}"})


def http(a) -> dict:
    """--procs P worker processes share the concurrency (one asyncio loop per process),
    so one saturated Python client core does not cap the measured rate. The workers
    are not clock-synchronised beyond starting together; each measures its own
    --secs window after all its connections are open, and the rates are summed."""
    if a.procs <= 1:
        return asyncio.run(_http(a))
    import multiprocessing as mp
    total = a.conc
    shares = [total // a.procs + (1 if i < total % a.procs else 0) for i in range(min(a.procs, total))]
    q = mp.Queue()
    ps = [mp.Process(target=_http_worker, args=(a, c, q)) for c in shares]
    for p in ps:
        p.start()
    res = [q.get(timeout=a.secs + 180) for _ in ps]
    for p in ps:
        p.join()
    if errs := [r["error"] for r in res if "error" in r]:
        raise SystemExit(f"http worker failed: {errs[0]}")
    return {"kind": "http", "conc": total, "procs": len(ps), "seconds": round(max(r["seconds"] for r in res), 3),
            "requests": sum(r["requests"] for r in res), "rps": round(sum(r["rps"] for r in res), 1),
            "client_cpu_s": round(sum(r["client_cpu_s"] for r in res), 3),
            "client_cpu_util": round(max(r["client_cpu_util"] for r in res), 3),
            "client_cpu_util_note": "max over worker processes (each is one core)"}


def hold(a) -> dict:
    ctx = tls_context(a)
    socks = []
    for _ in range(a.n):
        s = _connect(a, ctx)
        s.sendall(b"P")
        _recv_exact(s, 1)
        socks.append(s)
    t_ready = time.time()  # wall clock: the host reads the same clock for its RSS sample window
    if a.ready_file:
        with open(a.ready_file, "w") as f:
            f.write(str(len(socks)))
    time.sleep(a.secs)
    t_release = time.time()  # every link was up from t_ready to here
    for s in socks:  # every link still alive: one more ping each
        s.sendall(b"P")
        _recv_exact(s, 1)
        s.close()
    return {"kind": "hold", "n": len(socks), "held_s": a.secs, "alive_after_hold": len(socks),
            "t_ready": round(t_ready, 3), "t_release": round(t_release, 3)}


def main() -> None:
    ap = argparse.ArgumentParser(prog="benchtool")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=8080)
    for name in ("hs", "bulk", "http", "hold"):
        p = sub.add_parser(name)
        p.add_argument("--target", required=True)
        p.add_argument("--out")
        p.add_argument("--tls", action="store_true")
        p.add_argument("--groups")
        p.add_argument("--sigalgs")
        p.add_argument("--cert")
        p.add_argument("--key")
        p.add_argument("--trust")
        p.add_argument("--sni", default="sidecar")
        if name == "hs":
            p.add_argument("-n", type=int, default=1000)
            p.add_argument("--warmup", type=int, default=50)
        if name == "bulk":
            p.add_argument("--bytes", type=int, default=1 << 30)
            p.add_argument("--dir", choices=("down", "up"), default="down")
        if name == "http":
            p.add_argument("--conc", type=int, default=10)
            p.add_argument("--secs", type=float, default=10)
            p.add_argument("--procs", type=int, default=1)
        if name == "hold":
            p.add_argument("-n", type=int, default=100)
            p.add_argument("--secs", type=float, default=10)
            p.add_argument("--ready-file")
    a = ap.parse_args()
    if a.cmd == "serve":
        serve(a)
        return
    res = {"hs": hs, "bulk": bulk, "http": http, "hold": hold}[a.cmd](a)
    print(json.dumps(res), flush=True)


if __name__ == "__main__":
    sys.exit(main())
