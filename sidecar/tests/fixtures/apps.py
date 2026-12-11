"""Unmodified upstream apps for tests (ICD I-12). Run in-process on threads.

  HttpEcho(addr)    the v0 stdlib HTTP echo (tests/echo_app.py), counting requests
  TcpEcho(addr)     a raw TCP echo
  TcpEcho(addr, counter=True)
                    long-lived mode: streams "<n>\\n" every `interval` seconds
                    until the client closes, so a test can show a link stays up
                    and keeps passing data (I-9 rotation proofs)
addr is "unix:/path" or "host:port" (port 0 picks a free one; see .addr).
"""
from __future__ import annotations

import os
import socket
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # tests/ (echo_app)


def _listen(addr: str) -> tuple[socket.socket, str]:
    if addr.startswith("unix:"):
        path = addr[5:]
        if os.path.exists(path):
            os.unlink(path)
        s = socket.socket(socket.AF_UNIX)
        s.bind(path)
        s.listen(64)
        return s, addr
    host, _, port = addr.rpartition(":")
    s = socket.create_server((host or "127.0.0.1", int(port)))
    return s, f"{s.getsockname()[0]}:{s.getsockname()[1]}"


class HttpEcho:
    def __init__(self, addr: str):
        import echo_app
        self.requests: list[str] = []
        app = self

        class Counting(echo_app.Echo):  # Echo itself is untouched; this only counts requests
            def do_GET(self):
                app.requests.append(self.path)
                super().do_GET()

        self.addr = addr
        self.srv = echo_app.make_server(addr)
        self.srv.RequestHandlerClass = Counting
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.srv.shutdown()


class TcpEcho:
    def __init__(self, addr: str, counter: bool = False, interval: float = 0.2):
        self.sock, self.addr = _listen(addr)
        self.counter, self.interval = counter, interval
        self.connections = 0
        self.sent: dict[int, int] = {}  # connection number -> counter values sent
        self._stop = threading.Event()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while not self._stop.is_set():
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._serve, args=(c, self.connections), daemon=True).start()

    def _serve(self, c: socket.socket, n: int) -> None:
        with c:
            try:
                if self.counter:
                    i = 0
                    while not self._stop.is_set():
                        i += 1
                        c.sendall(f"{i}\n".encode())
                        self.sent[n] = i
                        time.sleep(self.interval)
                else:
                    while data := c.recv(65536):
                        c.sendall(data)
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        self.sock.close()
