"""A sidecar process for tests (ICD I-12): start from a config text or path,
capture stdout+stderr, wait for `ready` (or for the process to exit), talk to
the admin endpoint, send SIGHUP, slice the log per generation, stop.

    sc = SidecarProc(workdir, config_text=..., env={...})
    sc.ready            True once `ready` was logged, False if it exited first
    sc.admin("/about")  -> (status, body_text)  (unix:/path or host:port admin)
    sc.sighup(); sc.wait_event("reload_ok", generation=2)
    sc.generation_logs(2)  records logged after the reload that made generation 2
    sc.stop()           -> the whole output text (SIGTERM, then kill after 5 s)

The child runs with LATTICE_SIDECAR_TEST=1 unless env overrides it, so an
unregistered log event or field raises (and logs `log_field_refused`).
"""
from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

SIDECAR_DIR = Path(__file__).resolve().parents[2]


def clean_env(extra: dict | None = None, test_mode: bool = True) -> dict:
    """os.environ without any LATTICE_SIDECAR_* (a stray one would add a listener), plus EXTRA."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("LATTICE_SIDECAR_")}
    if test_mode:
        env["LATTICE_SIDECAR_TEST"] = "1"
    env.update(extra or {})
    return env


def run_cli(args: list[str], env: dict, timeout: float = 30) -> tuple[int, str]:
    r = subprocess.run([sys.executable, "-m", "lattice_sidecar", *args], cwd=SIDECAR_DIR, env=env,
                       capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout + r.stderr


def http(addr: str, path: str, method: str = "GET", timeout: float = 5) -> tuple[int, str]:
    """One plain-HTTP request to an admin address (unix:/path or host:port)."""
    if addr.startswith("unix:"):
        s = socket.socket(socket.AF_UNIX)
        target = addr[5:]
    else:
        host, _, port = addr.rpartition(":")
        s = socket.socket(socket.AF_INET6 if ":" in host.strip("[]") else socket.AF_INET)
        target = (host.strip("[]"), int(port))
    s.settimeout(timeout)
    try:
        s.connect(target)
        s.sendall(f"{method} {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        buf = b""
        while chunk := s.recv(65536):
            buf += chunk
    finally:
        s.close()
    text = buf.decode("utf-8", "replace")
    try:
        code = int(text.split()[1])
    except (IndexError, ValueError):
        code = 0
    return code, text


class SidecarProc:
    def __init__(self, workdir: Path, config_text: str | None = None, config_path: Path | None = None,
                 env: dict | None = None, args: list[str] | None = None, admin: str | None = None,
                 timeout: float = 15, test_mode: bool = True):
        self.workdir = Path(workdir)
        self.admin_addr = admin
        argv = list(args or [])
        if config_text is not None:
            config_path = self.workdir / f"sidecar-{id(self)}.toml"
            config_path.write_text(config_text)
        if config_path is not None:
            argv = ["--config", str(config_path), *argv]
        self.logf = self.workdir / f"sidecar-{id(self)}.log"
        self._fh = open(self.logf, "w")
        self.proc = subprocess.Popen([sys.executable, "-m", "lattice_sidecar", *argv], cwd=SIDECAR_DIR,
                                     env=clean_env(env, test_mode), stdout=self._fh, stderr=subprocess.STDOUT)
        self.ready = False
        deadline = time.time() + timeout
        while time.time() < deadline:
            if '"event":"ready"' in self.text():
                self.ready = True
                return
            if self.proc.poll() is not None:
                return
            time.sleep(0.05)
        raise AssertionError(f"sidecar neither ready nor exited in {timeout}s:\n{self.text()}")

    def text(self) -> str:
        return self.logf.read_text()

    def logs(self) -> list[dict]:
        out = []
        for ln in self.text().splitlines():
            try:
                out.append(json.loads(ln))
            except json.JSONDecodeError:
                out.append({"event": "raw", "line": ln})
        return out

    def events(self, event: str, **match) -> list[dict]:
        return [r for r in self.logs() if r.get("event") == event and all(r.get(k) == v for k, v in match.items())]

    def wait_event(self, event: str, timeout: float = 5.0, **match) -> dict:
        deadline = time.time() + timeout
        while time.time() < deadline:
            ev = self.events(event, **match)
            if ev:
                return ev[-1]
            time.sleep(0.05)
        raise AssertionError(f"no {event} {match} in log:\n{self.text()}")

    def admin(self, path: str, method: str = "GET") -> tuple[int, str]:
        if not self.admin_addr:
            raise ValueError("no admin address given")
        return http(self.admin_addr, path, method)

    def sighup(self) -> None:
        self.proc.send_signal(signal.SIGHUP)

    def generation_logs(self, generation: int) -> list[dict]:
        """Records logged after the reload that produced GENERATION (the
        reload_ok / reload_failed with that generation), up to the next one.
        Generation 1 = from startup."""
        out, cur = [], 1
        for r in self.logs():
            if r.get("event") in ("reload_ok", "reload_failed", "reload_requires_restart") and "generation" in r:
                cur = r["generation"]
            if cur == generation:
                out.append(r)
        return out

    def refused_fields(self) -> list[dict]:
        return self.events("log_field_refused")

    def stop(self, timeout: float = 5) -> str:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self._fh.close()
        return self.text()
