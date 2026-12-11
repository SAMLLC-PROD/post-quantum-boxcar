"""Image HEALTHCHECK (ICD I-7): GET /ready on the CONFIGURED admin address.

Exit 0 = ready, or admin is off (nothing to check: the check is skipped).
A v1 config with no admin setting is NOT off: it is 127.0.0.1:9901 (ICD I-1).
Exit 1 = not ready, unreachable, or the admin setting cannot be read.
`--about-version` prints /about's `version` field (or "off"), for upgrade.sh.

The health check prints NOTHING, on purpose. Docker keeps HEALTHCHECK output in
`docker inspect`, which is an output under ICD I-4, and the admin address is a
config value. Only the exit code says anything.

Where the admin address comes from, in the sidecar's own order (config.py):
  1. LATTICE_SIDECAR_ADMIN in the sidecar process's environment, when non-empty
  2. [admin] listen in the config file: --config on the sidecar's command line,
     else LATTICE_SIDECAR_CONFIG, else /etc/lattice-sidecar/sidecar.toml
  "off" or "" = admin off. ${VAR} is expanded once, from the sidecar's
  environment. A wildcard bind (0.0.0.0, ::, empty host) is checked on loopback.
  Absent depends on the config schema (ICD I-1, S1 config.py V1_ADMIN_DEFAULT):
  a v1 file (`config_version` present) or, with no file, a v1 env listener (any of
  LATTICE_SIDECAR_{CRYPTO_PROFILE,CLASSICAL_FALLBACK,MAX_CONNECTION_AGE,RELOAD_WATCH}
  set) listens on 127.0.0.1:9901, and that is checked; a v0 file or v0 env = off.
The sidecar process is found under /proc (PID 1, or the process running
`-m lattice_sidecar` when an init sits at PID 1), so `docker run IMAGE --config X`
and `docker exec` env changes are seen the way the sidecar sees them.
tests/test_release_healthcheck.py checks this against config.load() for the same inputs.
stdlib only.
"""
from __future__ import annotations

import os
import re
import socket
import sys
import tomllib
from pathlib import Path

DEFAULT_CONFIG = "/etc/lattice-sidecar/sidecar.toml"
V1_ADMIN_DEFAULT = "127.0.0.1:9901"          # ICD I-1; = lattice_sidecar.config.V1_ADMIN_DEFAULT (S1)
_ENV_V1 = ("CRYPTO_PROFILE", "CLASSICAL_FALLBACK", "MAX_CONNECTION_AGE", "RELOAD_WATCH")
_VAR = re.compile(r"\$(\w+)|\$\{([^}]*)\}")


def _sidecar_proc(proc: Path = Path("/proc")) -> tuple[list[str], dict[str, str]]:
    """argv and environ of the sidecar process; ([], os.environ) if not found."""
    try:
        pids = ["1"] + sorted((p.name for p in proc.iterdir() if p.name.isdigit() and p.name != "1"), key=int)
    except OSError:
        return [], dict(os.environ)
    for pid in pids:
        try:
            argv = (proc / pid / "cmdline").read_bytes().split(b"\0")
            argv = [a.decode(errors="replace") for a in argv if a]
            if "lattice_sidecar" not in argv:
                continue
            env = {}
            for kv in (proc / pid / "environ").read_bytes().split(b"\0"):
                k, sep, v = kv.decode(errors="replace").partition("=")
                if sep:
                    env[k] = v
            return argv, env
        except OSError:
            continue
    return [], dict(os.environ)


def _expand(s: str, env: dict[str, str]) -> str:
    """os.path.expandvars semantics (unknown variables stay as written), from env."""
    def sub(m):
        name = m.group(1) or m.group(2)
        return env.get(name, m.group(0))
    return _VAR.sub(sub, s)


def admin_setting(argv: list[str], env: dict[str, str]) -> str | None:
    """The admin listen string as the sidecar would read it (None = off)."""
    if env.get("LATTICE_SIDECAR_ADMIN"):
        s = _expand(env["LATTICE_SIDECAR_ADMIN"], env)
    else:
        path = None
        for i, a in enumerate(argv):
            if a == "--config" and i + 1 < len(argv):
                path = argv[i + 1]
            elif a.startswith("--config="):
                path = a.split("=", 1)[1]
        path = path or env.get("LATTICE_SIDECAR_CONFIG") or None
        if path is None and not Path(DEFAULT_CONFIG).is_file():
            # env-only: v1 when a v1 variable is set (config.load's rule), else v0
            return V1_ADMIN_DEFAULT if any(env.get(f"LATTICE_SIDECAR_{k}") for k in _ENV_V1) else None
        with open(path or DEFAULT_CONFIG, "rb") as f:
            data = tomllib.load(f)
        s = data.get("admin", {}).get("listen")
        if s is None:
            # v1 (config_version present) defaults to loopback admin; v0 had none.
            # An invalid config_version makes the sidecar exit 2; checking is then right.
            return V1_ADMIN_DEFAULT if "config_version" in data else None
        s = _expand(s, env)
    s = s.strip()
    return None if s in ("", "off") else s


def target(s: str) -> tuple[str, object]:
    """('unix', path) or ('tcp', (host, port)), with wildcard hosts on loopback."""
    if s.startswith("unix:"):
        return "unix", s[5:]
    host, _, port = s.rpartition(":")
    host = host.strip("[]")
    if host in ("", "0.0.0.0"):
        host = "127.0.0.1"
    elif host == "::":
        host = "::1"
    return "tcp", (host, int(port))


def ready(kind: str, where, timeout: float = 2.0) -> bool:
    if kind == "unix":
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(where)
    else:
        s = socket.create_connection(where, timeout=timeout)
    with s:
        s.sendall(b"GET /ready HTTP/1.0\r\nHost: localhost\r\n\r\n")
        buf = b""
        while len(buf) < 64 and b"\r\n" not in buf:
            chunk = s.recv(64)
            if not chunk:
                break
            buf += chunk
    return buf.startswith((b"HTTP/1.0 200", b"HTTP/1.1 200"))


def about_version(kind: str, where, timeout: float = 2.0) -> str:
    """The `version` field of /about (a code-owned value, printable under I-4)."""
    import json
    if kind == "unix":
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(where)
    else:
        s = socket.create_connection(where, timeout=timeout)
    with s:
        s.sendall(b"GET /about HTTP/1.0\r\nHost: localhost\r\n\r\n")
        buf = b""
        while chunk := s.recv(65536):
            buf += chunk
    head, _, body = buf.partition(b"\r\n\r\n")
    v = json.loads(body).get("version")
    return v if isinstance(v, str) and re.fullmatch(r"[0-9A-Za-z.+-]{1,64}", v) else "?"


def main(proc: Path = Path("/proc")) -> int:
    if sys.argv[1:] == ["--about-version"]:
        # For upgrade.sh / rollback.sh: print /about's version, or "off" if admin is off.
        try:
            argv, env = _sidecar_proc(proc)
            s = admin_setting(argv, env)
            print("off" if s is None else about_version(*target(s)))
            return 0
        except Exception:     # noqa: BLE001
            print("?")
            return 1
    try:
        argv, env = _sidecar_proc(proc)
        s = admin_setting(argv, env)
        if s is None:
            return 0          # admin off: the check is skipped (ICD I-7)
        return 0 if ready(*target(s)) else 1
    except Exception:         # noqa: BLE001  any failure is "unhealthy", and silent
        return 1


if __name__ == "__main__":
    sys.exit(main())
