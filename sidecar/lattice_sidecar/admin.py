"""Plain-HTTP admin endpoints (ICD I-5): /health (process up), /ready (every
listener bound + a valid generation serving), /about == /version. Read-only,
GET/HEAD only.

/about is an allow-list: ABOUT_FIELDS at the top level (plus ABOUT_OPTIONAL
when its condition holds), per listener only config.SUMMARY_FIELDS, per
listener stats only STATS_FIELDS. No config value (name, host, path,
server_name) is served. The JSON body also passes through the log scrubber
as a last resort.

Values come from the shared `state` dict. Its keys (I-5):
  ready            bool                      S5 (__main__)
  generation       int, starts at 1          S5 (reload)
  last_reload      "ok" | "failed" | "none"  S5 (reload)
  listeners        [summary dict]            S1 (Listener.summary) via S5
  profiles         [str]                     S1 (profile names / custom[i])
  stats            [counter dict | None]     S5 (proxy)
  cert_days_left   [{listener, slot, days_left}]  S5
  kem_mode         str (validated)           S1, served only if LATTICE_KEM_MODE is set
A key the v0 runtime does not fill yet gets the v0-true default below
(generation 1, last_reload "none", no cert_days_left, profiles from the
listener summaries). A stats counter v0 does not keep is served as null.
"""
from __future__ import annotations

import asyncio
import json
import os
import ssl

from . import __version__
from . import product
from . import profile as prof
from .config import SUMMARY_FIELDS, Addr
from .logs import scrub_str

ABOUT_FIELDS = ("name", "version", "openssl", "profiles", "listeners", "stats", "generation", "last_reload",
                "cert_days_left")
ABOUT_OPTIONAL = ("kem_mode",)  # only when LATTICE_KEM_MODE is set
# Changed from v0: `accepted` (which counted rejected peers too) is `handshakes`; `active` is new.
STATS_FIELDS = ("listener", "handshakes", "active", "relayed", "handshake_failed", "peer_rejected",
                "upstream_failed")
CERT_DAYS_FIELDS = ("listener", "slot", "days_left")
LAST_RELOAD = ("ok", "failed", "none")


class Admin:
    def __init__(self, addr: Addr, state: dict):
        self.addr = addr
        self.state = state
        self.server = None

    def _profiles(self) -> list:
        if "profiles" in self.state:
            return list(self.state["profiles"])
        names = []
        for l in self.state["listeners"]:
            n = l.get("crypto_profile", l.get("profile"))
            if n not in names:
                names.append(n)
        return names

    def generation(self) -> int:
        return int(self.state.get("generation", 1))  # v0 runtime: exactly one generation

    def about(self) -> dict:
        last = self.state.get("last_reload", "none")
        out = {
            "name": product.PRODUCT_NAME,
            "version": __version__,
            "openssl": ssl.OPENSSL_VERSION,
            "profiles": self._profiles(),
            "listeners": [{k: l[k] for k in SUMMARY_FIELDS} for l in self.state["listeners"]],
            "stats": [{k: s.get(k) for k in STATS_FIELDS} for s in self.state["stats"] if s],
            "generation": self.generation(),
            "last_reload": last if last in LAST_RELOAD else "none",
            "cert_days_left": [{k: c.get(k) for k in CERT_DAYS_FIELDS} for c in self.state.get("cert_days_left", [])],
        }
        if os.environ.get("LATTICE_KEM_MODE"):
            out["kem_mode"] = self.state["kem_mode"] if "kem_mode" in self.state else prof.lcrypto.kem_mode()
        return out

    def route(self, path: str) -> tuple[int, dict]:
        if path == "/health":
            return 200, {"status": "ok"}
        if path == "/ready":
            ok = bool(self.state["ready"])
            return (200 if ok else 503), {"ready": ok, "generation": self.generation()}
        if path in ("/about", "/version"):
            return 200, self.about()
        return 404, {"error": "not found"}

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), 5)
            while (h := await asyncio.wait_for(reader.readline(), 5)) not in (b"\r\n", b"\n", b""):
                pass
            parts = line.decode("latin-1").split()
            if len(parts) < 2 or parts[0] not in ("GET", "HEAD"):
                code, body = 405, {"error": "GET only"}
            else:
                code, body = self.route(parts[1].split("?")[0])
            data = scrub_str(json.dumps(body, indent=1)).encode() + b"\n"
            reason = {200: "OK", 404: "Not Found", 405: "Method Not Allowed", 503: "Service Unavailable"}[code]
            writer.write(f"HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\n"
                         f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n".encode())
            if parts and parts[0] != "HEAD":
                writer.write(data)
            await writer.drain()
        except (OSError, asyncio.TimeoutError, UnicodeDecodeError):
            pass
        finally:
            writer.close()

    async def start(self) -> None:
        if self.addr.path:
            if os.path.exists(self.addr.path):
                os.unlink(self.addr.path)
            self.server = await asyncio.start_unix_server(self._handle, self.addr.path)
        else:
            self.server = await asyncio.start_server(self._handle, self.addr.host, self.addr.port)

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()
