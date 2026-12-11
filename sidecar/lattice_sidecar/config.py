"""Sidecar config (ICD I-1): a mounted TOML file and/or LATTICE_SIDECAR_* env vars.

Only PATHS to key material are configured, never key material itself: a value
containing a PEM block is rejected (checked before AND after ${VAR} expansion),
and the image ships no keys.

Output rule (see errors.py, ICD I-4): no config VALUE and no unknown KEY NAME
is ever echoed in a log line, an error, /about, /health or --check output.
Errors name the field, its TOML line, and the expected type; listeners are
identified by index (file order, env listener last), custom profiles as
custom[i], never by name or address. Listener summaries are an allow-list of
validated fields (Listener.summary).

Schema v1 (`config_version = 1`; LATTICE_SIDECAR_CONFIG, default
/etc/lattice-sidecar/sidecar.toml):

    config_version = 1
    [admin]
    listen = "127.0.0.1:9901"          # v1 default; "off" disables
    [reload]                           # I-9 (S5 acts on it)
    on_sighup = true
    watch_files = false
    watch_interval = 30                # 5..3600 s
    [[listener]]
    name = "partner"                   # duplicates check only; never printed
    mode = "inbound"                   # inbound | outbound
    listen = "0.0.0.0:9443"            # host:port or unix:/path
    upstream = "127.0.0.1:5432"
    crypto_profile = "cnsa2"           # cnsa2 | web-compatible | custom:<name>
    classical_fallback = false
    cert = "/pki/server-mldsa87.crt"   # pq identity slot
    key = "/pki/server-mldsa87.key"
    classical_cert = "/pki/server-p384.crt"   # classical identity slot
    classical_key = "/pki/server-p384.key"
    trust = ["/pki/root-mldsa87.crt"]  # CA files, or "system" (web-compatible outbound)
    allowed_peers = "/pki/pins.txt"    # SHA-384 SPKI pins (file or list)
    server_name = "db.partner.example" # outbound; defaults to the upstream host
    handshake_timeout = 10             # 1..120 s
    max_connection_age = 0             # s, 0 = off (S5)
    web_pq_cert = false                # web-compatible inbound only: serve the pq slot (ICR-1-S2)
    [profile.lab-strict]               # custom profile, printed as custom[i]
    base = "cnsa2"
    groups = ["SecP384r1MLKEM1024"]
    sigalgs = ["mldsa87"]
    ciphersuites = ["TLS_AES_256_GCM_SHA384"]
    allow_pure_pq = false

A file WITHOUT config_version is a v0 file, read through the v0-compat path
(one `config_deprecated` event): `profile = "hybrid"` (or none) maps to the
built-in cnsa2-v0compat with classical_fallback on, `pqc-only` to the same with
it off, and every v0 rule and default stays (handshake_timeout (0, 300], no
admin listener unless asked for, `hybrid` on/off, no slot-algorithm checks).

Env listener (appended after the file's listeners): LATTICE_SIDECAR_LISTEN,
_UPSTREAM, _MODE, _NAME, _CERT, _KEY, _CLASSICAL_CERT, _CLASSICAL_KEY, _TRUST
(comma list or "system"), _ALLOWED_PEERS, _SERVER_NAME; v1: _CRYPTO_PROFILE,
_CLASSICAL_FALLBACK, _MAX_CONNECTION_AGE, _RELOAD_WATCH, _WEB_PQ_CERT; v0: _PROFILE, _HYBRID.
_ADMIN overrides [admin].listen. A v0 and a v1 variable together, or a variable
of the other version than the file, is a config error. With no file, the env
listener is v1 when a v1 variable is set, else v0. An env variable set to the
empty string counts as unset, except _ALLOWED_PEERS: set-but-empty (or blank)
is an empty allowlist and a ConfigError, like `allowed_peers = []` / `""` in a
file and a pin file with no pins (ICD I-1, ICR-2-S8). Unset or key absent = no
pinning.

web_pq_cert (the maintainer's ruling on ICR-1-S2, 2026-12-08): a web-compatible inbound
listener serves its CLASSICAL certificate by default; the pq identity slot
(cert/key) is opt-in with web_pq_cert = true, because stock Chrome 158+ offers
mldsa* sigalgs, is then given the ML-DSA certificate, and refuses it (no public
CA issues one). cert/key without the opt-in is a config error, never ignored.
The key exchange is unchanged (hybrid). cnsa2 is unchanged (ML-DSA-87 only).
"""
from __future__ import annotations

import os
import re
import tomllib
from collections import namedtuple
from dataclasses import dataclass, field
from pathlib import Path

from . import logs
from . import profile as prof
from .errors import SafeError, os_reason  # noqa: F401  (os_reason re-exported)

DEFAULT_CONFIG = "/etc/lattice-sidecar/sidecar.toml"
CONFIG_VERSION = 1
CONFIG_VERSIONS = (0, 1)   # schema versions this build reads (0 = v0-compat path); RELEASE-MANIFEST (ICR-2-S6)
V1_ADMIN_DEFAULT = "127.0.0.1:9901"
_PIN_RE = re.compile(r"^[0-9a-f]{96}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_PEM_RE = re.compile(r"-{3,}\s*BEGIN", re.IGNORECASE)
_PORT_RE = re.compile(r"^[0-9]{1,5}$")
_INT_RE = re.compile(r"^[0-9]{1,9}$")
_DNS_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


# ------------------------------------------------------------ field registry
# ICD I-1: every key (file and env) -> FieldSpec(kind, printable, env). The I-4
# gate (tests/conformance/test_no_secrets.py) plants secrets into every entry,
# and the parser's known-key sets below are DERIVED from this table, so a key
# cannot be accepted without being in it. printable is True only for enum,
# bool and int_range, and those values are printed only after validation.

FieldSpec = namedtuple("FieldSpec", "kind printable env")
KINDS = ("enum", "bool", "int_range", "string", "path", "path_list", "pin_list", "addr")
PRINTABLE_KINDS = ("enum", "bool", "int_range")


def _f(kind: str, env: str | None = None) -> FieldSpec:
    assert kind in KINDS
    return FieldSpec(kind, kind in PRINTABLE_KINDS, env)


_E = "LATTICE_SIDECAR_"
FIELD_REGISTRY: dict[str, FieldSpec] = {
    "config_version": _f("int_range"),
    "admin.listen": _f("addr", _E + "ADMIN"),
    "reload.on_sighup": _f("bool"),
    "reload.watch_files": _f("bool", _E + "RELOAD_WATCH"),
    "reload.watch_interval": _f("int_range"),
    "listener.name": _f("string", _E + "NAME"),
    "listener.mode": _f("enum", _E + "MODE"),
    "listener.listen": _f("addr", _E + "LISTEN"),
    "listener.upstream": _f("addr", _E + "UPSTREAM"),
    # `custom:<name>` carries the operator's profile name: not printable as given
    # (the resolved profile is printed as a built-in name or custom[i]).
    "listener.crypto_profile": _f("string", _E + "CRYPTO_PROFILE"),
    "listener.classical_fallback": _f("bool", _E + "CLASSICAL_FALLBACK"),
    "listener.profile": _f("enum", _E + "PROFILE"),      # v0 files only
    "listener.hybrid": _f("bool", _E + "HYBRID"),        # v0 files only
    "listener.cert": _f("path", _E + "CERT"),
    "listener.key": _f("path", _E + "KEY"),
    "listener.classical_cert": _f("path", _E + "CLASSICAL_CERT"),
    "listener.classical_key": _f("path", _E + "CLASSICAL_KEY"),
    "listener.trust": _f("path_list", _E + "TRUST"),
    "listener.allowed_peers": _f("pin_list", _E + "ALLOWED_PEERS"),
    "listener.server_name": _f("string", _E + "SERVER_NAME"),
    "listener.handshake_timeout": _f("int_range"),
    "listener.max_connection_age": _f("int_range", _E + "MAX_CONNECTION_AGE"),
    "listener.web_pq_cert": _f("bool", _E + "WEB_PQ_CERT"),   # ICR-1-S2 ruling
    # Algorithm names are printable only once the running OpenSSL accepted them.
    "profile.*.base": _f("enum"),
    "profile.*.groups": _f("enum"),
    "profile.*.sigalgs": _f("enum"),
    "profile.*.ciphersuites": _f("enum"),
    "profile.*.allow_pure_pq": _f("bool"),
    "env.LATTICE_SIDECAR_CONFIG": _f("path", _E + "CONFIG"),
}

V0_ONLY = frozenset({"profile", "hybrid"})                                # listener keys
V1_ONLY = frozenset({"crypto_profile", "classical_fallback", "max_connection_age", "web_pq_cert"})


def _keys(prefix: str) -> frozenset:
    return frozenset(k[len(prefix):] for k in FIELD_REGISTRY if k.startswith(prefix))


_LISTENER_ALL = _keys("listener.")
_KNOWN_V0 = _LISTENER_ALL - V1_ONLY
_KNOWN_V1 = _LISTENER_ALL - V0_ONLY
_KNOWN = _KNOWN_V0  # v0 name, read by older tests
_ADMIN_KNOWN = _keys("admin.")
_RELOAD_KNOWN = _keys("reload.")
_PROFILE_KNOWN = _keys("profile.*.")
_TOP_V0 = frozenset({"admin", "listener"})
_TOP_V1 = frozenset({"admin", "listener", "reload", "profile"} | {k for k in FIELD_REGISTRY if "." not in k})
_TOP_KNOWN = _TOP_V0

_ENV_V0 = frozenset({"PROFILE", "HYBRID"})
_ENV_V1 = frozenset({"CRYPTO_PROFILE", "CLASSICAL_FALLBACK", "MAX_CONNECTION_AGE", "RELOAD_WATCH", "WEB_PQ_CERT"})


def _hostname_ok(h: str) -> bool:
    """A DNS name or an IP literal: what TLS SNI / hostname checking accepts.
    Anything else fails at dial time with an exception, so refuse it here."""
    import ipaddress
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    h = h[:-1] if h.endswith(".") else h
    return 0 < len(h) <= 253 and all(_DNS_LABEL_RE.match(x) for x in h.split("."))


def has_pem(s: str) -> bool:
    return bool(_PEM_RE.search(s))


class ConfigError(SafeError, ValueError):
    """Message names fields/lines/types only (see errors.SafeError)."""


ProfileError = prof.ProfileError


def _tname(v) -> str:
    """TOML type of a value, for 'expected X, got Y' messages."""
    return {str: "string", bool: "boolean", int: "integer", float: "float", list: "array",
            dict: "table"}.get(type(v), "date/time")


@dataclass(frozen=True)
class Addr:
    host: str | None = None
    port: int | None = None
    path: str | None = None  # unix socket

    @classmethod
    def parse(cls, s, field: str = "address") -> "Addr":
        if not isinstance(s, str):
            raise ConfigError(f"{field}: expected a string (host:port or unix:/path), got {_tname(s)}")
        s = s.strip()
        if s.startswith("unix:"):
            if not s[5:]:
                raise ConfigError(f"{field}: empty unix socket path")
            if len(s[5:].encode()) > 107:  # sun_path is 108 bytes with the NUL
                raise ConfigError(f"{field}: unix socket path longer than 107 bytes")
            return cls(path=s[5:])
        host, sep, port = s.rpartition(":")
        if not sep or not _PORT_RE.match(port) or not 1 <= int(port) <= 65535:
            raise ConfigError(f"{field}: must be host:port (port 1-65535) or unix:/path")
        return cls(host=host.strip("[]") or "0.0.0.0", port=int(port))

    def __str__(self) -> str:
        """Internal use (dialing, duplicate detection). Never logged: an address
        is a config value."""
        return f"unix:{self.path}" if self.path else f"{self.host}:{self.port}"

    def public(self) -> dict:
        """The printable part: transport and a validated port number. Host and
        socket path are config values and are not printed."""
        return {"transport": "unix"} if self.path else {"transport": "tcp", "port": self.port}


# The ONLY keys Listener.summary() emits. /about, config_ok and
# listener_started print exactly these; tests pin the set.
SUMMARY_FIELDS = ("listener", "mode", "profile", "classical_fallback", "listen", "upstream", "identity",
                  "classical_identity", "trust_anchors", "trust_system", "peer_cert_required", "pinned_peers",
                  "pins_from", "server_name_set", "handshake_timeout", "max_connection_age", "web_pq_cert", "crypto")


@dataclass
class Listener:
    name: str
    mode: str
    listen: Addr
    upstream: Addr
    profile: str = "hybrid"          # prof.ProfileName once loaded (printable name + .crypto)
    cert: str | None = None
    key: str | None = None
    classical_cert: str | None = None
    classical_key: str | None = None
    trust: list[str] = field(default_factory=list)
    allowed_peers: frozenset[str] = frozenset()
    allowed_peers_source: str | None = None  # "file" | "inline" | None
    server_name: str | None = None
    handshake_timeout: float = 10.0
    index: int = 0
    labels: dict = field(default_factory=dict, repr=False)  # field -> "listener[0].key (line 9)"
    crypto: "prof.Crypto | None" = None
    classical_fallback: bool = True
    trust_system: bool = False
    max_connection_age: int = 0
    web_pq_cert: bool = False
    pin_index: dict = field(default_factory=dict, repr=False)  # pin -> 1-based entry index (I-3)
    config_version: int = 0

    def where(self, *fields: str) -> str:
        """Error label for FIELDS (names and line numbers, never values)."""
        return " + ".join(self.labels.get(f, f"{self.label}.{f}") for f in fields)

    @property
    def require_peer_cert(self) -> bool:
        return bool(self.allowed_peers) or (self.mode == "inbound" and bool(self.trust))

    @property
    def label(self) -> str:
        return f"listener[{self.index}]"

    def peer_pin_index(self, pin: str | None) -> int | None:
        """The printable stand-in for an accepted peer's pin (I-3): its 1-based
        entry index in allowed_peers (n-th pin line of the file, n-th list item)."""
        return self.pin_index.get(pin) if pin else None

    def summary(self) -> dict:
        """Allow-list of validated fields only: enums, booleans, counts, ports.
        No name, host, path, server_name or custom profile name (config values)."""
        out = {
            "listener": self.index, "mode": self.mode, "profile": str(self.profile),
            "classical_fallback": self.classical_fallback,
            "listen": self.listen.public(), "upstream": self.upstream.public(),
            "identity": bool(self.cert), "classical_identity": bool(self.classical_cert),
            "trust_anchors": len(self.trust), "trust_system": self.trust_system,
            "peer_cert_required": self.require_peer_cert,
            "pinned_peers": len(self.allowed_peers), "pins_from": self.allowed_peers_source,
            "server_name_set": self.mode == "outbound" and bool(self.server_name),
            "handshake_timeout": float(self.handshake_timeout),
            "max_connection_age": int(self.max_connection_age),
            "web_pq_cert": self.web_pq_cert,
            "crypto": prof.describe(self),
        }
        assert tuple(out) == SUMMARY_FIELDS
        return out


@dataclass(frozen=True)
class Reload:
    """[reload] (I-9). S5 acts on it; S1 parses and validates it."""
    on_sighup: bool = True
    watch_files: bool = False
    watch_interval: int = 30


@dataclass
class Config:
    listeners: list[Listener]
    admin: Addr | None
    version: int = 0                       # 0 = v0 file / env (v0-compat path), 1 = v1
    reload: Reload = field(default_factory=Reload)
    profiles: list = field(default_factory=list)   # custom prof.Profile, custom[i] order

    def profile_names(self) -> list[str]:
        """The `profiles` value of the shared state and the `starting` event (I-5)."""
        return prof.state_profiles(self.listeners)

    def warnings(self) -> list[str]:
        """The `warnings` value of the `starting` event (I-5): code-owned text,
        listener indexes only. Today one kind: a web-compatible inbound listener
        that opted in to serving its ML-DSA certificate (ICR-1-S2 ruling)."""
        return [f"{l.label}: web_pq_cert = true: stock Chrome (158+) offers ML-DSA, is served the ML-DSA "
                "certificate and rejects it (no public CA issues one); browsers need the classical slot only"
                for l in self.listeners if l.web_pq_cert]


# --- where a value came from (for error messages: field + line, never value) ---

_ENV_KEYS = {"name": "NAME", "mode": "MODE", "listen": "LISTEN", "upstream": "UPSTREAM",
             "profile": "PROFILE", "hybrid": "HYBRID", "cert": "CERT", "key": "KEY",
             "classical_cert": "CLASSICAL_CERT", "classical_key": "CLASSICAL_KEY", "trust": "TRUST",
             "allowed_peers": "ALLOWED_PEERS", "server_name": "SERVER_NAME", "crypto_profile": "CRYPTO_PROFILE",
             "classical_fallback": "CLASSICAL_FALLBACK", "max_connection_age": "MAX_CONNECTION_AGE",
             "web_pq_cert": "WEB_PQ_CERT"}
assert {f"{_E}{v}" for v in _ENV_KEYS.values()} <= {s.env for s in FIELD_REGISTRY.values()}

_KEY_RE = re.compile(r"""^\s*("(?:[^"\\]|\\.)*"|'[^']*'|[A-Za-z0-9_-]+)\s*[.=]""")
_HDR_RE = re.compile(r"^\s*(\[\[?)\s*([^\]]*?)\s*\]\]?\s*(#.*)?$")


def _split_dotted(name: str) -> list[str]:
    """`profile."a.b"` -> ["profile", "a.b"] (quotes respected, best effort)."""
    parts, cur, q = [], "", None
    for ch in name:
        if q:
            if ch == q:
                q = None
            else:
                cur += ch
        elif ch in "\"'":
            q = ch
        elif ch == ".":
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    parts.append(cur.strip())
    return parts


class _Lines:
    """Line numbers of `key =` lines per table, from the raw TOML text, so an
    error can say WHERE without saying WHAT. Best effort: dotted and inline
    tables get no line number."""

    def __init__(self, text: str = ""):
        self.at: dict[tuple, list[int]] = {}
        sect: tuple = ("",)
        n_listener = -1
        in_multiline = None
        for ln, line in enumerate(text.splitlines(), 1):
            if in_multiline:
                if line.count(in_multiline) % 2 == 1:
                    in_multiline = None
                continue
            h = _HDR_RE.match(line)
            if h and "=" not in line.split("#")[0]:
                parts = _split_dotted(h.group(2))
                if h.group(1) == "[[" and parts == ["listener"]:
                    n_listener += 1
                    sect = ("listener", n_listener)
                elif len(parts) == 2 and parts[0] == "profile":
                    sect = ("profile", parts[1])
                    self.at.setdefault((("profile",), parts[1]), []).append(ln)
                    self.at.setdefault((("",), "profile"), []).append(ln)
                else:
                    name = h.group(2).strip().strip("\"'")
                    sect = (name,)
                    self.at.setdefault((("",), name), []).append(ln)  # a [table] is a top-level key
                continue
            k = _KEY_RE.match(line)
            if k:
                key = k.group(1)
                if key[0] in "\"'":
                    key = key[1:-1]
                self.at.setdefault((sect, key), []).append(ln)
                for q in ('"""', "'''"):
                    if line.count(q) % 2 == 1:
                        in_multiline = q

    def line(self, sect: tuple, key: str) -> int | None:
        lines = self.at.get((sect, key))
        return lines[0] if lines else None


class _Where:
    """Error labels for one table: `listener[0].key (line 7)` for the file,
    `listener[1] LATTICE_SIDECAR_KEY` for the env listener."""

    def __init__(self, base: str, sect: tuple, lines: _Lines | None, env: bool = False):
        self.base, self.sect, self.lines, self.env = base, sect, lines, env

    def __call__(self, key: str | None = None, sub: str = "") -> str:
        if key is None:
            return self.base
        if self.env:
            return f"{self.base} LATTICE_SIDECAR_{_ENV_KEYS.get(key, key.upper())}{sub}"
        ln = self.lines.line(self.sect, key) if self.lines else None
        return f"{self.base}.{key}{sub}" + (f" (line {ln})" if ln else "")

    def unknown(self, keys, known) -> ConfigError:
        """Unknown keys by COUNT and LINE: the key text itself may be a pasted secret."""
        lines = sorted(ln for k in keys for ln in ((self.lines.at.get((self.sect, k)) or [])
                                                   if self.lines else []))
        n = len(keys)
        at = f" at line{'s' if len(lines) > 1 else ''} {', '.join(map(str, lines))}" if lines else ""
        return ConfigError(f"{self.base}: {n} unknown key{'s' if n > 1 else ''}{at} "
                           f"(names not shown; known keys: {', '.join(sorted(known))})")


# Enum literals are safe to keep out of the redaction set (they are printed
# as validated values); every other string the config supplies is registered
# with logs as a last-resort redaction.
_ENUMS = frozenset({"inbound", "outbound", "hybrid", "pqc-only", "off", "on", "true", "false", "yes", "no",
                    "cnsa2", "web-compatible", "system"})


def _note_secretish(*vals) -> None:
    for v in vals:
        if isinstance(v, str) and v.strip().lower() not in _ENUMS:
            logs.add_redaction(v)
        elif isinstance(v, list):
            _note_secretish(*v)


def _expand(v, where: str):
    """${VAR}-expand one string. The PEM check runs on the raw value AND on the
    expanded one: `key = "${SECRET}"` only becomes a PEM after expansion."""
    if has_pem(v):
        raise ConfigError(f"{where}: inline PEM in config: mount key material as files and give paths")
    out = os.path.expandvars(v)
    _note_secretish(v, out)
    if has_pem(out):
        raise ConfigError(f"{where}: inline PEM after ${{VAR}} expansion: "
                          "mount key material as files and give paths")
    return out


def load_pin_list(spec, where: str = "allowed_peers") -> tuple[dict[str, int], str | None]:
    """Pins from a list, or from a file (one hex SHA-384 per line, text after
    the first whitespace and '#' lines ignored) -> ({pin: 1-based entry index},
    source). The index is what logs print for an accepted peer (I-3).

    ICD I-1 "an empty pin allowlist is an error" (ICR-2-S8): `None` (the key is
    absent, or LATTICE_SIDECAR_ALLOWED_PEERS is unset) means no pinning. A value
    that is PRESENT but empty (`[]`, `""`, blank, a ${VAR} that expanded to
    nothing, an env variable set to empty) is refused like a pin file with no
    pins: emptying the list must never widen access to "anyone the CA signed"."""
    if spec is None:
        return {}, None
    if isinstance(spec, str) and not spec.strip():
        raise ConfigError(f"{where} is empty: refusing to run with an empty allowlist")
    if isinstance(spec, str):
        source = "file"
        try:
            lines = Path(spec).read_text().splitlines()
        except (OSError, UnicodeDecodeError) as e:
            why = os_reason(e) if isinstance(e, OSError) else "not a UTF-8 text file"
            raise ConfigError(f"{where}: cannot read pin file ({why})") from None
        raw = [(n, ln.split()[0]) for n, ln in enumerate(lines, 1)
               if ln.strip() and not ln.lstrip().startswith("#")]
        what = where + ": pin file line {}"
    else:
        source, raw = "inline", list(enumerate(spec, 1))
        what = where + ": entry #{}"
    pins: dict[str, int] = {}
    for entry, (n, p) in enumerate(raw, 1):
        # Never echo the entry: a key file mounted here by mistake would leak.
        p = str(p).strip().lower().replace(":", "")
        if p.startswith("sha384/"):
            p = p[7:]
        if not _PIN_RE.match(p):
            raise ConfigError(f"{what.format(n)} is not a hex SHA-384 SPKI pin (96 hex digits)")
        pins.setdefault(p, entry)
    if not pins:
        raise ConfigError(f"{where} is empty: refusing to run with an empty allowlist")
    return pins, source


def load_pins(spec, where: str = "allowed_peers") -> tuple[frozenset[str], str | None]:
    """v0 signature: (pins, source)."""
    pins, source = load_pin_list(spec, where)
    return frozenset(pins), source


_STR_FIELDS = ("name", "mode", "listen", "upstream", "profile", "crypto_profile", "cert", "key", "classical_cert",
               "classical_key", "server_name")


def _typed(raw: dict, w: _Where) -> dict:
    """Type-check every known field (by field name + expected type), then
    ${VAR}-expand the strings. Unknown keys were refused before this."""
    d: dict = {}
    for k, v in raw.items():
        if k in _STR_FIELDS:
            if not isinstance(v, str):
                raise ConfigError(f"{w(k)}: expected a string, got {_tname(v)}")
            d[k] = _expand(v, w(k))
        elif k in ("hybrid", "classical_fallback", "web_pq_cert"):
            if isinstance(v, str):
                v = _expand(v, w(k))
            elif not isinstance(v, bool):
                raise ConfigError(f"{w(k)}: expected a boolean or on/off, got {_tname(v)}")
            d[k] = v
        elif k in ("trust", "allowed_peers"):
            if isinstance(v, str):
                d[k] = _expand(v, w(k))
            elif isinstance(v, list):
                out = []
                for i, x in enumerate(v):
                    if not isinstance(x, str):
                        raise ConfigError(f"{w(k, f'[{i}]')}: expected a string, got {_tname(x)}")
                    out.append(_expand(x, w(k, f"[{i}]")))
                d[k] = out
            else:
                raise ConfigError(f"{w(k)}: expected a string or array of strings, got {_tname(v)}")
        elif k in ("handshake_timeout", "max_connection_age"):
            if isinstance(v, str):
                v = _expand(v, w(k))
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ConfigError(f"{w(k)}: expected a number of seconds, got {_tname(v)}")
            d[k] = v
    return d


def _bool(v, where: str) -> bool:
    """A v1 boolean: TOML true/false, or on|off|true|false|yes|no|1|0 (env)."""
    if isinstance(v, bool):
        return v
    s = v.strip().lower() if isinstance(v, str) else None
    if s in ("1", "on", "true", "yes"):
        return True
    if s in ("0", "off", "false", "no"):
        return False
    raise ConfigError(f"{where}: expected a boolean (true/false or on/off)")


def _int(v, where: str, lo: int, hi: int) -> int:
    if isinstance(v, bool):
        raise ConfigError(f"{where}: expected an integer number of seconds ({lo}..{hi})")
    if isinstance(v, str) and _INT_RE.match(v.strip()):
        v = int(v.strip())
    if not isinstance(v, int) or not lo <= v <= hi:
        raise ConfigError(f"{where}: expected an integer number of seconds ({lo}..{hi})")
    return v


def _timeout(v, where: str) -> float:
    """v0 rule: a number of seconds in (0, 300]."""
    try:
        t = float(v)
    except (TypeError, ValueError):
        raise ConfigError(f"{where}: expected a number of seconds") from None
    if not 0 < t <= 300:
        raise ConfigError(f"{where}: must be in (0, 300] seconds")
    return t


def _profile_label(e: prof.ProfileSpecError, w: _Where) -> str:
    return w(e.key, f"[{e.index}]" if e.index is not None else "")


def _resolve_profile(spec: str, w: _Where, customs: dict) -> prof.Profile:
    """crypto_profile value -> Profile (built-in, or custom:<name> -> custom[i])."""
    if spec in prof.BUILTINS:
        return prof.builtin(spec)
    if spec.startswith("custom:") and spec[7:] in customs:
        return customs[spec[7:]]
    if spec.startswith("custom:"):
        raise ConfigError(f"{w('crypto_profile')}: names no [profile.<name>] table of this file")
    raise ConfigError(f"{w('crypto_profile')}: must be one of {'|'.join(prof.BUILTINS)}|custom:<name>")


def _crypto(p: prof.Profile, w: _Where, label: str, **kw) -> prof.Crypto:
    try:
        return prof.effective(p, **kw)
    except prof.ProfileSpecError as e:  # a built-in that breaks its own rules: a code bug, refuse anyway
        raise prof.ProfileError(f"{label}: built-in profile {p.name}: {e.key}: {e.msg}") from None
    except prof.ProfileError as e:
        raise prof.ProfileError(f"{label}: {e}") from None


def _listener(raw: dict, idx: int, w: _Where, version: int, customs: dict, env) -> Listener:
    known = _KNOWN_V1 if version else _KNOWN_V0
    if unknown := [k for k in raw if k not in known]:
        other = [k for k in unknown if k in _LISTENER_ALL]  # known keys of the other schema version
        if other:
            k = sorted(other)[0]
            hint = ("a v1 key: this file has no config_version = 1 (read as v0)" if not version else
                    "a v0 key: in a v1 file use crypto_profile and classical_fallback")
            raise ConfigError(f"{w(k)}: {hint}")
        _note_secretish(*unknown)
        raise w.unknown(unknown, known)
    d = _typed(raw, w)
    name = d.get("name") or f"listener{idx}"
    if not _NAME_RE.match(name):
        raise ConfigError(f"{w('name')}: must match [A-Za-z0-9_.-]{{1,64}}")
    for req in ("listen", "upstream"):
        if not d.get(req):
            raise ConfigError(f"{w(req)}: required")
    mode = d.get("mode", "inbound")
    if mode not in ("inbound", "outbound"):
        raise ConfigError(f"{w('mode')}: must be inbound|outbound")
    classical_identity = bool(d.get("classical_cert"))
    if version == 0:
        pname = d.get("profile", "hybrid")
        if "hybrid" in d:
            h = d["hybrid"]
            h = h if isinstance(h, bool) else h.strip().lower() in ("1", "on", "true", "yes")
            pname = "hybrid" if h else "pqc-only"
        if pname not in prof.PROFILES:
            raise ConfigError(f"{w('profile')}: must be one of {'|'.join(prof.PROFILES)}")
        fallback = pname == "hybrid"
        crypto = _crypto(prof.builtin(prof.V0COMPAT), w, w(), fallback=fallback, mode=mode,
                         classical_identity=classical_identity, env=env)
        hs_timeout = _timeout(d.get("handshake_timeout", 10.0), w("handshake_timeout"))
        max_age = 0
        web_pq = False
    else:
        p = _resolve_profile(d.get("crypto_profile", "cnsa2"), w, customs)
        pname = p.name
        fallback = _bool(d.get("classical_fallback", False), w("classical_fallback"))
        crypto = _crypto(p, w, w(), fallback=fallback, mode=mode, classical_identity=classical_identity, env=env)
        hs_timeout = float(_int(d.get("handshake_timeout", 10), w("handshake_timeout"), 1, 120))
        max_age = _int(d.get("max_connection_age", 0), w("max_connection_age"), 0, 31_536_000)
        web_pq = _bool(d.get("web_pq_cert", False), w("web_pq_cert"))
    trust = d.get("trust") or []
    trust_system = False
    if version and isinstance(trust, str) and trust.strip() == "system":
        trust, trust_system = [], True
    elif isinstance(trust, str):
        trust = [t for t in (x.strip() for x in trust.split(",")) if t]
    pins, pin_src = load_pin_list(d.get("allowed_peers"), w("allowed_peers"))
    lst = Listener(
        name=name, mode=mode, listen=Addr.parse(d["listen"], w("listen")),
        upstream=Addr.parse(d["upstream"], w("upstream")),
        profile=prof.named(pname, crypto), cert=d.get("cert"), key=d.get("key"),
        classical_cert=d.get("classical_cert"), classical_key=d.get("classical_key"),
        trust=list(trust), allowed_peers=frozenset(pins), allowed_peers_source=pin_src,
        server_name=d.get("server_name"), handshake_timeout=hs_timeout, index=idx,
        labels={f: w(f) for f in ("cert", "key", "classical_cert", "classical_key", "trust")},
        crypto=crypto, classical_fallback=fallback, trust_system=trust_system, max_connection_age=max_age,
        web_pq_cert=web_pq, pin_index=pins, config_version=version,
    )
    if bool(lst.cert) != bool(lst.key):
        raise ConfigError(f"{w()}: cert and key go together")
    if bool(lst.classical_cert) != bool(lst.classical_key):
        raise ConfigError(f"{w()}: classical_cert and classical_key go together")
    if lst.classical_cert and crypto.classical_slot == ():
        if version == 0:
            raise ConfigError(f"{w('classical_cert')}: only makes sense with profile=hybrid")
        why = ("needs classical_fallback = true" if crypto.profile.classical_slot_needs_fallback
               else "has no algorithm this profile's sigalgs can sign with")
        raise ConfigError(f"{w('classical_cert')}: the classical identity slot {why} under profile {pname}")
    if lst.cert and crypto.pq_slot == ():
        raise ConfigError(f"{w('cert')}: the pq identity slot has no algorithm this profile's sigalgs can sign with")
    if trust_system:
        if not crypto.profile.trust_system:
            raise ConfigError(f"{w('trust')}: \"system\" (the Web PKI bundle) is not allowed under profile "
                              f"{pname} (Web PKI is not CNSA)")
        if mode != "outbound":
            raise ConfigError(f"{w('trust')}: \"system\" is for outbound listeners only")
    if mode == "inbound":
        if crypto.profile.inbound_requires == "classical" and not lst.classical_cert:
            raise ConfigError(f"{w()}: inbound under profile {pname} needs a classical identity "
                              "(classical_cert/classical_key): browsers do not accept ML-DSA web certs")
        if crypto.profile.inbound_requires == "pq" and not lst.cert:
            raise ConfigError(f"{w()}: inbound needs an ML-DSA-87 identity (cert/key)" if version == 0 else
                              f"{w()}: inbound under profile {pname} needs a pq identity (cert/key)")
        if pins and not trust:
            raise ConfigError(f"{w('allowed_peers')}: needs 'trust' (the CA that issues peer certs)")
    else:
        if not trust and not trust_system:
            raise ConfigError(f"{w()}: outbound must verify the remote: set 'trust'")
        if lst.upstream.path and not lst.server_name:
            raise ConfigError(f"{w('server_name')}: required for outbound to a unix socket")
        if lst.server_name is None:
            lst.server_name = lst.upstream.host
        if not _hostname_ok(lst.server_name):
            raise ConfigError(f"{w('server_name') if 'server_name' in d else w('upstream')}: "
                              "must be a DNS name or IP address (it is the TLS server name)")
    if crypto.profile.inbound_pq_cert_opt_in:
        # ICR-1-S2 ruling (2026-12-08): the classical certificate is what a
        # web-compatible inbound listener serves by default; the pq slot is opt-in.
        if web_pq and mode != "inbound":
            raise ConfigError(f"{w('web_pq_cert')}: applies to inbound listeners only (the server certificate)")
        if web_pq and not lst.cert:
            raise ConfigError(f"{w('web_pq_cert')}: true needs the pq identity slot (cert/key)")
        if mode == "inbound" and lst.cert and not web_pq:
            raise ConfigError(f"{w('cert')}: the pq identity slot of a {pname} inbound listener is opt-in: "
                              "set web_pq_cert = true (stock Chrome 158+ is then served the ML-DSA certificate "
                              "and rejects it)")
    elif web_pq:
        raise ConfigError(f"{w('web_pq_cert')}: only for web-compatible (and custom profiles based on it); "
                          f"profile {pname} serves its pq identity as it is")
    return lst


def _env_listener(env) -> tuple[dict | None, set, set]:
    """(raw env listener or None, v0 variables set, v1 variables set)."""
    g = lambda k: env.get(f"{_E}{k}")  # noqa: E731
    v0 = {k for k in _ENV_V0 if g(k)}
    v1 = {k for k in _ENV_V1 if g(k)}
    if not g("LISTEN"):
        return None, v0, v1
    d = {"name": g("NAME") or "env", "listen": g("LISTEN"), "upstream": g("UPSTREAM") or "",
         "mode": g("MODE") or "inbound"}
    for k, var in _ENV_KEYS.items():
        if k in d or var in ("NAME", "LISTEN", "UPSTREAM", "MODE"):
            continue
        v = g(var)
        # Empty = unset (v0 rule), except ALLOWED_PEERS: set-but-empty is an empty
        # allowlist and is refused in load_pin_list (ICR-2-S8), never "no pinning".
        if v or (var == "ALLOWED_PEERS" and v is not None):
            d[k] = v
    return d, v0, v1


def _read(path: str) -> tuple[dict, _Lines]:
    p = Path(path)
    try:
        text = p.read_bytes().decode("utf-8")
    except OSError as e:
        raise ConfigError(f"config file: cannot read ({os_reason(e)})") from None
    except UnicodeDecodeError as e:
        raise ConfigError(f"config file: not UTF-8 (byte offset {e.start})") from None
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        # e.msg can quote key names ("Cannot declare <key> twice"); print position only.
        raise ConfigError(f"config file: not valid TOML (line {e.lineno}, column {e.colno})") from None
    return data, _Lines(text)


def _file_version(data: dict, top: _Where) -> int:
    if "config_version" not in data:
        return 0
    v = data["config_version"]
    if isinstance(v, bool) or not isinstance(v, int) or v != CONFIG_VERSION:
        raise ConfigError(f"{top('config_version')}: must be the integer {CONFIG_VERSION} "
                          "(no config_version = a v0 file)")
    return CONFIG_VERSION


def _custom_profiles(data: dict, lines: _Lines) -> dict[str, prof.Profile]:
    """[profile.<name>] tables -> {name: Profile custom[i]} in file order."""
    tbl = data.get("profile", {})
    if not isinstance(tbl, dict) or not all(isinstance(v, dict) for v in tbl.values()):
        raise ConfigError("config: 'profile' must hold tables ([profile.<name>])")
    out = {}
    for i, (pname, spec) in enumerate(tbl.items()):
        w = _Where(f"profile custom[{i}]", ("profile", pname), lines)
        _note_secretish(pname)
        if unknown := [k for k in spec if k not in _PROFILE_KNOWN]:
            _note_secretish(*unknown)
            raise w.unknown(unknown, _PROFILE_KNOWN)
        if "base" not in spec:
            raise ConfigError(f"{w('base')}: required ({'|'.join(prof.BUILTINS)})")
        typed: dict = {}
        for k, v in spec.items():
            if k == "allow_pure_pq":
                typed[k] = _bool(v, w(k))
            elif k == "base":
                if not isinstance(v, str):
                    raise ConfigError(f"{w(k)}: expected a string, got {_tname(v)}")
                typed[k] = _expand(v, w(k))
            else:
                if not isinstance(v, list):
                    raise ConfigError(f"{w(k)}: expected an array of algorithm names, got {_tname(v)}")
                vals = []
                for j, x in enumerate(v):
                    if not isinstance(x, str):
                        raise ConfigError(f"{w(k, f'[{j}]')}: expected a string, got {_tname(x)}")
                    vals.append(_expand(x, w(k, f"[{j}]")))
                if not vals:
                    raise ConfigError(f"{w(k)}: empty (an empty list would let OpenSSL defaults in)")
                typed[k] = vals
        try:
            out[pname] = prof.custom(i, typed)
        except prof.ProfileSpecError as e:
            raise ConfigError(f"{_profile_label(e, w)}: {e.msg}") from None
        except prof.ProfileError as e:
            raise prof.ProfileError(f"{w()}.{e}") from None
    return out


def _reload(data: dict, lines: _Lines, env, version: int) -> Reload:
    tbl = data.get("reload", {})
    w = _Where("reload", ("reload",), lines)
    if not isinstance(tbl, dict):
        raise ConfigError("config: 'reload' must be a table ([reload])")
    if unknown := [k for k in tbl if k not in _RELOAD_KNOWN]:
        _note_secretish(*unknown)
        raise w.unknown(unknown, _RELOAD_KNOWN)
    r = Reload()
    on_sighup = _bool(tbl["on_sighup"], w("on_sighup")) if "on_sighup" in tbl else r.on_sighup
    watch = _bool(tbl["watch_files"], w("watch_files")) if "watch_files" in tbl else r.watch_files
    if env.get(f"{_E}RELOAD_WATCH"):
        watch = _bool(_expand(env[f"{_E}RELOAD_WATCH"], f"{_E}RELOAD_WATCH"), f"{_E}RELOAD_WATCH")
    interval = _int(tbl["watch_interval"], w("watch_interval"), 5, 3600) if "watch_interval" in tbl \
        else r.watch_interval
    return Reload(on_sighup=on_sighup, watch_files=watch, watch_interval=interval)


def load(path: str | None = None, env=None) -> Config:
    env = os.environ if env is None else env
    path = path or env.get(f"{_E}CONFIG")
    data: dict = {}
    lines = _Lines()
    if path and has_pem(path):
        raise ConfigError("config path: inline PEM: give the path of a TOML file")
    have_file = bool(path) or Path(DEFAULT_CONFIG).is_file()
    if have_file:
        data, lines = _read(path or DEFAULT_CONFIG)
    top = _Where("config", ("",), lines)
    extra, env_v0, env_v1 = _env_listener(env)
    if env_v0 and env_v1:
        raise ConfigError(f"env: v0 variables ({', '.join(_E + k for k in sorted(env_v0))}) and v1 variables "
                          f"({', '.join(_E + k for k in sorted(env_v1))}) set together")
    if have_file:
        version = _file_version(data, top)
        clash = env_v0 if version else env_v1
        if clash:
            raise ConfigError(f"env: {', '.join(_E + k for k in sorted(clash))} is a "
                              f"v{0 if version else 1} variable, but the config file is v{version}")
    else:
        version = CONFIG_VERSION if env_v1 else 0
    top_known = _TOP_V1 if version else _TOP_V0
    if unknown := [k for k in data if k not in top_known]:
        other = sorted(k for k in unknown if k in _TOP_V1 and not version)
        if other:
            raise ConfigError(f"{top(other[0])}: a v1 table/key: this file has no config_version = 1 (read as v0)")
        _note_secretish(*unknown)
        raise top.unknown(unknown, top_known)
    customs = _custom_profiles(data, lines) if version else {}
    raw = data.get("listener", [])
    if not isinstance(raw, list) or not all(isinstance(x, dict) for x in raw):
        raise ConfigError("config: 'listener' must be an array of tables ([[listener]])")
    wheres = [_Where(f"listener[{i}]", ("listener", i), lines) for i in range(len(raw))]
    raw = list(raw)
    if extra:
        wheres.append(_Where(f"listener[{len(raw)}]", ("env",), None, env=True))
        raw.append(extra)
    if not raw:
        raise ConfigError("no listeners: give a config file or LATTICE_SIDECAR_LISTEN/UPSTREAM")
    listeners = [_listener(d, i, w, version, customs, env) for i, (d, w) in enumerate(zip(raw, wheres))]
    seen_names, seen_addrs = {}, {}
    for lst in listeners:
        if lst.name in seen_names:
            raise ConfigError(f"{lst.label}: 'name' duplicates listener[{seen_names[lst.name]}]")
        if str(lst.listen) in seen_addrs:
            raise ConfigError(f"{lst.label}: 'listen' duplicates listener[{seen_addrs[str(lst.listen)]}]")
        seen_names[lst.name] = lst.index
        seen_addrs[str(lst.listen)] = lst.index
    admin_tbl = data.get("admin", {})
    aw = _Where("admin", ("admin",), lines)
    if not isinstance(admin_tbl, dict):
        raise ConfigError("config: 'admin' must be a table ([admin])")
    if unknown := [k for k in admin_tbl if k not in _ADMIN_KNOWN]:
        _note_secretish(*unknown)
        raise aw.unknown(unknown, _ADMIN_KNOWN)
    if env.get(f"{_E}ADMIN"):
        admin_s = _expand(env[f"{_E}ADMIN"], f"{_E}ADMIN")
        where = f"{_E}ADMIN"
    else:
        admin_s, where = admin_tbl.get("listen"), aw("listen")
        if admin_s is not None:
            if not isinstance(admin_s, str):
                raise ConfigError(f"{where}: expected a string, got {_tname(admin_s)}")
            admin_s = _expand(admin_s, where)
        elif version:
            admin_s = V1_ADMIN_DEFAULT  # I-1: v1 default is loopback; v0 had no default admin
    admin = None if admin_s in (None, "", "off") else Addr.parse(admin_s, where)
    reload = _reload(data, lines, env, version) if version else Reload()
    cfg = Config(listeners=listeners, admin=admin, version=version, reload=reload,
                 profiles=list(customs.values()))
    if version == 0:
        logs.log("config_deprecated", level="warn", what="v0_file" if have_file else "v0_env", config_version=0)
    return cfg
