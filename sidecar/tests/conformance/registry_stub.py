"""The config field registry the I-4 gate iterates (ICD I-1 "Field registry").

S1 delivers `config.FIELD_REGISTRY`. Until it lands, the gate runs on this
stub, built from v0's keys (config._KNOWN, the [admin] table and the env
listener), so the gate exists from day one. registry() returns S1's registry
when the running code has one, else the stub.

Shape (frozen in ICD I-1):
  key   dotted TOML path: "listener.<k>" for every [[listener]] table,
        "admin.<k>", "reload.<k>", "profile.*.<k>" for every custom profile,
        a bare "<k>" at top level, "env.<NAME>" for an env-only input
  value FieldSpec(kind, printable, env): kind in KINDS; printable is True only
        for enum / bool / int_range; env is the LATTICE_SIDECAR_* variable that
        sets the same field on the env listener (or None)
"""
from __future__ import annotations

from collections import namedtuple

FieldSpec = namedtuple("FieldSpec", "kind printable env")
KINDS = ("enum", "bool", "int_range", "string", "path", "path_list", "pin_list", "addr")
PRINTABLE_KINDS = ("enum", "bool", "int_range")


def _f(kind: str, env: str | None = None) -> FieldSpec:
    return FieldSpec(kind, kind in PRINTABLE_KINDS, env)


V0_STUB: dict[str, FieldSpec] = {
    "listener.name": _f("string", "LATTICE_SIDECAR_NAME"),
    "listener.mode": _f("enum", "LATTICE_SIDECAR_MODE"),
    "listener.listen": _f("addr", "LATTICE_SIDECAR_LISTEN"),
    "listener.upstream": _f("addr", "LATTICE_SIDECAR_UPSTREAM"),
    "listener.profile": _f("enum", "LATTICE_SIDECAR_PROFILE"),
    "listener.hybrid": _f("bool", "LATTICE_SIDECAR_HYBRID"),
    "listener.cert": _f("path", "LATTICE_SIDECAR_CERT"),
    "listener.key": _f("path", "LATTICE_SIDECAR_KEY"),
    "listener.classical_cert": _f("path", "LATTICE_SIDECAR_CLASSICAL_CERT"),
    "listener.classical_key": _f("path", "LATTICE_SIDECAR_CLASSICAL_KEY"),
    "listener.trust": _f("path_list", "LATTICE_SIDECAR_TRUST"),
    "listener.allowed_peers": _f("pin_list", "LATTICE_SIDECAR_ALLOWED_PEERS"),
    "listener.server_name": _f("string", "LATTICE_SIDECAR_SERVER_NAME"),
    "listener.handshake_timeout": _f("int_range"),
    "admin.listen": _f("addr", "LATTICE_SIDECAR_ADMIN"),
    "env.LATTICE_SIDECAR_CONFIG": _f("path", "LATTICE_SIDECAR_CONFIG"),
}


def registry():
    """(name, registry): S1's config.FIELD_REGISTRY if present, else the v0 stub."""
    try:
        from lattice_sidecar import config
    except Exception:  # noqa: BLE001 - the gate must still run on old trees
        return "v0-stub", V0_STUB
    reg = getattr(config, "FIELD_REGISTRY", None)
    if reg:
        return "config.FIELD_REGISTRY", reg
    return "v0-stub", V0_STUB
