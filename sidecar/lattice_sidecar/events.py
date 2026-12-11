"""The log event registry (ICD I-5). Owner: S0.

EVENTS maps every event the sidecar may log to (level, allowed fields), beyond
ts / level / event. logs.log() refuses anything else:
  * LATTICE_SIDECAR_TEST=1: it emits `log_field_refused` and raises
    UnregisteredLogField (a test fails, and the record shows in the log even
    where the raise is swallowed).
  * production: the unregistered fields are dropped (an unregistered event is
    dropped whole) and `log_field_refused` is emitted with the event name and
    the number of refused fields. Field names are code-owned; values are not
    printed. No event may carry a field named ts, level or event (RESERVED):
    those are the record's own keys.

S1 and S5 CALL registered events. Adding an event or a field is an ICR to S0
(ICRs). This file is the machine form of the I-5 table.

V0_TRANSITIONAL lists fields and events that the v0 data plane still emits and
that v1 removes or renames. Each entry names the section that removes it. They
are accepted (in tests too) until that section merges; S0 deletes the entry in
that merge. The conformance runner (C11) prints what is left, and the release
candidate requires it to be empty.
"""
from __future__ import annotations

# A field spec of SUMMARY means "any key of config.SUMMARY_FIELDS" (the
# listener public summary, an allow-list owned by S1 under I-1/I-4).
SUMMARY = "<config.SUMMARY_FIELDS>"

_CONN = ("listener", "conn", "peer")
_TLS = ("tls_version", "cipher", "group", "kex", "server_sigalg", "client_sigalg", "crypto_profile",
        "peer_key_alg", "peer_pin_index")
_RELOAD = ("generation", "trigger", "changed", "error")

EVENTS: dict[str, tuple[str, frozenset]] = {
    # warnings: code-owned text naming listener[i] only (config.Config.warnings; ICR-1-S2 ruling)
    "starting": ("info", frozenset({"version", "openssl", "profiles", "warnings"})),
    "config_ok": ("info", frozenset({"listeners"})),
    "config_error": ("error", frozenset({"error"})),
    "config_deprecated": ("warn", frozenset({"what", "config_version"})),
    "admin_started": ("info", frozenset({"transport", "port"})),
    "listener_started": ("info", frozenset({SUMMARY, "groups"})),
    "ready": ("info", frozenset({"listeners", "generation"})),
    "stopping": ("info", frozenset()),
    "fatal": ("error", frozenset({"error"})),
    "tls_accepted": ("info", frozenset(_CONN + _TLS)),
    "tls_connected": ("info", frozenset(_CONN + _TLS)),
    "tls_handshake_failed": ("warn", frozenset(_CONN + ("error",))),
    "peer_rejected": ("warn", frozenset(_CONN + ("reason", "peer_pin", "peer_key_alg"))),
    "upstream_failed": ("error", frozenset(_CONN + ("error",))),
    "upstream_tls_failed": ("warn", frozenset(_CONN + ("error",))),
    "conn_error": ("error", frozenset(_CONN + ("error",))),
    "conn_closed": ("info", frozenset(_CONN + ("bytes_in", "bytes_out", "duration_ms", "closed_by"))),
    "reload_started": ("info", frozenset(_RELOAD)),
    "reload_ok": ("info", frozenset(_RELOAD)),
    "reload_failed": ("error", frozenset(_RELOAD)),
    "reload_requires_restart": ("warn", frozenset(_RELOAD)),
    "peer_revoked": ("warn", frozenset(_CONN + ("peer_pin_index_was",))),
    "cert_expiring": ("warn", frozenset({"listener", "slot", "days_left"})),
    "log_field_refused": ("error", frozenset({"refused_event", "count"})),
    "python_log": ("warn", frozenset({"logger", "message"})),
}

# event -> {field: section that removes it}. Empty at v1.0.0-rc1.
V0_TRANSITIONAL: dict[str, dict[str, str]] = {}  # S5's entries deleted at its merge (S0 flip)

RESERVED = frozenset({"ts", "level", "event"})
assert not any(RESERVED & f for _, f in EVENTS.values()), "an I-5 field shadows ts/level/event"

CLOSED_BY = ("peer", "upstream", "reload_revoked", "max_age", "shutdown")
RELOAD_TRIGGERS = ("sighup", "watch")


class UnregisteredLogField(AssertionError):
    """Raised by logs.log() under LATTICE_SIDECAR_TEST=1."""


def allowed(event: str) -> frozenset | None:
    """The field names EVENT may carry (registered + transitional), or None
    if the event is not registered."""
    spec = EVENTS.get(event)
    if spec is None:
        return None
    fields = set(spec[1])
    if SUMMARY in fields:
        from .config import SUMMARY_FIELDS  # late: config imports logs, logs imports this
        fields.discard(SUMMARY)
        fields |= set(SUMMARY_FIELDS)
    fields |= set(V0_TRANSITIONAL.get(event, {}))
    return frozenset(fields)


def refused(event: str, fields) -> list[str]:
    """Field names of FIELDS that EVENT may not carry (all of them if the event
    is unregistered)."""
    ok = allowed(event)
    if ok is None:
        return list(fields)
    return [f for f in fields if f not in ok]
