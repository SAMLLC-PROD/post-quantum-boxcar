"""Structured logs: one JSON object per line on stdout."""
from __future__ import annotations

import json
import logging
import os
import re
import sys
import time

from . import events

# Last line of defence. Output is built from allow-listed fields and errors
# name fields, not values (errors.py). If a PEM block still reaches a log
# record, everything from its BEGIN line on in that string is dropped; any
# string the config supplied (registered by config.load) is replaced too.
_PEM_TAIL = re.compile(r"-{3,}\s*BEGIN.*", re.IGNORECASE | re.DOTALL)
_MIN_REDACT = 8  # shorter values are not secrets, and would hit ordinary words
_redact: set[str] = set()


def _test_mode() -> bool:
    return os.environ.get("LATTICE_SIDECAR_TEST") == "1"


def _no_redact() -> bool:
    """ICD I-4: the planted-secret test switches the last-resort redaction off
    so the allow-lists alone must hold. Honoured only in test mode."""
    return _test_mode() and os.environ.get("LATTICE_SIDECAR_TEST_NO_REDACT") == "1"


def add_redaction(value: str) -> None:
    if _no_redact():
        return
    for v in {value, value.strip()}:
        if len(v) >= _MIN_REDACT:
            _redact.add(v)


def scrub_str(s: str) -> str:
    if _no_redact():
        return s
    s = _PEM_TAIL.sub("[redacted: PEM]", s)
    for v in sorted((v for v in _redact if v in s), key=len, reverse=True):
        s = s.replace(v, "[redacted: config value]")
    return s


def _scrub(v):
    if isinstance(v, str):
        return scrub_str(v)
    if isinstance(v, dict):
        return {scrub_str(str(k)): _scrub(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set, frozenset)):
        return [_scrub(x) for x in v]
    return v


def _emit(event: str, level: str, fields: dict) -> None:
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int(time.time() * 1000) % 1000:03d}Z",
           "level": level, "event": event}
    rec.update(fields)
    line = json.dumps(_scrub(json.loads(json.dumps(rec, default=str))), separators=(",", ":"))
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def log(event: str, level: str = "info", **fields) -> None:
    """Write one registered event (events.EVENTS, ICD I-5). An unregistered
    event or field is refused: dropped + `log_field_refused` in production,
    and additionally raised under LATTICE_SIDECAR_TEST=1."""
    bad = events.refused(event, fields)
    unknown_event = events.allowed(event) is None
    if bad or unknown_event:
        _emit("log_field_refused", "error", {"refused_event": event, "count": len(bad)})
        if _test_mode():
            raise events.UnregisteredLogField(
                f"log event {event!r}: " + ("not registered" if unknown_event else f"unregistered fields {sorted(bad)}"))
        if unknown_event:
            return
        fields = {k: v for k, v in fields.items() if k not in bad}
    _emit(event, level, fields)


class JsonHandler(logging.Handler):
    """Route stdlib logging (asyncio) into the same JSON stream."""

    # asyncio warns on every TLS EOF because StreamReaderProtocol supports
    # half-close; TLS cannot, and the proxy already handles it. Not news.
    _BENIGN = ("returning true from eof_received() has no effect when using ssl",)

    def emit(self, record: logging.LogRecord) -> None:
        msg = record.getMessage()
        if msg in self._BENIGN:
            return
        # I-5: message is safe text only. Only the FIRST line of the library's
        # format string is printed: its args, and the extra lines asyncio's
        # exception handler appends (transport and socket reprs, which can hold
        # an upstream address), may carry values. The exception: type only.
        from .errors import safe_reason
        text = (record.msg.split("\n", 1)[0][:200] if isinstance(record.msg, str)
                else type(record.msg).__name__)
        if record.exc_info and record.exc_info[1] is not None:
            text += f" ({safe_reason(record.exc_info[1])})"
        log("python_log", level=record.levelname.lower(), logger=record.name, message=text)


def install_json_logging() -> None:
    root = logging.getLogger()
    root.handlers[:] = [JsonHandler()]
    root.setLevel(logging.WARNING)
