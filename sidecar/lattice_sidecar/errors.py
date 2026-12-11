"""Errors whose text the sidecar may print.

Rule: no config VALUE and no unknown KEY NAME ever reaches a log line, an
error, /about, /health or --check output. A SafeError's message is built only
from code-owned text: field names, listener indexes, line/column numbers,
counts, expected types. Anything else is printed as its type name plus, for
OSError, its strerror (never str(e): Python puts the filename there, and a
"filename" that came from a misplaced secret is the secret).
"""
from __future__ import annotations

import errno
import ssl


class SafeError(Exception):
    """Message is code-owned text only; safe to print as-is."""


def os_reason(e: OSError) -> str:
    why = e.strerror or (errno.errorcode.get(e.errno) if e.errno else None) or "error"
    return f"{type(e).__name__}: {why}"


def safe_reason(e: BaseException) -> str:
    """A printable reason for ANY exception, without echoing values."""
    if isinstance(e, SafeError):
        return str(e)
    if isinstance(e, ssl.SSLCertVerificationError):
        # verify_message can name the expected host (= server_name, a config value).
        return f"{type(e).__name__}: verify code {e.verify_code}"
    if isinstance(e, ssl.SSLError):
        # library/reason are OpenSSL identifiers, e.g. SSL / NO_SUITABLE_KEY_SHARE.
        return f"{type(e).__name__}: [{e.library or 'SSL'}: {e.reason or 'error'}]"
    if isinstance(e, OSError):
        return os_reason(e)
    return type(e).__name__
