"""Planted-secret generators and the output scanner (ICD I-4, I-12).

A planted secret is a fresh random string the test puts into config; if any
12-character run of it shows up in any output, that is a leak. The scanner
looks for every run as-is, lower-cased, and JSON-escaped.

Import as `from fixtures import secrets as planted` (the module name shadows
the stdlib `secrets` only if tests/fixtures/ itself is put on sys.path; it is
not).
"""
from __future__ import annotations

import base64
import json
import os
import random
import string

WINDOW = 12  # no 12-character run of a secret may appear in any output
MIN_LEN = 56


def seed() -> int:
    """LSC_PROPERTY_SEED replays a failure; otherwise a fresh seed per run."""
    return int(os.environ.get("LSC_PROPERTY_SEED") or random.SystemRandom().randrange(1 << 32))


def base64_secret(rng: random.Random) -> str:
    """64 characters of base64 that always contain '+', '/' and '='."""
    s = list(base64.b64encode(rng.randbytes(47)).decode())  # 47 bytes -> one '=' pad
    s[5], s[11] = "+", "/"
    out = "".join(s)
    assert len(out) >= MIN_LEN and "+" in out and "/" in out and out.endswith("=")
    return out


def dns_secret(rng: random.Random) -> str:
    """60 alphanumerics starting with a letter: a valid DNS label and a valid
    listener name, so the config is ACCEPTED and the running paths are hit."""
    alnum = string.ascii_letters + string.digits
    out = rng.choice(string.ascii_letters) + "".join(rng.choice(alnum) for _ in range(59))
    assert len(out) >= MIN_LEN
    return out


def secrets_for_run(rng: random.Random) -> list[tuple[str, str]]:
    return [("b64", base64_secret(rng)), ("dns", dns_secret(rng))]


def windows(secret: str) -> set[str]:
    return {secret[i:i + WINDOW] for i in range(len(secret) - WINDOW + 1)}


class Scanner:
    def __init__(self, secret: str):
        self.secret = secret
        self.runs = windows(secret)
        self.lower = {w.lower() for w in self.runs}
        # JSON-escaped forms: json.dumps escaping, and encoders that also escape "/"
        self.escaped = (windows(json.dumps(secret)[1:-1]) | windows(secret.replace("/", "\\/"))) - self.runs

    def hits(self, text: str) -> list[str]:
        """The runs of the secret found in TEXT (empty = no leak)."""
        found = [w for w in self.runs if w in text]
        if not found:
            low = text.lower()
            found = [w for w in self.lower if w in low]
        if not found and self.escaped:
            found = [w for w in self.escaped if w in text]
        return found

    def snippet(self, text: str, hit: str, width: int = 80) -> str:
        i = text.find(hit)
        if i < 0:
            i = text.lower().find(hit.lower())
        return text[max(0, i - width):i + len(hit) + width].replace("\n", "\\n")
