"""Session and key material that must never leave a run directory (ICD I-13: no key
in the results record). Stdlib only; used INSIDE the lab (lab.py redacts every peer
log it writes), on the host (run-local.sh refuses to archive a run that still holds
any), and by sidecar/interop/tests (every file under results/).

  find(text)    -> [(kind, line_no), ...]   what is there
  redact(text)  -> text with each value replaced by <redacted>
  python3 secret_scan.py PATH...            exit 1 and list hits if any file has some

What it covers (the shapes OpenSSL 3.5, curl -v and an SSLKEYLOGFILE print):
  * `SSL-Session` fields: Session-ID, Session-ID-ctx, Resumption PSK, Master-Key,
    PSK identity / hint (values other than None), SRP username
  * a session ticket hex dump (`    0000 - 3c 2f ...`)
  * NSS key-log lines (CLIENT_RANDOM, *_TRAFFIC_SECRET_0, EXPORTER_SECRET, ...)
  * a PEM private key block
  * a private-key path on a command line (-key/-dkey/-keyout/-CAkey/--key PATH):
    a path, not a key, but the evidence does not need it
"""
from __future__ import annotations

import re
import sys

R = "<redacted>"
_SESSION = re.compile(
    r"^(?P<k>[ \t]*(?:Session-ID-ctx|Session-ID|Resumption PSK|Master-Key|PSK identity hint|PSK identity|"
    r"SRP username|TLS session ticket app data)[ \t]*:[ \t]*)(?P<v>(?!None\b|<redacted>)\S[^\n]*)$", re.M)
_TICKET = re.compile(r"^(?P<k>[ \t]*[0-9a-fA-F]{4} - )(?P<v>[0-9a-fA-F]{2}(?:[ -][0-9a-fA-F]{2}){1,15}[^\n]*)$", re.M)
_KEYLOG = re.compile(r"^(?P<k>(?:CLIENT_RANDOM|CLIENT_EARLY_TRAFFIC_SECRET|CLIENT_HANDSHAKE_TRAFFIC_SECRET|"
                     r"SERVER_HANDSHAKE_TRAFFIC_SECRET|CLIENT_TRAFFIC_SECRET_\d+|SERVER_TRAFFIC_SECRET_\d+|"
                     r"EARLY_EXPORTER_SECRET|EXPORTER_SECRET) )(?P<v>[0-9a-fA-F]+ [0-9a-fA-F]+)$", re.M)
_PEM = re.compile(r"(?P<k>-{5}BEGIN [A-Z0-9 ]*PRIVATE KEY-{5})(?P<v>(?!<redacted>(?=-{5}END))[\s\S]*?)(?=-{5}END [A-Z0-9 ]*PRIVATE KEY-{5})")
_KEYARG = re.compile(r"(?P<k>(?<!\S)(?:-key|-dkey|-keyout|-CAkey|-pass|--key|--pass)[ =])(?P<v>(?!<redacted>)\S+)")
PATTERNS = (("session field", _SESSION), ("session ticket bytes", _TICKET), ("key log line", _KEYLOG),
            ("PEM private key", _PEM), ("private key path argument", _KEYARG))


def find(text: str) -> list[tuple[str, int]]:
    hits = []
    for kind, rx in PATTERNS:
        for m in rx.finditer(text):
            if m.group("v").strip():
                hits.append((kind, text.count("\n", 0, m.start()) + 1))
    return sorted(hits, key=lambda h: h[1])


def redact(text: str) -> str:
    for _kind, rx in PATTERNS:
        text = rx.sub(lambda m: m.group("k") + R if m.group("v").strip() else m.group(0), text)
    return text


def main(paths: list[str]) -> int:
    bad = 0
    for p in paths:
        try:
            text = open(p, "rb").read().decode("utf-8", errors="replace")
        except (IsADirectoryError, FileNotFoundError):
            continue
        for kind, ln in find(text):
            print(f"{p}:{ln}: {kind}")
            bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
