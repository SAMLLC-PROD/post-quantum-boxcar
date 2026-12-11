"""What the log really carries for a pinned peer, against what SECURITY.md says. Owner: S8.

Second-family review S8 round 2 (Medium): the docs said pins from the config are not printed while v0's
proxy.py logged the peer's full SPKI pin (`peer_pin`) on `tls_accepted`. Round 3 (Medium 1): S5 merged,
and the accept path now logs `peer_pin_index` instead. This test drives real sidecars (conftest PKI and
Sidecar class) and checks the documented statements against the observed log, both ways:

  * accepted pinned peer (pin file; inline list with the last-resort redaction on and off): if
    `tls_accepted` carries `peer_pin_index`, it is the entry's 1-based index, the allowlist pin string is
    nowhere in the sidecar's output, and SECURITY.md says the accepted peer is logged by index; if it
    carries `peer_pin` (v0), SECURITY.md must say that instead;
  * refused peer: `peer_rejected` carries that peer's full pin (not an allowlist entry) and no CN, and
    SECURITY.md says so.
With redaction off, an allowlist pin absent from the output is kept out by the code itself, not by the
redaction (ICR-3-S8: the I-4 gate plants a pin no peer has, so it does not cover this).
"""
from __future__ import annotations

import re

import pytest

import test_docs_reference as ref
from lattice_sidecar.probe import probe

HYBRID = "SecP384r1MLKEM1024"

pytestmark = pytest.mark.skipif(ref.DOCS is None, reason="docs/operator not present")


def _file_pin(pki) -> str:
    return [ln.split()[0] for ln in open(f"{pki}/pins.txt") if ln.strip() and not ln.lstrip().startswith("#")][0]


def _connect(sock: str, pki, client: str) -> dict:
    return probe(sock, groups=HYBRID, ca=[f"{pki}/root-mldsa87.crt"], cert=f"{pki}/{client}.crt",
                 key=f"{pki}/{client}.key", path="/doc-log")


def _pinned_sidecar(sidecar, pki, sockdir, name: str, pins: str, env=None):
    cfg = f"""
[[listener]]
name = "{name}"
mode = "inbound"
listen = "unix:{sockdir}/{name}.sock"
upstream = "unix:{sockdir}/app.sock"
profile = "pqc-only"
cert = "{pki}/server-mldsa87.crt"
key = "{pki}/server-mldsa87.key"
trust = ["{pki}/root-mldsa87.crt"]
allowed_peers = {pins}
"""
    return type(sidecar)(cfg, sockdir, env=env)  # conftest's Sidecar class, without importing conftest


def _security_units(pattern: str) -> list[str]:
    return [u for u in ref._units(ref._op("SECURITY.md")) if re.search(pattern, u, re.I | re.S)]


INDEX_STATED = r"^(?=.*`tls_accepted`)(?=.*`peer_pin_index`)(?=.*\bnot printed\b)"
PIN_ON_ACCEPT_STATED = r"`peer_pin`[^.]*`tls_accepted`|`tls_accepted`[^.]*`peer_pin`"  # one sentence


def _check_accept(sc, pki, sock: str, redacted_ok: bool) -> None:
    assert _connect(sock, pki, "client-known")["ok"]
    ev = sc.wait_event("tls_accepted")
    pin = _file_pin(pki)
    if "peer_pin" in ev:  # v0 shape
        assert _security_units(PIN_ON_ACCEPT_STATED), "tls_accepted carries peer_pin; SECURITY.md does not say so"
        assert ev["peer_pin"] == pin or (redacted_ok and ev["peer_pin"].startswith("[redacted")), ev
        return
    assert ev.get("peer_pin_index") == 1, ev  # the first (only) allowed_peers entry
    assert pin not in sc.logf.read_text(), "the allowlist pin is in the sidecar's output"
    assert _security_units(INDEX_STATED), "SECURITY.md does not say an accepted peer is logged by pin index"
    assert not _security_units(PIN_ON_ACCEPT_STATED), "SECURITY.md still says tls_accepted carries peer_pin"


def test_pin_file_accept_logs_index_and_reject_logs_pin(sidecar, sockdir, pki, app):
    sc = _pinned_sidecar(sidecar, pki, sockdir, "doclog-f", f'"{pki}/pins.txt"',
                         env={"LATTICE_SIDECAR_TEST_NO_REDACT": "1"})
    try:
        _check_accept(sc, pki, f"unix:{sockdir}/doclog-f.sock", redacted_ok=False)
        assert not _connect(f"unix:{sockdir}/doclog-f.sock", pki, "client-unknown")["ok"], "refused peer got a reply"
        rej = sc.wait_event("peer_rejected")
    finally:
        sc.stop()
    assert re.fullmatch(r"[0-9a-f]{96}", rej.get("peer_pin", "")), rej
    assert rej["peer_pin"] != _file_pin(pki), rej
    assert "peer_cn" not in rej and "group" not in rej, rej
    assert _security_units(r"`peer_rejected`.*`peer_pin`"), "SECURITY.md does not say peer_rejected logs the pin"


@pytest.mark.parametrize("redact", [True, False], ids=["redaction-on", "redaction-off"])
def test_inline_pin_accept_logs_index(sidecar, sockdir, pki, app, redact):
    name = "doclog-r" if redact else "doclog-n"
    env = None if redact else {"LATTICE_SIDECAR_TEST_NO_REDACT": "1"}
    sc = _pinned_sidecar(sidecar, pki, sockdir, name, f'["{_file_pin(pki)}"]', env)
    try:
        _check_accept(sc, pki, f"unix:{sockdir}/{name}.sock", redacted_ok=redact)
    finally:
        sc.stop()
