"""Conformance C11: only I-5 events, I-6 exit codes and I-1 keys are used.

Static: every logs.log(...) call in lattice_sidecar/ names a registered event,
and every literal keyword it passes is a registered (or v0-transitional)
field. **kwargs expansions are checked at run time by logs.log() itself
(LATTICE_SIDECAR_TEST=1 raises), which every suite run exercises.
Run time: logs.log() refuses unregistered events / fields in both modes.
"""
from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

import registry_stub
from lattice_sidecar import events, logs

PKG = Path(__file__).resolve().parents[2] / "lattice_sidecar"
EXIT_CODES = {0, 1, 2, 3, 64}  # ICD I-6


def _log_calls():
    for f in sorted(PKG.glob("*.py")):
        tree = ast.parse(f.read_text(), str(f))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", None)
            if name != "log" or not node.args:
                continue
            if isinstance(fn, ast.Attribute) and getattr(fn.value, "id", None) not in ("logs",):
                continue
            yield f.name, node.lineno, node.args[0], [k.arg for k in node.keywords if k.arg and k.arg != "level"]


def test_every_log_call_uses_a_registered_event_and_fields():
    calls = list(_log_calls())
    assert len(calls) >= 15, calls  # the scan really found the call sites
    bad = []
    for fname, line, ev, kws in calls:
        if not isinstance(ev, ast.Constant) or not isinstance(ev.value, str):
            bad.append(f"{fname}:{line}: event name is not a literal")
            continue
        refused = events.refused(ev.value, kws)
        if events.allowed(ev.value) is None or refused:
            bad.append(f"{fname}:{line}: {ev.value} {refused}")
    assert not bad, bad


def test_registry_matches_icd_table():
    """events.EVENTS is the machine form of the I-5 table: same event names."""
    icd = Path(__file__).resolve().parents[3] / "docs" / "sidecar-v1" / "ICD.md"
    if not icd.is_file():
        pytest.skip("the interface spec (ICD.md) is not published in this repository yet")
    text = icd.read_text().split("## I-5.")[1].split("## I-6.")[0]
    named = {w.strip().strip("`") for row in text.splitlines() if row.startswith("| `")
             for w in row.split("|")[1].replace("/", ",").split(",") if w.strip().startswith("`")}
    assert named == set(events.EVENTS), (named ^ set(events.EVENTS))


def test_log_refuses_unregistered_in_test_mode(monkeypatch, capsys):
    monkeypatch.setenv("LATTICE_SIDECAR_TEST", "1")
    with pytest.raises(events.UnregisteredLogField):
        logs.log("no_such_event")
    with pytest.raises(events.UnregisteredLogField):
        logs.log("ready", listeners=1, secret_field="x")
    out = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert [r["event"] for r in out] == ["log_field_refused", "log_field_refused"]
    assert out[0]["refused_event"] == "no_such_event" and out[0]["count"] == 0
    assert out[1]["refused_event"] == "ready" and out[1]["count"] == 1


def test_log_drops_unregistered_in_production(monkeypatch, capsys):
    monkeypatch.delenv("LATTICE_SIDECAR_TEST", raising=False)
    logs.log("ready", listeners=2, secret_field="VALUE-MUST-NOT-PRINT")
    logs.log("no_such_event", x="VALUE-MUST-NOT-PRINT")
    text = capsys.readouterr().out
    recs = [json.loads(x) for x in text.splitlines()]
    assert "VALUE-MUST-NOT-PRINT" not in text and "secret_field" not in text
    assert [r["event"] for r in recs] == ["log_field_refused", "ready", "log_field_refused"]
    assert recs[1]["listeners"] == 2 and recs[0]["count"] == 1 and recs[2]["refused_event"] == "no_such_event"


def test_no_redact_honoured_only_in_test_mode(monkeypatch):
    pem = "x " + "-" * 5 + "BEGIN " + "PRIVATE KEY" + "-" * 5 + " y"  # built, so the key-material scan stays quiet
    monkeypatch.setenv("LATTICE_SIDECAR_TEST_NO_REDACT", "1")
    monkeypatch.delenv("LATTICE_SIDECAR_TEST", raising=False)
    assert logs.scrub_str(pem) == "x [redacted: PEM]"
    monkeypatch.setenv("LATTICE_SIDECAR_TEST", "1")
    assert logs.scrub_str(pem) == pem


def test_python_log_prints_first_line_and_exception_type_only(monkeypatch, capsys):
    import logging
    monkeypatch.setenv("LATTICE_SIDECAR_TEST", "1")
    h = logs.JsonHandler()
    try:
        raise FileNotFoundError(2, "No such file", "/secret/path/VALUE-MUST-NOT-PRINT")
    except OSError:
        import sys as _s
        rec = logging.LogRecord("asyncio", logging.ERROR, __file__, 1,
                                "Task exception\nfuture: <Task addr=VALUE-MUST-NOT-PRINT> %s",
                                ("VALUE-MUST-NOT-PRINT",), _s.exc_info())
    h.emit(rec)
    out = capsys.readouterr().out
    assert "VALUE-MUST-NOT-PRINT" not in out
    assert json.loads(out)["message"] == "Task exception (FileNotFoundError: No such file)"


def test_exit_codes_are_registered():
    """Every literal `return N` / sys.exit(N) in __main__.main is an I-6 code."""
    tree = ast.parse((PKG / "__main__.py").read_text())
    codes = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, int):
            codes.add(node.value.value)
    assert codes and codes <= EXIT_CODES, codes


def test_config_keys_are_in_the_field_registry():
    """Every key the running config accepts is in the registry the I-4 gate
    iterates, so the gate cannot skip a field (I-1, I-4)."""
    from lattice_sidecar import config
    name, reg = registry_stub.registry()
    known = getattr(config, "_KNOWN", None)
    if name == "v0-stub":
        assert known is not None
        listener_keys = {k.split(".", 1)[1] for k in reg if k.startswith("listener.")}
        assert set(known) == listener_keys, set(known) ^ listener_keys
        assert {k.split(".", 1)[1] for k in reg if k.startswith("admin.")} == set(config._ADMIN_KNOWN)
    for k, spec in reg.items():
        assert spec.kind in registry_stub.KINDS, (k, spec)
        assert spec.printable == (spec.kind in registry_stub.PRINTABLE_KINDS), (k, spec)


def test_name_constant_only(tmp_path):
    """Conformance C14 on the sidecar/ tree (run.sh also scans the doc templates)."""
    here = Path(__file__).resolve().parent
    r = subprocess.run([sys.executable, str(here / "name_check.py"), str(here.parents[1])],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
