"""Secret handling: key material must never be accepted as a config value, and
must never reach an error or a log line, including when it arrives through
${VAR} expansion of the config file (review Part B blocker)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import SIDECAR
from lattice_sidecar import config, logs


def _secret_fragments(pem: str) -> list[str]:
    """Every base64 body line of the key, plus the header words."""
    body = [ln for ln in pem.splitlines() if ln and not ln.startswith("-----")]
    assert body, "fixture key has no body"
    return body + ["PRIVATE KEY"]


def _assert_no_secret(text: str, pem: str) -> None:
    for frag in _secret_fragments(pem):
        assert frag not in text, f"key material leaked: {frag[:12]}..."


@pytest.fixture()
def pem_key(pki) -> str:
    key = (pki / "server-mldsa87.key").read_text()
    assert "PRIVATE KEY" in key and "BEGIN" in key
    return key


def _toml(field_line: str, pki: Path) -> str:
    lines = {
        "cert": f'cert = "{pki}/server-mldsa87.crt"',
        "key": f'key = "{pki}/server-mldsa87.key"',
    }
    name = field_line.split("=")[0].strip()
    lines[name] = field_line
    return ('[[listener]]\nname = "t"\nlisten = "127.0.0.1:18443"\nupstream = "127.0.0.1:18080"\n'
            + "\n".join(lines.values()) + "\n")


@pytest.mark.parametrize("field_line", [
    'key = "${LSC_SECRET}"',
    'cert = "${LSC_SECRET}"',
    'key = "/pki/${LSC_SECRET}"',
    'trust = ["/ca.crt", "${LSC_SECRET}"]',
    'allowed_peers = "${LSC_SECRET}"',
])
def test_expanded_pem_private_key_is_refused(tmp_path, monkeypatch, pki, pem_key, field_line):
    monkeypatch.setenv("LSC_SECRET", pem_key)
    p = tmp_path / "c.toml"
    p.write_text(_toml(field_line, pki))
    with pytest.raises(config.ConfigError, match=r"inline PEM after \$\{VAR\} expansion") as ei:
        config.load(str(p), env={})
    msg = str(ei.value)
    assert field_line.split("=")[0].strip() in msg  # names the field
    _assert_no_secret(msg, pem_key)
    _assert_no_secret(repr(ei.value), pem_key)


def test_env_listener_expanded_pem_is_refused(monkeypatch, pem_key):
    monkeypatch.setenv("LSC_SECRET", pem_key)
    env = {"LATTICE_SIDECAR_LISTEN": "127.0.0.1:18443", "LATTICE_SIDECAR_UPSTREAM": "127.0.0.1:18080",
           "LATTICE_SIDECAR_CERT": "/c", "LATTICE_SIDECAR_KEY": "${LSC_SECRET}"}
    with pytest.raises(config.ConfigError, match=r"listener\[0\] LATTICE_SIDECAR_KEY: inline PEM after") as ei:
        config.load(None, env=env)
    _assert_no_secret(str(ei.value), pem_key)


def test_literal_pem_in_env_is_refused_without_echo(pem_key):
    env = {"LATTICE_SIDECAR_LISTEN": "127.0.0.1:18443", "LATTICE_SIDECAR_UPSTREAM": "127.0.0.1:18080",
           "LATTICE_SIDECAR_CERT": "/c", "LATTICE_SIDECAR_KEY": pem_key}
    with pytest.raises(config.ConfigError, match="inline PEM in config") as ei:
        config.load(None, env=env)
    _assert_no_secret(str(ei.value), pem_key)


def test_pin_file_that_is_a_key_does_not_echo_it(tmp_path, pem_key):
    f = tmp_path / "pins.txt"
    f.write_text(pem_key)
    with pytest.raises(config.ConfigError, match="pin file line 1 is not a hex SHA-384") as ei:
        config.load_pins(str(f))
    _assert_no_secret(str(ei.value), pem_key)


def test_bad_values_are_not_echoed(tmp_path, monkeypatch):
    # Not every secret is a PEM: a bare base64 key in a variable must not come
    # back in an address / mode / profile / timeout error either.
    blob = "MC4CAQAwBQYDK2VwBCIEIJ9bXk1y4nZQ8XEj2t3l0Y0aYbG5c8uQ2Zf7sKp4u1Vx"
    monkeypatch.setenv("LSC_BLOB", blob)
    base = '[[listener]]\nlisten = "127.0.0.1:1"\nupstream = "127.0.0.1:2"\ncert = "/c"\nkey = "/k"\n'
    for text in (base.replace('"127.0.0.1:2"', '"${LSC_BLOB}"'),
                 base + 'mode = "${LSC_BLOB}"\n',
                 base + 'profile = "${LSC_BLOB}"\n',
                 base + 'handshake_timeout = "${LSC_BLOB}"\n',
                 base + 'name = "${LSC_BLOB}/x"\n',
                 base + 'allowed_peers = ["${LSC_BLOB}"]\ntrust = ["/ca"]\n'):
        p = tmp_path / "c.toml"
        p.write_text(text)
        with pytest.raises(config.ConfigError) as ei:
            config.load(str(p), env={})
        assert blob not in str(ei.value) and blob[:16] not in str(ei.value), str(ei.value)


def test_log_scrubs_pem_as_last_resort(capsys, pem_key):
    # The scrubber sits under the registry check (ICD I-5), so call the writer
    # directly: event "x" and field "nested" are not registered events/fields.
    logs._emit("x", "info", {"error": f"oops: {pem_key}", "nested": {"a": [pem_key]}})
    out = capsys.readouterr().out
    rec = json.loads(out)
    assert rec["error"] == "oops: [redacted: PEM]" and rec["nested"] == {"a": ["[redacted: PEM]"]}
    _assert_no_secret(out, pem_key)


def _run(args, env_extra, timeout=20):
    env = {**os.environ, **env_extra}
    env.pop("LATTICE_SIDECAR_CONFIG", None)
    r = subprocess.run([sys.executable, "-m", "lattice_sidecar", *args], cwd=SIDECAR, env=env,
                       capture_output=True, text=True, timeout=timeout)
    return r, r.stdout + r.stderr


@pytest.mark.parametrize("check", [True, False], ids=["--check", "startup"])
def test_sidecar_refuses_expanded_pem_and_never_logs_it(tmp_path, pki, pem_key, check):
    """The review's reproduction: key = "${VAR}" holding a PEM private key used
    to pass config, then load_cert_chain's FileNotFoundError put the key text
    into the config_error log line."""
    cfg = tmp_path / "c.toml"
    cfg.write_text(_toml('key = "${LSC_SECRET}"', pki))
    r, out = _run(["--config", str(cfg)] + (["--check"] if check else []), {"LSC_SECRET": pem_key})
    assert r.returncode == 2, out
    recs = [json.loads(ln) for ln in r.stdout.splitlines() if ln.strip()]
    err = [x for x in recs if x.get("event") == "config_error"]
    assert err and err[0]["error"].startswith("listener[0].key (line 6):"), out
    assert "inline PEM after ${VAR} expansion" in err[0]["error"]
    _assert_no_secret(out, pem_key)


@pytest.mark.parametrize("size,errname", [("full", "OSError: Filename too long"),
                                           ("short", "FileNotFoundError: No such file or directory")])
@pytest.mark.parametrize("check", [True, False], ids=["--check", "startup"])
def test_non_pem_secret_used_as_key_path_is_not_logged(tmp_path, pki, pem_key, check, size, errname):
    """A key body without its PEM headers is not caught by the PEM check. It
    then fails as a path; the error must name the field, not the 'path'.
    The full ML-DSA-87 body is > PATH_MAX (ENAMETOOLONG); two lines of it give
    the FileNotFoundError the review reproduced."""
    lines = _secret_fragments(pem_key)[:-1]
    body = "".join(lines if size == "full" else lines[:2])
    cfg = tmp_path / "c.toml"
    cfg.write_text(_toml('key = "${LSC_SECRET}"', pki))
    r, out = _run(["--config", str(cfg)] + (["--check"] if check else []), {"LSC_SECRET": body})
    assert r.returncode in (1, 2), out
    assert f"listener[0].cert (line 5) + listener[0].key (line 6): cannot load ({errname})" in out, out
    assert body not in out and body[:24] not in out
    _assert_no_secret(out, pem_key)


def test_pem_in_config_path_is_not_logged(pem_key):
    r, out = _run(["--check", "--config", pem_key], {})
    assert r.returncode == 2 and "config path: inline PEM" in out
    _assert_no_secret(out, pem_key)
