"""Config schema v1 (ICD I-1), the v0-compat read path, FIELD_REGISTRY, and
the identity/trust rules of I-3 that config.load decides. In-process; the
handshake tests are in test_profiles_matrix.py."""
from __future__ import annotations

import json
import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import SIDECAR
from lattice_sidecar import config, logs, profile as prof

PIN = "ab" * 48


def _load(tmp_path, text, env=None, capsys=None):
    p = tmp_path / "c.toml"
    p.write_text(text)
    return config.load(str(p), env=env or {})


V1 = """config_version = 1
[admin]
listen = "off"
[[listener]]
listen = "127.0.0.1:8443"
upstream = "127.0.0.1:8080"
cert = "/pki/s.crt"
key = "/pki/s.key"
"""


# ------------------------------------------------------------- the registry

def test_field_registry_shape():
    reg = config.FIELD_REGISTRY
    for k, spec in reg.items():
        assert spec.kind in config.KINDS, k
        assert spec.printable == (spec.kind in config.PRINTABLE_KINDS), k
        assert spec.env is None or spec.env.startswith("LATTICE_SIDECAR_"), k
        head = k.split(".")[0]
        assert head in ("listener", "admin", "reload", "profile", "env") or "." not in k, k
    # every key of the ICD I-1 example is registered
    for k in ("config_version", "admin.listen", "reload.on_sighup", "reload.watch_files", "reload.watch_interval",
              "listener.name", "listener.mode", "listener.listen", "listener.upstream", "listener.crypto_profile",
              "listener.classical_fallback", "listener.cert", "listener.key", "listener.classical_cert",
              "listener.classical_key", "listener.trust", "listener.allowed_peers", "listener.server_name",
              "listener.handshake_timeout", "listener.max_connection_age", "profile.*.base", "profile.*.groups",
              "profile.*.sigalgs", "profile.*.ciphersuites", "profile.*.allow_pure_pq",
              "env.LATTICE_SIDECAR_CONFIG"):
        assert k in reg, k
    # every I-1 env variable is registered
    envs = {s.env for s in reg.values() if s.env}
    for v in ("LISTEN", "UPSTREAM", "MODE", "CERT", "KEY", "CLASSICAL_CERT", "CLASSICAL_KEY", "TRUST",
              "ALLOWED_PEERS", "SERVER_NAME", "NAME", "ADMIN", "CONFIG", "CRYPTO_PROFILE", "CLASSICAL_FALLBACK",
              "MAX_CONNECTION_AGE", "RELOAD_WATCH", "PROFILE", "HYBRID"):
        assert f"LATTICE_SIDECAR_{v}" in envs, v
    # nothing printable that carries operator text
    for k in ("listener.name", "listener.crypto_profile", "listener.server_name", "listener.listen",
              "listener.upstream", "admin.listen", "listener.cert", "listener.trust", "listener.allowed_peers"):
        assert not reg[k].printable, k


def test_parser_key_sets_derive_from_registry():
    """A key the parser accepts but the I-4 gate does not iterate cannot exist."""
    lst = {k.split(".", 1)[1] for k in config.FIELD_REGISTRY if k.startswith("listener.")}
    assert config._KNOWN_V1 | config._KNOWN_V0 == lst
    assert config._KNOWN_V0 & config.V1_ONLY == set() and config._KNOWN_V1 & config.V0_ONLY == set()
    assert config._PROFILE_KNOWN == {"base", "groups", "sigalgs", "ciphersuites", "allow_pure_pq"}
    assert config._RELOAD_KNOWN == {"on_sighup", "watch_files", "watch_interval"}
    assert config._ADMIN_KNOWN == {"listen"}


def test_gate_uses_this_registry():
    sys.path.insert(0, str(SIDECAR / "tests" / "conformance"))
    import registry_stub
    name, reg = registry_stub.registry()
    assert name == "config.FIELD_REGISTRY" and reg is config.FIELD_REGISTRY


# -------------------------------------------------------------- v1 schema

def test_v1_defaults(tmp_path, capsys):
    c = _load(tmp_path, V1)
    (l,) = c.listeners
    assert c.version == 1 and c.admin is None  # "off"
    assert l.profile == "cnsa2" and l.crypto.name == "cnsa2" and l.classical_fallback is False
    assert l.crypto.groups == ("SecP384r1MLKEM1024",) and l.crypto.sigalgs == ("mldsa87",)
    assert l.handshake_timeout == 10.0 and l.max_connection_age == 0
    assert c.reload == config.Reload(on_sighup=True, watch_files=False, watch_interval=30)
    assert "config_deprecated" not in capsys.readouterr().out


def test_v1_admin_default_is_loopback(tmp_path):
    c = _load(tmp_path, V1.replace('[admin]\nlisten = "off"\n', ""))
    assert (c.admin.host, c.admin.port) == ("127.0.0.1", 9901)


def test_v1_full_example(tmp_path):
    text = V1 + f"""crypto_profile = "custom:lab-strict"
classical_fallback = true
classical_cert = "/pki/p384.crt"
classical_key = "/pki/p384.key"
trust = ["/pki/root.crt"]
allowed_peers = ["{PIN}", "sha384/{'cd' * 48}"]
handshake_timeout = 20
max_connection_age = 3600
[reload]
on_sighup = false
watch_files = true
watch_interval = 60
[profile.lab-strict]
base = "cnsa2"
groups = ["SecP384r1MLKEM1024"]
sigalgs = ["mldsa87"]
ciphersuites = ["TLS_AES_256_GCM_SHA384"]
allow_pure_pq = false
"""
    c = _load(tmp_path, text)
    (l,) = c.listeners
    assert l.profile == "custom[0]" and l.crypto.profile.custom and l.crypto.profile.base == "cnsa2"
    assert l.crypto.groups == ("SecP384r1MLKEM1024", "secp384r1")
    assert l.crypto.sigalgs == ("mldsa87", "ecdsa_secp384r1_sha384")  # fallback on + classical cert
    assert l.handshake_timeout == 20.0 and l.max_connection_age == 3600
    assert l.pin_index == {PIN: 1, "cd" * 48: 2} and l.peer_pin_index("cd" * 48) == 2
    assert c.reload == config.Reload(on_sighup=False, watch_files=True, watch_interval=60)
    assert c.profile_names() == ["custom[0]"]
    s = l.summary()
    assert tuple(s) == config.SUMMARY_FIELDS
    assert s["profile"] == "custom[0]" and s["crypto"]["profile"] == "custom[0]"
    assert "lab-strict" not in json.dumps(s)  # a custom profile name is a config value


@pytest.mark.parametrize("text,msg", [
    (V1 + 'crypto_profile = "cnsa3"\n', r"listener\[0\]\.crypto_profile \(line 9\): must be one of cnsa2\|web-compatible\|custom:<name>"),
    (V1 + 'crypto_profile = "cnsa2-v0compat"\n', r"crypto_profile \(line 9\): must be one of"),
    (V1 + 'crypto_profile = "custom:nope"\n', r"crypto_profile \(line 9\): names no \[profile.<name>\] table"),
    (V1 + 'profile = "hybrid"\n', r"listener\[0\]\.profile \(line 9\): a v0 key: in a v1 file use crypto_profile"),
    (V1 + 'hybrid = true\n', r"listener\[0\]\.hybrid \(line 9\): a v0 key"),
    (V1 + 'classical_fallback = "maybe"\n', r"classical_fallback \(line 9\): expected a boolean"),
    (V1 + 'handshake_timeout = 0\n', r"handshake_timeout \(line 9\): expected an integer number of seconds \(1\.\.120\)"),
    (V1 + 'handshake_timeout = 121\n', r"\(1\.\.120\)"),
    (V1 + 'handshake_timeout = 2.5\n', r"\(1\.\.120\)"),
    (V1 + 'max_connection_age = -1\n', r"max_connection_age \(line 9\)"),
    (V1.replace("config_version = 1", "config_version = 2"), r"config\.config_version \(line 1\): must be the integer 1"),
    (V1.replace("config_version = 1", 'config_version = "1"'), r"must be the integer 1"),
    (V1 + "[reload]\nwatch_interval = 4\n", r"reload\.watch_interval \(line 10\): expected an integer number of seconds \(5\.\.3600\)"),
    (V1 + "[reload]\nbogus = 1\n", r"reload: 1 unknown key at line 10 \(names not shown"),
    (V1 + 'classical_cert = "/a"\nclassical_key = "/b"\n', r"classical_cert \(line 9\): the classical identity slot needs classical_fallback = true under profile cnsa2"),
    (V1 + 'trust = "system"\n', r"trust \(line 9\): \"system\" \(the Web PKI bundle\) is not allowed under profile cnsa2"),
    (V1 + 'crypto_profile = "web-compatible"\nclassical_cert = "/a"\nclassical_key = "/b"\ntrust = "system"\n',
     r"trust \(line 12\): \"system\" is for outbound listeners only"),
    (V1 + 'crypto_profile = "web-compatible"\n', r"listener\[0\]: inbound under profile web-compatible needs a classical identity"),
    (V1.replace('cert = "/pki/s.crt"\nkey = "/pki/s.key"\n', ""), r"listener\[0\]: inbound under profile cnsa2 needs a pq identity"),
    (V1 + "[profile.p]\ngroups = []\n", r"profile custom\[0\]\.base: required"),
])
def test_v1_rejects(tmp_path, text, msg):
    with pytest.raises(config.ConfigError, match=msg):
        _load(tmp_path, text)


def test_v1_outbound_trust_system_web_compatible(tmp_path):
    c = _load(tmp_path, V1 + 'mode = "outbound"\ncrypto_profile = "web-compatible"\ntrust = "system"\n'
                             'server_name = "www.example.org"\n')
    (l,) = c.listeners
    assert l.trust_system and l.trust == [] and l.summary()["trust_system"] is True


# --------------------------------------------------------- custom profiles

def _custom(body: str, extra: str = "") -> str:
    return V1 + 'crypto_profile = "custom:p"\n' + extra + "[profile.p]\n" + body


@pytest.mark.parametrize("body,exc,msg", [
    ('base = "cnsa2"\ngroups = ["MLKEM1024"]\n', config.ConfigError,
     r"profile custom\[0\]\.groups\[0\] \(line 12\): must be an RFC 10024 hybrid group"),
    ('base = "cnsa2"\ngroups = ["SecP384r1MLKEM1024", "MLKEM1024"]\n', config.ConfigError,
     r"profile custom\[0\]\.groups\[1\] \(line 12\): pure ML-KEM needs allow_pure_pq = true"),
    ('base = "cnsa2"\ngroups = ["SecP384r1MLKEM1024", "secp384r1"]\n', config.ConfigError,
     r"groups\[1\] \(line 12\): classical groups come only from classical_fallback"),
    ('base = "cnsa2"\ngroups = ["?SecP384r1MLKEM1024"]\n', config.ConfigError, r"groups\[0\] \(line 12\): not one plain algorithm name"),
    ('base = "cnsa2"\ngroups = ["*SecP384r1MLKEM1024"]\n', config.ConfigError, r"not one plain algorithm name"),
    ('base = "cnsa2"\ngroups = ["SecP384r1MLKEM1024/X25519MLKEM768"]\n', config.ConfigError, r"not one plain algorithm name"),
    ('base = "cnsa2"\ngroups = ["SecP384r1MLKEM1024:secp384r1"]\n', config.ConfigError, r"not one plain algorithm name"),
    ('base = "cnsa2"\ngroups = ["DEFAULT"]\n', config.ConfigError, r"not one plain algorithm name"),
    ('base = "cnsa2"\ngroups = ["-secp384r1"]\n', config.ConfigError, r"not one plain algorithm name"),
    ('base = "cnsa2"\ngroups = ["SecP384r1MLKEM1024", "SecP384r1MLKEM1024"]\n', config.ConfigError, r"listed twice"),
    ('base = "cnsa2"\ngroups = []\n', config.ConfigError, r"groups \(line 12\): empty"),
    ('base = "cnsa2"\nsigalgs = "mldsa87"\n', config.ConfigError, r"sigalgs \(line 12\): expected an array"),
    ('base = "cnsa2-v0compat"\n', config.ConfigError, r"profile custom\[0\]\.base \(line 11\): must be one of cnsa2\|web-compatible"),
    ('base = "cnsa2"\nfoo = 1\n', config.ConfigError, r"profile custom\[0\]: 1 unknown key at line 12"),
    ('base = "cnsa2"\ngroups = ["X448MLKEM1024"]\n', prof.ProfileError,
     r"profile custom\[0\]\.groups\[0\]: not a group name this OpenSSL \(3\.5\.\d+\) supports"),
    ('base = "cnsa2"\nsigalgs = ["slhdsa_shake_256s"]\n', prof.ProfileError, r"sigalgs\[0\]: not a sigalg name this OpenSSL"),
    ('base = "cnsa2"\nciphersuites = ["TLS_AES_256_GCM_SHA512"]\n', prof.ProfileError, r"ciphersuites\[0\]: not a TLS 1.3 suite name"),
])
def test_custom_profile_rejects(tmp_path, body, exc, msg):
    with pytest.raises(exc, match=msg):
        _load(tmp_path, _custom(body))


def test_custom_profile_swapped_lists(tmp_path):
    c = _load(tmp_path, _custom('base = "web-compatible"\ngroups = ["SecP256r1MLKEM768", "X25519MLKEM768"]\n'
                                'sigalgs = ["mldsa65", "ecdsa_secp256r1_sha256"]\n'
                                'ciphersuites = ["TLS_CHACHA20_POLY1305_SHA256"]\n',
                                extra='classical_cert = "/a"\nclassical_key = "/b"\nweb_pq_cert = true\n'))
    k = c.listeners[0].crypto
    assert k.groups == ("SecP256r1MLKEM768", "X25519MLKEM768") and k.sigalgs == ("mldsa65", "ecdsa_secp256r1_sha256")
    assert k.ciphersuites == ("TLS_CHACHA20_POLY1305_SHA256",)
    assert k.pq_slot == ("ML-DSA-65",) and k.classical_slot == ("EC-P256",)
    assert k.profile.profile_version is None and k.name == "custom[0]"


def test_custom_profile_case_is_canonicalised(tmp_path):
    c = _load(tmp_path, _custom('base = "cnsa2"\ngroups = ["secp384r1mlkem1024"]\nsigalgs = ["MLDSA87"]\n'))
    assert c.listeners[0].crypto.groups == ("SecP384r1MLKEM1024",)
    assert c.listeners[0].crypto.sigalgs == ("mldsa87",)


def test_custom_pure_pq_allowed_only_with_flag(tmp_path):
    c = _load(tmp_path, _custom('base = "cnsa2"\ngroups = ["SecP384r1MLKEM1024", "MLKEM1024"]\nallow_pure_pq = true\n'))
    assert c.listeners[0].crypto.groups == ("SecP384r1MLKEM1024", "MLKEM1024")


def test_unused_custom_profile_is_still_checked(tmp_path):
    with pytest.raises(prof.ProfileError):
        _load(tmp_path, V1 + '[profile.q]\nbase = "cnsa2"\ngroups = ["NotAGroup1"]\n')


def test_custom_profile_unknown_algorithm_exits_nonzero_without_echo(tmp_path):
    """FC5: an algorithm the running OpenSSL lacks stops startup, the name is
    never printed. The exit code is 3 once S5's I-6 mapping lands
    (test_custom_profile_unknown_algorithm_exits_3); v0's __main__ says 2."""
    secretish = "Zq9Xw7Vv5Tt3Rr1Pp0OoNnMmLlKkJj"
    cfg = tmp_path / "c.toml"
    cfg.write_text(_custom(f'base = "cnsa2"\ngroups = ["SecP384r1MLKEM1024", "{secretish}"]\n').replace(
        "/pki/s.crt", "/nonexistent.crt"))
    env = {k: v for k, v in os.environ.items() if not k.startswith("LATTICE_SIDECAR_")}
    r = subprocess.run([sys.executable, "-m", "lattice_sidecar", "--check", "--config", str(cfg)], cwd=SIDECAR,
                       env=env, capture_output=True, text=True)
    assert r.returncode in (2, 3), r.stdout + r.stderr
    assert "profile custom[0].groups[1]: not a group name this OpenSSL" in r.stdout
    assert secretish not in r.stdout + r.stderr


@pytest.mark.v1_change("S5", "ProfileError (an algorithm this OpenSSL lacks) exits 3 (ICD I-6, FC5)")
def test_custom_profile_unknown_algorithm_exits_3(tmp_path):
    cfg = tmp_path / "c.toml"
    cfg.write_text(_custom('base = "cnsa2"\ngroups = ["SecP384r1MLKEM1024", "NoSuchGroup9"]\n'))
    r = subprocess.run([sys.executable, "-m", "lattice_sidecar", "--check", "--config", str(cfg)], cwd=SIDECAR,
                       capture_output=True, text=True)
    assert r.returncode == 3, r.stdout + r.stderr


# --------------------------------------------------------------- v0 compat

V0 = """[[listener]]
listen = "127.0.0.1:8443"
upstream = "127.0.0.1:8080"
cert = "/pki/s.crt"
key = "/pki/s.key"
"""


def test_v0_file_maps_to_v0compat_with_one_deprecation_event(tmp_path, capsys):
    c = _load(tmp_path, V0)
    (l,) = c.listeners
    assert c.version == 0 and c.admin is None and l.profile == "hybrid"
    assert l.crypto.name == "cnsa2-v0compat" and l.classical_fallback is True
    assert l.crypto.groups == ("SecP384r1MLKEM1024", "MLKEM1024", "secp384r1")
    assert l.crypto.sigalgs == ("mldsa87", "ecdsa_secp384r1_sha384") and l.crypto.sigalgs_cert is None
    recs = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert len(recs) == 1, recs
    assert {k: recs[0][k] for k in ("event", "level", "what", "config_version")} == {
        "event": "config_deprecated", "level": "warn", "what": "v0_file", "config_version": 0}


def test_v0_pqc_only_and_hybrid_off(tmp_path):
    for extra in ('profile = "pqc-only"\n', "hybrid = false\n", 'hybrid = "off"\n'):
        l = _load(tmp_path, V0 + extra).listeners[0]
        assert l.profile == "pqc-only" and l.crypto.groups == ("SecP384r1MLKEM1024", "MLKEM1024")
        assert l.crypto.sigalgs == ("mldsa87",) and not l.classical_fallback


@pytest.mark.parametrize("extra,msg", [
    ('crypto_profile = "cnsa2"\n', r"listener\[0\]\.crypto_profile \(line 6\): a v1 key: this file has no config_version"),
    ("classical_fallback = true\n", r"a v1 key"),
    ("max_connection_age = 5\n", r"a v1 key"),
    ("handshake_timeout = 301\n", r"must be in \(0, 300\] seconds"),
])
def test_v0_rules_kept(tmp_path, extra, msg):
    with pytest.raises(config.ConfigError, match=msg):
        _load(tmp_path, V0 + extra)


def test_v0_file_with_v1_tables_is_refused(tmp_path):
    for tail, msg in (("[reload]\non_sighup = true\n", r"config\.reload \(line 6\): a v1 table/key"),
                      ('[profile.x]\nbase = "cnsa2"\n', r"config\.profile \(line 6\): a v1 table/key")):
        with pytest.raises(config.ConfigError, match=msg):
            _load(tmp_path, V0 + tail)


def test_v0_float_timeout_still_reads(tmp_path):
    assert _load(tmp_path, V0 + "handshake_timeout = 2.5\n").listeners[0].handshake_timeout == 2.5


# --------------------------------------------------------------------- env

ENV = {"LATTICE_SIDECAR_LISTEN": "unix:/run/s.sock", "LATTICE_SIDECAR_UPSTREAM": "127.0.0.1:80",
       "LATTICE_SIDECAR_CERT": "/c", "LATTICE_SIDECAR_KEY": "/k"}


def test_env_only_v1_when_a_v1_variable_is_set(capsys):
    c = config.load(None, env={**ENV, "LATTICE_SIDECAR_CRYPTO_PROFILE": "cnsa2",
                               "LATTICE_SIDECAR_CLASSICAL_FALLBACK": "on", "LATTICE_SIDECAR_MAX_CONNECTION_AGE": "60",
                               "LATTICE_SIDECAR_RELOAD_WATCH": "on"})
    (l,) = c.listeners
    assert c.version == 1 and l.crypto.name == "cnsa2" and l.classical_fallback and l.max_connection_age == 60
    assert c.reload.watch_files is True
    assert (c.admin.host, c.admin.port) == ("127.0.0.1", 9901)
    assert "config_deprecated" not in capsys.readouterr().out


def test_env_only_without_version_variables_is_v0(capsys):
    c = config.load(None, env=dict(ENV))
    assert c.version == 0 and c.listeners[0].crypto.name == "cnsa2-v0compat" and c.admin is None
    assert '"what":"v0_env"' in capsys.readouterr().out


@pytest.mark.parametrize("extra,file_text,msg", [
    ({"LATTICE_SIDECAR_HYBRID": "off", "LATTICE_SIDECAR_CRYPTO_PROFILE": "cnsa2"}, None,
     r"env: v0 variables \(LATTICE_SIDECAR_HYBRID\) and v1 variables \(LATTICE_SIDECAR_CRYPTO_PROFILE\) set together"),
    ({"LATTICE_SIDECAR_PROFILE": "hybrid"}, V1, r"env: LATTICE_SIDECAR_PROFILE is a v0 variable, but the config file is v1"),
    ({"LATTICE_SIDECAR_CLASSICAL_FALLBACK": "on"}, V0, r"LATTICE_SIDECAR_CLASSICAL_FALLBACK is a v1 variable, but the config file is v0"),
    ({"LATTICE_SIDECAR_CRYPTO_PROFILE": "custom:x"}, None, r"listener\[0\] LATTICE_SIDECAR_CRYPTO_PROFILE: names no"),
    ({"LATTICE_SIDECAR_CLASSICAL_FALLBACK": "perhaps"}, None, r"LATTICE_SIDECAR_CLASSICAL_FALLBACK: expected a boolean"),
])
def test_env_version_rules(tmp_path, extra, file_text, msg):
    if file_text:
        p = tmp_path / "c.toml"
        p.write_text(file_text)
    with pytest.raises(config.ConfigError, match=msg):
        config.load(str(tmp_path / "c.toml") if file_text else None, env={**ENV, **extra})


def test_env_listener_follows_v1_file(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text(V1)
    c = config.load(str(p), env={**ENV, "LATTICE_SIDECAR_TRUST": "system", "LATTICE_SIDECAR_MODE": "outbound",
                                 "LATTICE_SIDECAR_CRYPTO_PROFILE": "web-compatible",
                                 "LATTICE_SIDECAR_SERVER_NAME": "example.org"})
    assert c.listeners[1].trust_system and c.listeners[1].crypto.name == "web-compatible"


# ------------------------------------- empty allowlist (ICR-2-S8, ICD I-1)
#
# ICD I-1 "an empty pin allowlist is an error". Key ABSENT = no pinning (the CA
# decides). Key PRESENT and empty (`[]`, `""`, blank, a ${VAR} that expands to
# nothing, or LATTICE_SIDECAR_ALLOWED_PEERS set to empty/blank) = ConfigError naming
# the field, the same rule and message as a pin file with no pins. An operator
# who empties the list meaning "nobody yet" must not get "anyone the CA signed".

_EMPTY_MSG = "is empty: refusing to run with an empty allowlist"


@pytest.mark.parametrize("spec", [[], (), "", "   ", "\t\n"], ids=["list", "tuple", "str", "blank", "ws"])
def test_empty_inline_pin_list_is_an_error(spec):
    for fn in (config.load_pin_list, config.load_pins):
        with pytest.raises(config.ConfigError, match=r"^allowed_peers " + _EMPTY_MSG):
            fn(spec)


def test_absent_pin_list_means_no_pinning():
    assert config.load_pin_list(None) == ({}, None)
    assert config.load_pins(None) == (frozenset(), None)


TRUSTED = V1 + 'trust = ["/pki/root.crt"]\n'


@pytest.mark.parametrize("base", [TRUSTED, V0 + 'trust = ["/pki/root.crt"]\n'], ids=["v1", "v0"])
@pytest.mark.parametrize("line", ["allowed_peers = []", 'allowed_peers = ""', 'allowed_peers = "  "',
                                  'allowed_peers = "${LSC_EMPTY_PINS}"'])
def test_empty_allowed_peers_in_file_is_refused(tmp_path, monkeypatch, base, line):
    monkeypatch.setenv("LSC_EMPTY_PINS", "")
    n = base.count("\n") + 1
    with pytest.raises(config.ConfigError, match=rf"^listener\[0\]\.allowed_peers \(line {n}\) " + _EMPTY_MSG):
        _load(tmp_path, base + line + "\n")


def test_allowed_peers_absent_in_file_is_no_pinning(tmp_path):
    (l,) = _load(tmp_path, TRUSTED).listeners
    assert l.allowed_peers == frozenset() and l.allowed_peers_source is None and l.pin_index == {}
    (l,) = _load(tmp_path, TRUSTED + f'allowed_peers = ["{PIN}"]\n').listeners
    assert l.allowed_peers == {PIN} and l.allowed_peers_source == "inline"


@pytest.mark.parametrize("val", ["", " ", "\t"], ids=["empty", "space", "tab"])
def test_env_allowed_peers_set_but_empty_is_refused(val):
    """S1's call on ICR-2-S8: a SET LATTICE_SIDECAR_ALLOWED_PEERS counts as present,
    so set-but-empty (or blank) is the empty-allowlist error. Unset = no pinning.
    The other env variables keep the v0 rule (empty = unset): only this one opens
    access when read as absent."""
    env = {**ENV, "LATTICE_SIDECAR_TRUST": "/pki/root.crt", "LATTICE_SIDECAR_ALLOWED_PEERS": val}
    with pytest.raises(config.ConfigError,
                       match=r"^listener\[0\] LATTICE_SIDECAR_ALLOWED_PEERS " + _EMPTY_MSG):
        config.load(None, env=env)


def test_env_allowed_peers_unset_is_no_pinning(tmp_path):
    (l,) = config.load(None, env={**ENV, "LATTICE_SIDECAR_TRUST": "/pki/root.crt"}).listeners
    assert l.allowed_peers == frozenset() and l.allowed_peers_source is None
    pins = tmp_path / "pins.txt"
    pins.write_text(PIN + "\n")
    (l,) = config.load(None, env={**ENV, "LATTICE_SIDECAR_TRUST": "/pki/root.crt",
                                  "LATTICE_SIDECAR_ALLOWED_PEERS": str(pins)}).listeners
    assert l.allowed_peers == {PIN} and l.allowed_peers_source == "file"


# ------------------------------------------------------------ KEM mode

def test_kem_mode_rules(tmp_path):
    with pytest.raises(prof.ProfileError, match=r"listener\[0\]: profile cnsa2 needs ML-KEM-1024; LATTICE_KEM_MODE=768"):
        _load(tmp_path, V1, env={"LATTICE_KEM_MODE": "768"})
    with pytest.raises(prof.ProfileError, match=r"cnsa2-v0compat needs ML-KEM-1024"):
        _load(tmp_path, V0, env={"LATTICE_KEM_MODE": "768"})
    wc = V1 + 'mode = "outbound"\ncrypto_profile = "web-compatible"\ntrust = "system"\nserver_name = "a.example"\n'
    assert _load(tmp_path, wc, env={"LATTICE_KEM_MODE": "768"}).listeners[0].crypto.name == "web-compatible"
    for m in ("dual", "1024", " 1024 "):
        _load(tmp_path, V1, env={"LATTICE_KEM_MODE": m})
    with pytest.raises(prof.ProfileError, match=r"LATTICE_KEM_MODE: invalid \(expected 768\|dual\|1024\)$"):
        _load(tmp_path, V1, env={"LATTICE_KEM_MODE": "SECRETVALUE512"})


# ---------------------------------------------------- planted secrets, v1

def test_v1_fields_never_echo_a_planted_secret(tmp_path, monkeypatch, capsys):
    """The I-4 property on the v1-only fields the S0 gate's v0 base file cannot
    reach in an ACCEPTED v1 file: every v1 key, every custom-profile key, the
    [reload] table, the custom profile's own name, raw and as ${VAR}. Redaction
    off; ConfigError / ProfileError text, summaries and the describe() output
    must not hold any 12-character run of the secret."""
    monkeypatch.setattr(logs, "add_redaction", lambda v: None)
    rng = random.Random()
    import base64
    secrets = [base64.b64encode(rng.randbytes(45)).decode(),
               "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(60))]
    n = 0
    for S in secrets:
        monkeypatch.setenv("LSC_S", S)
        cases = []
        for k in ("crypto_profile", "classical_fallback", "max_connection_age", "handshake_timeout"):
            for v in (S, "${LSC_S}", f"custom:{S}"):
                cases.append(V1 + f"{k} = {json.dumps(v)}\n")
        for k in ("on_sighup", "watch_files", "watch_interval"):
            for v in (S, "${LSC_S}"):
                cases.append(V1 + f"[reload]\n{k} = {json.dumps(v)}\n")
        for k in ("base", "groups", "sigalgs", "ciphersuites", "allow_pure_pq"):
            for v in (S, "${LSC_S}", [S], ["SecP384r1MLKEM1024", S], ["${LSC_S}"]):
                cases.append(_custom(f'base = "cnsa2"\n{k} = {json.dumps(v)}\n' if k != "base" else
                                     f"base = {json.dumps(v)}\n"))
        cases.append(V1 + f'crypto_profile = "custom:{S}"\n[profile."{S}"]\nbase = "cnsa2"\n')  # accepted
        cases.append(V1 + f'[profile."{S}"]\nbase = "cnsa2"\n"{S}" = 1\n')
        cases.append(V1.replace("config_version = 1", f"config_version = {json.dumps(S)}"))
        cases.append(V1 + f'"{S}" = 1\n')
        for text in cases:
            n += 1
            out = []
            try:
                c = _load(tmp_path, text)
            except (config.ConfigError, prof.ProfileError) as e:
                out += [str(e), repr(e)]
            except Exception as e:  # noqa: BLE001
                pytest.fail(f"{type(e).__name__} (not a SafeError) for case {n}")
            else:
                out += [json.dumps(l.summary()) for l in c.listeners] + [json.dumps(c.profile_names())]
            cap = capsys.readouterr()
            text_out = "\n".join(out) + cap.out + cap.err
            hits = [S[i:i + 12] for i in range(len(S) - 11) if S[i:i + 12] in text_out]
            assert not hits, f"case {n}: {hits[0]!r} in {text_out[:500]}"
    assert n > 60
