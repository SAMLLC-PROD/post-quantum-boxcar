"""Identity slots and peer facts (ICD I-3).

Two named slots, pq (cert/key) and classical (classical_cert/classical_key);
their allowed algorithms come from the profile. A key/cert mismatch or a wrong
algorithm for the slot is a config error that names the slot (and never the
path). Printed peer facts: peer_key_alg, peer_pin_index on accept, peer_pin on
reject; never a CN or SAN.
"""
from __future__ import annotations

import socket
import ssl
import threading

import pytest

from lattice_sidecar import config, tlsctx


def _listener(tmp_path, pki, lines: str, mode="inbound", profile="cnsa2", extra=""):
    p = tmp_path / "c.toml"
    p.write_text(f'config_version = 1\n[admin]\nlisten = "off"\n[[listener]]\nmode = "{mode}"\n'
                 f'listen = "unix:{tmp_path}/l.sock"\nupstream = "unix:{tmp_path}/u.sock"\n'
                 f'crypto_profile = "{profile}"\n' + extra + lines.format(p=pki.dir))
    return config.load(str(p), env={}).listeners[0]


def _pq(name):
    return f'cert = "{{p}}/{name}.crt"\nkey = "{{p}}/{name}.key"\n'


def _cl(name):
    return f'classical_cert = "{{p}}/{name}.crt"\nclassical_key = "{{p}}/{name}.key"\n'


@pytest.mark.parametrize("profile,extra,lines,ok_or_msg", [
    ("cnsa2", "", _pq("server-mldsa87"), True),
    ("cnsa2", "", _pq("server-mldsa65"), r"listener\[0\]\.cert \(line 9\) \(pq slot\): key algorithm ML-DSA-65 is not "
                                          r"allowed under profile cnsa2 \(allowed: ML-DSA-87\)"),
    ("cnsa2", "", _pq("server-p384"), r"\(pq slot\): key algorithm EC-P384 is not allowed under profile cnsa2"),
    ("cnsa2", "classical_fallback = true\n", _pq("server-mldsa87") + _cl("server-p384"), True),
    ("cnsa2", "classical_fallback = true\n", _pq("server-mldsa87") + _cl("server-p256"),
     r"classical_cert \(line 12\) \(classical slot\): key algorithm EC-P256 is not allowed under profile cnsa2 "
     r"\(allowed: EC-P384\)"),
    ("cnsa2", "classical_fallback = true\n", _pq("server-mldsa87") + _cl("server-rsa2048"), r"key algorithm RSA is not"),
    ("cnsa2", "classical_fallback = true\n", _pq("server-mldsa87") + _cl("server-mldsa87"),
     r"\(classical slot\): key algorithm ML-DSA-87 is not allowed"),
    ("web-compatible", "", _cl("server-p256"), True),
    ("web-compatible", "", _cl("server-p384"), True),
    ("web-compatible", "", _cl("server-rsa2048"), True),
    ("web-compatible", "web_pq_cert = true\n", _pq("server-mldsa44") + _cl("server-p256"), True),
    ("web-compatible", "web_pq_cert = true\n", _pq("server-mldsa65") + _cl("server-rsa2048"), True),
    # (without web_pq_cert the pq slot is a config error: test_profiles_web_pq_cert.py)
    ("web-compatible", "", _cl("server-mldsa87"), r"\(classical slot\): key algorithm ML-DSA-87 is not allowed under "
                                                  r"profile web-compatible \(allowed: EC-P256, EC-P384, RSA\)"),
    ("web-compatible", "web_pq_cert = true\n", _pq("server-p256") + _cl("server-p256"), r"\(pq slot\): key algorithm EC-P256 is not allowed"),
    ("cnsa2", "", 'cert = "{p}/server-mismatch.crt"\nkey = "{p}/server-mismatch.key"\n',
     r"listener\[0\]\.cert \(line 9\) \+ listener\[0\]\.key \(line 10\): the key does not match the certificate "
     r"\(pq identity slot\)"),
])
def test_slot_algorithms(tmp_path, pki_v1, profile, extra, lines, ok_or_msg):
    lst = _listener(tmp_path, pki_v1, lines, profile=profile, extra=extra)
    if ok_or_msg is True:
        tlsctx.build(lst, 1)
    else:
        with pytest.raises(config.ConfigError, match=ok_or_msg) as ei:
            tlsctx.build(lst, 1)
        assert str(pki_v1.dir) not in str(ei.value)  # a path is a config value


def test_rsa_below_floor_refused(tmp_path, pki_v1):
    p = pki_v1
    if not p["server-rsa1024.crt"].exists():
        p._run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", "server-rsa1024.key")
        p._run("req", "-x509", "-new", "-key", "server-rsa1024.key", "-out", "server-rsa1024.crt", "-days", "2",
               "-subj", "/CN=sidecar")
    lst = _listener(tmp_path, p, _cl("server-rsa1024"), profile="web-compatible")
    with pytest.raises(config.ConfigError, match=r"\(classical slot\): RSA key of 1024 bits; profile web-compatible "
                                                  r"needs >= 2048"):
        tlsctx.build(lst, 1)


def test_v0_file_keeps_v0_slot_rules(tmp_path, pki_v1):
    """No slot-algorithm check on the v0 path (v0 had none): an ML-DSA-65 cert
    still loads, as it did in v0."""
    p = tmp_path / "c.toml"
    p.write_text(f'[[listener]]\nlisten = "unix:{tmp_path}/l.sock"\nupstream = "unix:{tmp_path}/u.sock"\n'
                 f'cert = "{pki_v1.dir}/server-mldsa65.crt"\nkey = "{pki_v1.dir}/server-mldsa65.key"\n')
    tlsctx.build(config.load(str(p), env={}).listeners[0], 1)


def test_build_signature_and_generation(tmp_path, pki_v1):
    lst = _listener(tmp_path, pki_v1, _pq("server-mldsa87"))
    a, b = tlsctx.build(lst, 1), tlsctx.build(lst, 7)
    assert a is not b and isinstance(a, ssl.SSLContext) and a.sidecar_generation == 1 and b.sidecar_generation == 7
    assert a.minimum_version == a.maximum_version == ssl.TLSVersion.TLSv1_3
    assert a.options & ssl.OP_NO_TICKET and a.num_tickets == 0 and a.verify_mode == ssl.CERT_NONE
    assert a.sidecar_crypto is lst.crypto


# ------------------------------------------------------------------ peer facts

def _handshake(server_ctx, client_ctx):
    a, b = socket.socketpair()
    box = {}

    def srv():
        try:
            box["s"] = server_ctx.wrap_socket(a, server_side=True)
            box["s"].recv(1)
        except (OSError, ssl.SSLError) as e:
            box["err"] = e

    th = threading.Thread(target=srv)
    th.start()
    c = client_ctx.wrap_socket(b, server_hostname="sidecar")
    c.send(b"x")
    th.join(5)
    return box["s"], c


def test_peer_facts_accept_and_reject(tmp_path, pki_v1):
    p = pki_v1
    pins = tmp_path / "pins.txt"
    pins.write_text(f"# comment\n{p.pin('rot-a.crt')} a\n\n{p.pin('client-known.crt')} known\n")
    lst = _listener(tmp_path, p, _pq("server-mldsa87") + f'trust = ["{p.dir}/root-mldsa87.crt"]\n'
                                                       f'allowed_peers = "{pins}"\n')
    server = tlsctx.build(lst, 1)
    for who, accepted in (("client-known", True), ("client-unknown", False)):
        cli = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        cli.load_verify_locations(p["root-mldsa87.crt"])
        cli.load_cert_chain(p[f"{who}.crt"], p[f"{who}.key"])
        cli.set_groups("SecP384r1MLKEM1024")
        s, c = _handshake(server, cli)
        pin = p.pin(f"{who}.crt")
        facts = tlsctx.peer_facts(s, lst, accepted=pin in lst.allowed_peers)
        assert (pin in lst.allowed_peers) == accepted
        if accepted:
            assert facts == {"tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
                             "group": "SecP384r1MLKEM1024", "kex": "pqc-hybrid", "server_sigalg": "mldsa87",
                             "client_sigalg": "mldsa87", "crypto_profile": "cnsa2", "peer_key_alg": "ML-DSA-87",
                             "peer_pin_index": 2}  # second pin entry (line 4 of the file)
        else:
            assert facts == {"peer_pin": pin, "peer_key_alg": "ML-DSA-87"}
        assert "client-known" not in str(facts) and "client-unknown" not in str(facts)  # no CN / SAN
        s.close()
        c.close()


def test_peer_facts_fields_are_registered():
    from lattice_sidecar import events
    assert events.refused("tls_accepted", ["tls_version", "cipher", "group", "kex", "server_sigalg", "client_sigalg",
                                           "crypto_profile", "peer_key_alg", "peer_pin_index"]) == []
    assert events.refused("peer_rejected", ["peer_pin", "peer_key_alg"]) == []
