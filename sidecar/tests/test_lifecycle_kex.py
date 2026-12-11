"""ICR-4-S8: the `kex` label proxy.tls_info logs on tls_accepted / tls_connected
(ICD I-5) is S1's profile.kex_class(group) for every group, not one comparison
against the cnsa2 hybrid. Unit tests only: a stub TLS object, no sockets."""
from __future__ import annotations

import pytest

from lattice_sidecar import profile as prof
from lattice_sidecar import proxy

# The ICR-4-S8 table, right-hand column.
EXPECTED = {
    "SecP384r1MLKEM1024": "pqc-hybrid",
    "X25519MLKEM768": "pqc-hybrid",
    "SecP256r1MLKEM768": "pqc-hybrid",
    "MLKEM1024": "pqc",
    "x25519": "classical",
    "secp256r1": "classical",
    "secp384r1": "classical",
}


def _builtin_groups() -> set[str]:
    return {g for p in prof.builtin_table().values() for g in (*p.groups, *p.fallback_groups)}


class _StubSSL:
    def __init__(self, group):
        self._group = group

    def version(self):
        return "TLSv1.3"

    def cipher(self):
        return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    def group(self):
        return self._group

    def server_sigalg(self):
        return "mldsa87"

    def client_sigalg(self):
        return None

    def getpeercert(self, binary_form=False):
        return None


def test_expected_table_covers_every_builtin_group():
    # A group added to the built-in table must get a row here too.
    assert _builtin_groups() <= set(EXPECTED), sorted(_builtin_groups() - set(EXPECTED))


@pytest.mark.parametrize("group", sorted(EXPECTED))
def test_tls_info_kex_matches_icd_label(group):
    info, pin = proxy.tls_info(_StubSSL(group), "web-compatible")
    assert info["group"] == group
    assert info["kex"] == EXPECTED[group]
    assert info["kex"] == prof.kex_class(group)
    assert pin is None


def test_tls_info_kex_no_group_is_classical():
    info, _ = proxy.tls_info(_StubSSL(None), "cnsa2")
    assert info["kex"] == "classical"
