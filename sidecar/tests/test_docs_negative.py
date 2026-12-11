"""Planted doc faults: each one must fail the doc-vs-code check that owns it. Owner: S8.

Second-family review S8 (Low 3): the wave-1 negative checks were described in results/s8/README.md with
no log. This file replays them, plus the fix-round checks, on a scratch copy of the operator docs, so the
suite log is the evidence. Fix round 3 (review S8 R3): the old v0 "this build" sentences are planted back
into the rewritten docs and must fail against the merged sidecar-v1 code. Each case runs test_docs_reference.py in a child pytest with
SIDECAR_DOCS_ROOT pointing at the mutated copy, and expects that one test to fail with the given text.
The unmutated copy must pass first (control), so a failure is the planted fault's and nothing else's.
Fix round 5 (review S8 R4): the round-4 reload.watch_files wording planted back, and the new statement's parts
removed, each fail.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import test_docs_reference as ref

SIDECAR = ref.SIDECAR
OP = "operator/"

# (case id, file under docs/, old text (must occur once), new text, test name, expected text in the failure)
CASES = [
    ("event-row-deleted", OP + "TROUBLESHOOTING.md",
     "| `peer_revoked` | warn | A reload removed a pin; each live connection that pin admitted is closed "
     "(`peer_pin_index_was`: the index it had; its `conn_closed` has `closed_by` `reload_revoked`). "
     "| Nothing, if intended. |\n",
     "", "test_docs_events_match_registry", "peer_revoked"),
    ("event-row-added", OP + "TROUBLESHOOTING.md", "| `python_log` | mapped |",
     "| `made_up_event` | info | x | x |\n| `python_log` | mapped |", "test_docs_events_match_registry",
     "made_up_event"),
    ("event-level-changed", OP + "TROUBLESHOOTING.md", "| `stopping` | info |", "| `stopping` | warn |",
     "test_docs_events_match_registry", "stopping"),
    ("exit-code-deleted", OP + "TROUBLESHOOTING.md", "| 2 | Config error,", "| 7 | Config error,",
     "test_docs_cover_every_exit_code", "undocumented exit codes: [2]"),
    ("config-key-deleted", OP + "CONFIG-REFERENCE.md", "| `listener.server_name` |", "| `listener.server_nam` |",
     "test_docs_cover_every_config_key", "listener.server_name"),
    ("config-env-changed", OP + "CONFIG-REFERENCE.md", "| `listener.cert` | path | `LATTICE_SIDECAR_CERT` |",
     "| `listener.cert` | path | `LATTICE_SIDECAR_CRT` |", "test_docs_cover_every_config_key", "LATTICE_SIDECAR_CRT"),
    ("dead-link", OP + "PROFILES.md", "See LIMITS.md item 7.", "See [x](NOWHERE.md).", "test_docs_links_resolve",
     "NOWHERE.md"),
    ("malformed-tbd", OP + "PROFILES.md", "See LIMITS.md item 7.", "See LIMITS.md item 7. [TBD-S9 later]",
     "test_docs_placeholders_render_and_are_well_formed", "malformed"),
    ("unknown-placeholder", OP + "PROFILES.md", "See LIMITS.md item 7.", "See {{PRODUKT}}.",
     "test_docs_placeholders_render_and_are_well_formed", "PRODUKT"),
    ("claim-word", OP + "PROFILES.md", "See LIMITS.md item 7.", "The product is CNSA 2.0 compliant, not a toy.",
     "test_docs_claim_words_only_negated", "compliant"),
    ("field-kind-changed", OP + "CONFIG-REFERENCE.md", "| `listener.mode` | enum |", "| `listener.mode` | string |",
     "test_docs_field_kinds_match_registry", "listener.mode"),
    ("cloudflare-claim", OP + "PROFILES.md", "See LIMITS.md item 7.", "Cloudflare inbound: supported.",
     "test_docs_cloudflare_only_with_s2_evidence", "Cloudflare inbound"),
    # fix round 3 (review S8 R3 Medium 1/2): each v0 "this build" sentence, planted back into the rewritten docs,
    # fails against the merged code; and each v1 statement the code now makes true must stay stated.
    ("stale-sighup-ends", OP + "TROUBLESHOOTING.md", "## Common problems",
     "SIGHUP is not handled: it ends the process.\n\n## Common problems",
     "test_docs_this_build_statements_are_current", "sighup-ends"),
    ("stale-no-grace", OP + "TROUBLESHOOTING.md", "## Common problems",
     "There is no `shutdown_grace` in this build [TBD-S5].\n\n## Common problems",
     "test_docs_this_build_statements_are_current", "no-shutdown-grace"),
    ("stale-no-drain", OP + "TROUBLESHOOTING.md", "## Common problems",
     "This build has no bounded drain.\n\n## Common problems",
     "test_docs_this_build_statements_are_current", "no-bounded-drain"),
    ("stale-peer-cn", OP + "SECURITY.md", "## Release integrity",
     "- The peer certificate's CN is logged as `peer_cn`.\n\n## Release integrity",
     "test_docs_this_build_statements_are_current", "logs-peer-cn"),
    ("stale-pin-on-accept", OP + "SECURITY.md", "## Release integrity",
     "- `tls_accepted` logs the peer's full `peer_pin`.\n\n## Release integrity",
     "test_docs_this_build_statements_are_current", "logs-pin-on-accept"),
    ("stale-peer-rejected-extras", OP + "TROUBLESHOOTING.md", "and `peer_key_alg`; no TLS facts, no CN.",
     "and `peer_key_alg`, and in this build also the TLS facts and `peer_cn`.",
     "test_docs_this_build_statements_are_current", "peer-rejected-tls-facts"),
    ("stale-reload-not-emitted", OP + "TROUBLESHOOTING.md", "never their values. | Nothing. |",
     "never their values. Not emitted by this build [TBD-S5]. | Nothing. |",
     "test_docs_this_build_statements_are_current", "reload-events-not-emitted"),
    ("stale-exit-64", OP + "TROUBLESHOOTING.md", "the argument itself is not shown. |",
     "the argument itself is not shown. **Not in this build** [TBD-S5]: exit 2. |",
     "test_docs_this_build_statements_are_current", "exit-3-64-not-in-build"),
    ("stale-exit-3", OP + "INSTALL.md", "OpenSSL lacks (TROUBLESHOOTING.md, \"Exit codes\").",
     "OpenSSL lacks. This build reports an unsupported environment as a config error, exit 2.",
     "test_docs_this_build_statements_are_current", "exit-3-64-not-in-build"),
    ("stale-config-deprecated", OP + "UPGRADE.md", "## Rollback",
     "This build logs no `config_deprecated`.\n\n## Rollback",
     "test_docs_this_build_statements_are_current", "config-deprecated-not-emitted"),
    ("stale-no-v0compat", OP + "PROFILES.md", "See LIMITS.md item 7.",
     "See LIMITS.md item 7. This build has no `cnsa2-v0compat`.",
     "test_docs_this_build_statements_are_current", "no-v0compat"),
    ("stale-no-profile-field", OP + "CONFIG-REFERENCE.md", "Run `--check` on the new config before you reload.",
     "The handshake events carry no profile field.", "test_docs_this_build_statements_are_current",
     "no-profile-field"),
    ("stale-no-reload", OP + "CONFIG-REFERENCE.md", "Run `--check` on the new config before you reload.",
     "This build has no reload: every change needs a restart.", "test_docs_this_build_statements_are_current",
     "no-reload"),
    ("pin-index-unstated", OP + "SECURITY.md",
     "With pinning on, `tls_accepted` and\n  `tls_connected` carry `peer_pin_index`,",
     "With pinning on, the accept events carry an index,", "test_docs_this_build_statements_are_current",
     "pin-index-on-accept"),
    ("sighup-reload-unstated", OP + "TROUBLESHOOTING.md", "SIGHUP reloads the config", "SIGHUP does something",
     "test_docs_this_build_statements_are_current", "sighup-reloads"),
    ("grace-unstated", OP + "TROUBLESHOOTING.md", "give live connections up to 10 seconds (`SHUTDOWN_GRACE`,",
     "give live connections some time (", "test_docs_this_build_statements_are_current", "shutdown-grace"),
    # fix round 4 (sidecar-v1 f577411, ICR-2-S8 and ICR-4-S8 applied): the round-3 caveats planted back must
    # fail, and the new statements removed must fail. (Round 3's "stated-claim-vacuous" and "pending-unmarked"
    # plants are dropped: their PENDING case, empty-pin-list-error, no longer applies, as the code refuses [].)
    ("stale-empty-pins-fail-open", OP + "CONFIG-REFERENCE.md",
     "where set-but-empty is not the same as unset. |",
     "where set-but-empty is not the same as unset. In this build `allowed_peers = []` is read as no pinning. |",
     "test_docs_this_build_statements_are_current", "empty-inline-pins"),
    ("stale-open-before-rc-pins", OP + "LIMITS.md", "## Interop not yet tested",
     "- `allowed_peers = []` (an empty inline list) is read as no pinning instead of an error.\n\n"
     "## Interop not yet tested", "test_docs_this_build_statements_are_current", "empty-inline-pins"),
    ("stale-kex-768-pqc", OP + "TROUBLESHOOTING.md", "`pqc` for a pure ML-KEM group, `classical` otherwise. |",
     "`pqc` for a pure ML-KEM group, `classical` otherwise. **In this build** the hybrid `X25519MLKEM768` is "
     "logged as `pqc`. |", "test_docs_this_build_statements_are_current", "kex-768-hybrid-as-pqc"),
    ("stale-open-before-rc-kex", OP + "LIMITS.md", "## Interop not yet tested",
     "- The `web-compatible` hybrids `X25519MLKEM768` and `SecP256r1MLKEM768` are logged as `pqc`.\n\n"
     "## Interop not yet tested", "test_docs_this_build_statements_are_current", "kex-768-hybrid-as-pqc"),
    ("empty-pins-refusal-unstated", OP + "CONFIG-REFERENCE.md", "a pin file with no pins, `allowed_peers = []`, ",
     "a pin file with no pins, ", "test_docs_this_build_statements_are_current", "empty-pin-list-refused"),
    ("env-empty-refusal-unstated", OP + "CONFIG-REFERENCE.md",
     ", and `LATTICE_SIDECAR_ALLOWED_PEERS` set but empty are all refused", " are all refused",
     "test_docs_this_build_statements_are_current", "env-empty-pins-refused"),
    ("kex-hybrid-unstated", OP + "TROUBLESHOOTING.md", "`kex` is `pqc-hybrid` for every hybrid group",
     "`kex` is `pqc-hybrid` for some groups", "test_docs_this_build_statements_are_current", "kex-every-hybrid"),
    # fix round 5 (review S8 R4 Medium): the round-4 watch_files wording planted back must fail, and each part
    # of the new statement removed must fail.
    ("stale-watch-pin-hash", OP + "CONFIG-REFERENCE.md", "Run `--check` on the new config before you reload.",
     "Run `--check` on the new config before you reload. The watch also polls pin files by content hash.",
     "test_docs_this_build_statements_are_current", "watch-hashes-pin-files-CONFIG-REFERENCE.md"),
    ("stale-watch-inline", OP + "CONFIG-REFERENCE.md", "Run `--check` on the new config before you reload.",
     "Run `--check` on the new config before you reload. With the watch on, a change of the cert, key, trust "
     "or pin file, or of the inline pins, reloads.",
     "test_docs_this_build_statements_are_current", "watch-inline-pins-CONFIG-REFERENCE.md"),
    ("watch-five-files-unstated", OP + "CONFIG-REFERENCE.md",
     "Polls the content hash of the `cert`, `key`, `classical_cert`, `classical_key` and `trust` files.",
     "Polls the files.", "test_docs_this_build_statements_are_current", "watch-hashes-five-files"),
    ("watch-pin-set-unstated", OP + "CONFIG-REFERENCE.md", "again to compare; the pin file is not hashed, so",
     "again to compare, so", "test_docs_this_build_statements_are_current", "watch-compares-pin-set"),
    ("watch-inline-unstated", OP + "CONFIG-REFERENCE.md",
     " Inline `allowed_peers` lists in the TOML file are not watched: send SIGHUP or restart.", "",
     "test_docs_this_build_statements_are_current", "watch-inline-pins-not-watched"),
]

pytestmark = pytest.mark.skipif(ref.DOCS is None, reason="docs/operator not present")


@pytest.fixture(scope="module")
def scratch(tmp_path_factory) -> Path:
    """tmp/docs: every entry a symlink to the real docs/, except operator/, which is a copy.
    tmp/sidecar/*: symlinks to the sidecar under test (the README and evidence paths resolve against it)."""
    root = tmp_path_factory.mktemp("docs-neg")
    docs = root / "docs"
    docs.mkdir()
    for e in ref.DOCS.iterdir():
        if e.name != "operator":
            (docs / e.name).symlink_to(e)
    shutil.copytree(ref.DOCS / "operator", docs / "operator")
    sc = root / "sidecar"  # a real directory, so ../docs from the README resolves inside the scratch tree
    sc.mkdir()
    for e in SIDECAR.iterdir():
        (sc / e.name).symlink_to(e)
    for e in ref.DOCS.parent.iterdir():  # top-level files the docs link to (README.md, SECURITY.md)
        if e.is_file():
            (root / e.name).symlink_to(e)
    return docs


def _run(docs: Path, test: str | None) -> subprocess.CompletedProcess:
    args = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--no-header", "-rN",
            str(SIDECAR / "tests" / "test_docs_reference.py")]
    if test:
        args += ["-k", test]
    env = dict(os.environ, SIDECAR_DOCS_ROOT=str(docs))
    return subprocess.run(args, capture_output=True, text=True, cwd=SIDECAR, env=env, timeout=300)


def test_unmutated_copy_passes(scratch):
    out = _run(scratch, None)
    assert out.returncode == 0, out.stdout[-3000:]


@pytest.mark.parametrize("case,path,old,new,test,expect", CASES, ids=[c[0] for c in CASES])
def test_planted_fault_fails_its_check(scratch, case, path, old, new, test, expect):
    f = scratch / path
    orig = f.read_text()
    assert orig.count(old) == 1, f"{case}: anchor text not found once in {path}"
    try:
        f.write_text(orig.replace(old, new))
        out = _run(scratch, test)
    finally:
        f.write_text(orig)
    assert out.returncode == 1, f"{case}: {test} did not fail (rc {out.returncode}):\n{out.stdout[-2000:]}"
    assert expect in out.stdout, f"{case}: {test} failed, but not on the planted fault:\n{out.stdout[-2000:]}"
    print(f"{case}: {test} FAILED as planted ({expect!r})")
