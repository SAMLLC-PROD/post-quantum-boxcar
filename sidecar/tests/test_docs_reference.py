"""The operator docs agree with the code (packet S8, Do 4). Owner: S8.

Checked, in both directions where the code is final:
  * log events: TROUBLESHOOTING.md "Log events" rows == events.EVENTS, with levels (ICD I-5);
  * exit codes: every code main() returns has a row in TROUBLESHOOTING.md "Exit codes"; and no row
    names a code the code lacks (v1_change S5: v0 has no 3 or 64 yet);
  * config keys: every key of the field registry (S1's config.FIELD_REGISTRY, or the v0 stub until S1
    merges) has a row in CONFIG-REFERENCE.md "Field reference" with its env variable; and the docs name
    no key or LATTICE_SIDECAR_* variable the registry lacks (v1_change S1: the rows follow ICD I-1 v1);
  * relative links and `evidence:` paths resolve; `{{...}}` placeholders are ones product-name.sh
    renders; `[TBD-S<n>: ...]` placeholders are well-formed; claim words are only used negated (the
    negation must come before the word in the same sentence);
  * field kinds: each CONFIG-REFERENCE row's kind equals the registry's kind (what may be printed);
  * pending claims: a sentence that states v1 behaviour the code on this branch does not have yet must
    carry a visible status (`[TBD-S<n>...]` or "not in this build"), outside HTML comments. Each case
    asks the code, so the case stops applying once the owning section merges. A "stated" case must match
    a unit (not vacuous); a "false" case (a denial this build contradicts, e.g. "pins are not printed"
    while tls_accepted logs peer_pin) may not appear at all, marked or not;
  * this build: the other direction. Each THIS_BUILD row pairs a sentence with a probe of the code. While
    the probe is true the doc must state it (one unit matches); once it turns false no unit may still state
    it. Rows cover the v1 behaviour the merged code has (pin index on accept, SIGHUP reloads, 10 s drain,
    exit 3/64, config_deprecated, ...) and every old v0 denial ("SIGHUP is not handled", "no bounded
    drain", "Not emitted by this build", ...), so a denial the code contradicts fails (review S8 R3
    Medium 1/2). Fix round 4 (sidecar-v1 f577411): rows for ICR-2-S8 (an empty allowlist, inline or from
    the environment, is refused) and ICR-4-S8 (every hybrid is `pqc-hybrid`); the old caveats are denials now;
    Fix round 5 (review S8 R4): rows for what reload.watch_files looks at (the five hashed file fields, the
    pin set of a pin file, inline lists not watched), asked of reload.py, plus denial rows for the old wording;
    the pure-ML-KEM probe reads the built-in profile table;
  * Cloudflare: no sentence mentions Cloudflare without S2's evidence (a TBD-S2 or results/s2/).
test_docs_logging.py checks the pin-logging statements against a real sidecar's log line.

The docs live outside sidecar/ (docs/operator/). Where to find them: $SIDECAR_DOCS_ROOT (the repo's
docs/ directory), else ../../docs from this file (a checkout), else /src/docs (the reference image with
the repository mounted read-only at /src). If none exists the tests skip with that reason.
"""
from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve()
SIDECAR = HERE.parents[1]
sys.path.insert(0, str(HERE.parent / "conformance"))  # registry_stub (S0's), not order-dependent

import registry_stub  # noqa: E402
from lattice_sidecar import events  # noqa: E402

OPERATOR_DOCS = ("README.md", "INSTALL.md", "CONFIG-REFERENCE.md", "UPGRADE.md", "PROFILES.md",
                 "TROUBLESHOOTING.md", "SECURITY.md", "LIMITS.md")
RENDERED = {"PRODUCT_NAME", "IMAGE_NAME", "CERTGEN_IMAGE_NAME", "DEMO_PROJECT", "SYSTEMD_UNIT"}
TBD_OPEN = re.compile(r"\[TBD")
TBD_FULL = re.compile(r"\[TBD-S[0-8](?:/S[0-8])*(?::[^\[\]]*)?\]")
CLAIM_WORDS = re.compile(r"\b(compliant|certified|validated|approved|quantum-proof)\b", re.I)
NEGATION = re.compile(r"\b(not|no|never|nothing|nor|without|neither)\b|n't\b", re.I)


def _docs_root() -> Path | None:
    for c in (os.environ.get("SIDECAR_DOCS_ROOT"), HERE.parents[2] / "docs", "/src/docs"):
        if c and (Path(c) / "operator" / "LIMITS.md").is_file():
            return Path(c).resolve()
    return None


DOCS = _docs_root()
pytestmark = pytest.mark.skipif(DOCS is None, reason="docs/operator not present (mount the repo's docs/ "
                                                     "next to sidecar/, or set SIDECAR_DOCS_ROOT)")


def _op(name: str) -> str:
    return (DOCS / "operator" / name).read_text()


def _section(text: str, heading: str) -> str:
    m = re.search(rf"^## {re.escape(heading)}\s*$(.*?)(?=^## |\Z)", text, re.M | re.S)
    assert m, f"no '## {heading}' section"
    return m.group(1)


def _rows(section: str) -> list[list[str]]:
    out = []
    for line in section.splitlines():
        if line.startswith("|") and not re.match(r"^\|\s*-", line):
            out.append([c.strip() for c in line.strip().strip("|").split("|")])
    return out[1:]  # drop the header row


def _tick(cell: str) -> str | None:
    m = re.fullmatch(r"`([^`]+)`", cell)
    return m.group(1) if m else None


# --- events (ICD I-5) -------------------------------------------------------------------------

def _doc_events() -> dict[str, str]:
    rows = _rows(_section(_op("TROUBLESHOOTING.md"), "Log events"))
    out = {}
    for r in rows:
        name = _tick(r[0])
        assert name, f"event row without a backticked name: {r}"
        assert name not in out, f"event {name} documented twice"
        out[name] = r[1]
    return out


def test_docs_events_match_registry():
    doc = _doc_events()
    assert set(doc) == set(events.EVENTS), {"undocumented": sorted(set(events.EVENTS) - set(doc)),
                                            "not in events.py": sorted(set(doc) - set(events.EVENTS))}
    wrong = {e: (lvl, events.EVENTS[e][0]) for e, lvl in doc.items()
             if not (lvl == events.EVENTS[e][0] or (e == "python_log" and lvl == "mapped"))}
    assert not wrong, f"level differs (docs, events.py): {wrong}"


# --- exit codes (ICD I-6) ---------------------------------------------------------------------

def _code_exit_codes() -> set[int]:
    """Literal codes in __main__: `return N`, sys.exit(N) / exit(N) / parser.exit(N), EXIT_* = N."""
    tree = ast.parse((SIDECAR / "lattice_sidecar" / "__main__.py").read_text())
    codes = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Constant) and type(node.value.value) is int:
            codes.add(node.value.value)
        elif isinstance(node, ast.Call):
            fn = node.func
            name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", None)
            if name == "exit" and node.args and isinstance(node.args[0], ast.Constant) \
                    and type(node.args[0].value) is int:
                codes.add(node.args[0].value)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and type(node.value.value) is int:
            if any(getattr(t, "id", "").startswith("EXIT_") for t in node.targets):
                codes.add(node.value.value)
    return codes


def _doc_exit_codes() -> set[int]:
    rows = _rows(_section(_op("TROUBLESHOOTING.md"), "Exit codes"))
    assert all(re.fullmatch(r"\d+", r[0]) for r in rows), rows
    return {int(r[0]) for r in rows}


def test_docs_cover_every_exit_code():
    code = _code_exit_codes()
    assert code, "found no exit code in __main__.py"
    assert code <= _doc_exit_codes(), f"undocumented exit codes: {sorted(code - _doc_exit_codes())}"


@pytest.mark.v1_change("S5", "the docs list the I-6 codes 3 and 64, which v0's __main__ does not return yet")
def test_docs_name_no_exit_code_the_code_lacks():
    extra = _doc_exit_codes() - _code_exit_codes()
    assert not extra, f"documented but not in __main__.py: {sorted(extra)}"


# --- config keys (ICD I-1) --------------------------------------------------------------------

def _doc_fields() -> dict[str, str | None]:
    rows = _rows(_section(_op("CONFIG-REFERENCE.md"), "Field reference"))
    out = {}
    for r in rows:
        key = _tick(r[0])
        assert key, f"field row without a backticked key: {r}"
        assert key not in out, f"key {key} documented twice"
        out[key] = _tick(r[2])  # None for "-"
    return out


def test_docs_cover_every_config_key():
    name, reg = registry_stub.registry()
    doc = _doc_fields()
    missing = sorted(set(reg) - set(doc))
    assert not missing, f"keys in {name} without a CONFIG-REFERENCE row: {missing}"
    env_wrong = {k: (doc[k], spec.env) for k, spec in reg.items() if spec.env and doc[k] != spec.env}
    assert not env_wrong, f"env variable differs (docs, {name}): {env_wrong}"


@pytest.mark.v1_change("S1", "the rows follow the ICD I-1 v1 schema; v0's registry stub lacks the v1 keys")
def test_docs_name_no_config_key_the_code_lacks():
    name, reg = registry_stub.registry()
    doc = _doc_fields()
    extra = sorted(set(doc) - set(reg))
    reg_env = {s.env for s in reg.values() if s.env} | {k[4:] for k in reg if k.startswith("env.")}
    named_env = set()
    for f in OPERATOR_DOCS:
        named_env |= set(re.findall(r"\bLATTICE_SIDECAR_[A-Z0-9_]*[A-Z0-9]\b", _op(f)))
    named_env = {e for e in named_env if not e.startswith("LATTICE_SIDECAR_TEST")}
    assert not extra and named_env <= reg_env, {"keys not in " + name: extra,
                                                "env not in " + name: sorted(named_env - reg_env)}


# --- links, evidence paths, placeholders, claim words ----------------------------------------

def _doc_files() -> list[tuple[Path, Path, str]]:
    """(display path, directory links resolve against, text). sidecar/README.md resolves against the
    repo layout (DOCS/../sidecar), so it also works where sidecar/ is a copy."""
    out = [(DOCS / "operator" / f, DOCS / "operator", _op(f)) for f in OPERATOR_DOCS]
    out.append((SIDECAR / "README.md", DOCS.parent / "sidecar", (SIDECAR / "README.md").read_text()))
    return out


def test_docs_links_resolve():
    bad = []
    root = DOCS.parent
    for path, base, text in _doc_files():
        for target in re.findall(r"\]\(([^)\s]+)\)", text):
            if re.match(r"[a-z]+:", target) or target.startswith("#"):
                continue
            if not (base / target.split("#")[0]).exists():
                bad.append(f"{path.name}: link {target}")
        for comment in re.findall(r"<!--\s*evidence:(.*?)-->", text, re.S):
            for ref in re.findall(r"[\w./-]+\.(?:md|py|jsonl|sh)\b", comment):
                if not any((b / ref).exists() for b in (root / "docs", root, root / "sidecar")):
                    bad.append(f"{path.name}: evidence {ref}")
    assert not bad, bad


def test_docs_placeholders_render_and_are_well_formed():
    tbd = 0
    for path, _, text in _doc_files():
        unknown = set(re.findall(r"\{\{([A-Z_]+)\}\}", text)) - RENDERED
        assert not unknown, f"{path.name}: placeholders product-name.sh does not render: {unknown}"
        opened, full = len(TBD_OPEN.findall(text)), len(TBD_FULL.findall(text))
        assert opened == full, f"{path.name}: {opened - full} malformed [TBD-S<n>: ...] placeholder(s)"
        tbd += full
    for f in OPERATOR_DOCS:
        out = subprocess.run(["sh", str(SIDECAR / "product-name.sh"), "render",
                              str(DOCS / "operator" / f)], capture_output=True, text=True)
        assert out.returncode == 0 and "{{" not in out.stdout, (f, out.stderr)
    print(f"{tbd} [TBD] placeholders left (must be 0 at the RC)")




def claim_word_violations(text: str) -> list[str]:
    """Sentences that use a claim word with no negation before it in the same sentence. A "not" later in
    the sentence, or on another line, does not negate it ("is CNSA 2.0 compliant, not a toy" fails)."""
    bad = []
    flat = re.sub(r"<!--.*?-->", " ", text, flags=re.S)
    for sentence in re.split(r"(?<=[.;:!?])\s+|\n\s*\n|\n(?=\s*[-|#*])", flat):
        for m in CLAIM_WORDS.finditer(sentence):
            if not NEGATION.search(sentence[:m.start()]):
                bad.append(" ".join(sentence.split()))
                break
    return bad


def test_claim_word_checker_self_test():
    """The checker itself: planted positive uses fail, real negations pass (review S8 Low 2)."""
    planted = ["The product is CNSA 2.0 compliant, not a toy.",
               "It is certified.\nIt does not phone home.",
               "No outside audit yet. The sidecar is FIPS validated."]
    for t in planted:
        assert claim_word_violations(t), f"planted claim passed: {t!r}"
    fine = ["Nothing here is NSA-approved or certified for National Security Systems.",
            "Not a FIPS 140-3 validated module.",
            "pqc-scan grades it \"not approved\", by design."]
    for t in fine:
        assert not claim_word_violations(t), f"negated use refused: {t!r}"


def test_docs_claim_words_only_negated():
    """No "compliant / certified / validated / approved / quantum-proof" about the product (packet S8,
    Do not): each use must be negated earlier in the same sentence."""
    bad = []
    for path, _, text in _doc_files():
        bad += [f"{path.name}: {s}" for s in claim_word_violations(text)]
    assert not bad, bad


# --- field kinds (ICD I-1, I-4: what may be printed) ------------------------------------------

def test_docs_field_kinds_match_registry():
    """The kind column is what decides "may be printed" (ICD I-4). It must equal the registry's kind for
    every documented key the registry has (review S8 Medium 3: crypto_profile is `string`)."""
    name, reg = registry_stub.registry()
    rows = _rows(_section(_op("CONFIG-REFERENCE.md"), "Field reference"))
    wrong = {}
    for r in rows:
        key = _tick(r[0])
        if key in reg and r[1] != reg[key].kind:
            wrong[key] = (r[1], reg[key].kind)
    assert not wrong, f"kind differs (docs, {name}): {wrong}"


# --- pending claims: v1 behaviour stated while the code lacks it (packet S8, Do not) ----------

def _units(text: str) -> list[str]:
    """Visible text units: HTML comments removed (rendered Markdown hides them); each table row is a unit,
    a list item or a line starting with "[TBD" starts a new unit; other text is split on blank lines;
    headings are not claims."""
    flat = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    out, cur = [], []
    for line in flat.splitlines() + [""]:
        if line.startswith("|") or not line.strip() or line.startswith("#"):
            if cur:
                out.append(" ".join(cur))
                cur = []
            if line.startswith("|"):
                out.append(line)
        else:
            if cur and re.match(r"\s*(?:[-*]|\d+\.)\s|\[TBD", line):
                out.append(" ".join(cur))
                cur = []
            cur.append(line.strip())
    return out


def _src(*names: str) -> str:
    return "".join((SIDECAR / "lattice_sidecar" / n).read_text() for n in names)


def _has_sighup() -> bool:
    return "SIGHUP" in _src("__main__.py")


def _has_shutdown_grace() -> bool:
    """S5 spells it SHUTDOWN_GRACE (review S8 R3 Medium 2: a lower-case search never saw it)."""
    return bool(re.search(r"grace", _src("__main__.py", "proxy.py"), re.I))


def _all_src() -> str:
    return "".join(p.read_text() for p in sorted((SIDECAR / "lattice_sidecar").glob("*.py")))


def _emits(event: str) -> bool:
    """Some module calls log("<event>", ...): registered in events.py is not enough."""
    return bool(re.search(rf'\blog\(\s*"{re.escape(event)}"', _all_src()))


def _emits_reload_events() -> bool:
    return all(_emits(e) for e in ("reload_started", "reload_ok", "reload_failed", "reload_requires_restart",
                                   "peer_revoked", "cert_expiring"))


def _has_exit_3_and_64() -> bool:
    return {3, 64} <= _code_exit_codes()


def _has_v0compat() -> bool:
    from lattice_sidecar import profile as prof
    return getattr(prof, "V0COMPAT", None) == "cnsa2-v0compat"


def _accept_logs_profile() -> bool:
    return "crypto_profile" in (events.allowed("tls_accepted") or ())


def _logs_pin_index_on_accept() -> bool:
    return "peer_pin_index" in (events.allowed("tls_accepted") or ())


def _peer_rejected_has_tls_facts() -> bool:
    ok = events.allowed("peer_rejected") or ()
    return "peer_cn" in ok or "group" in ok


def _starting_logs_profiles() -> bool:
    return "profiles" in (events.allowed("starting") or ())


def _conn_closed_logs_duration_and_closed_by() -> bool:
    ok = events.allowed("conn_closed") or ()
    return "duration_ms" in ok and "closed_by" in ok


def _kex_label(group: str) -> str | None:
    """proxy.tls_info's `kex` for a negotiated group, through a stub SSL object (None: no tls_info)."""
    from lattice_sidecar import proxy
    fn = getattr(proxy, "tls_info", None)
    if fn is None:
        return None

    class _Obj:
        def version(self): return "TLSv1.3"
        def cipher(self): return ("TLS_AES_256_GCM_SHA384",)
        def group(self): return group
        def server_sigalg(self): return None
        def client_sigalg(self): return None
        def getpeercert(self, binary_form=False): return None
    try:
        out = fn(_Obj(), "web-compatible")
    except TypeError:
        out = fn(_Obj())
    info = out[0] if isinstance(out, tuple) else out
    return info.get("kex")


def _kex_labels_768_hybrid_as_pqc() -> bool:
    """X25519MLKEM768 (a hybrid) labelled `pqc`: true of S5's code at e8124dc, fixed by ICR-4-S8 (f577411)."""
    return _kex_label("X25519MLKEM768") == "pqc"


def _kex_labels_every_hybrid_pqc_hybrid() -> bool:
    """ICR-4-S8 applied: every built-in hybrid group is `pqc-hybrid`, and a pure ML-KEM group stays `pqc`."""
    return (all(_kex_label(g) == "pqc-hybrid" for g in ("SecP384r1MLKEM1024", "X25519MLKEM768", "SecP256r1MLKEM768"))
            and _kex_label("MLKEM1024") == "pqc")


def _logs_peer_cn() -> bool:
    return any("peer_cn" in d for d in events.V0_TRANSITIONAL.values()) or "peer_cn" in _src("proxy.py")


def _cli_echoes_args() -> bool:
    token = "zzprobe" + "q7"
    out = subprocess.run([sys.executable, "-m", "lattice_sidecar", f"--{token}"], capture_output=True,
                         text=True, cwd=SIDECAR, timeout=60)
    return token in out.stdout + out.stderr


def _builtin_table() -> dict:
    """{name: {"groups": [...], "fallback_groups": [...], "allow_pure_pq": bool}} for each profile selectable by
    name (profile.BUILTINS), read from S1's built-in table (review S8 R4 Low: the old probe called v0's
    groups(), which raises for "cnsa2", and its except turned that into False). Raises if the table cannot be
    read, so a probe built on it cannot go quietly false."""
    from lattice_sidecar import profile as prof
    if hasattr(prof, "builtin_table"):
        table = {n: {"groups": list(p.groups), "fallback_groups": list(p.fallback_groups),
                     "allow_pure_pq": bool(p.allow_pure_pq)} for n, p in prof.builtin_table().items()}
    else:
        import tomllib
        table = tomllib.loads(prof.TABLE.read_text())
    names = getattr(prof, "BUILTINS", ())
    assert names and all(n in table for n in names), f"built-in table lacks {names}"
    return {n: table[n] for n in names}


def _builtin_accepts_pure_mlkem(table: dict | None = None) -> bool:
    """A selectable built-in (not the internal cnsa2-v0compat) lists a pure ML-KEM group or allows pure PQ."""
    table = _builtin_table() if table is None else table
    return any(g.upper().startswith("MLKEM") for p in table.values()
               for g in list(p.get("groups", ())) + list(p.get("fallback_groups", ()))) \
        or any(p.get("allow_pure_pq") for p in table.values())


def _empty_pin_list_is_fail_open() -> bool:
    from lattice_sidecar import config
    fn = getattr(config, "load_pins", None) or getattr(config, "load_pin_list")
    try:
        fn([])
    except config.ConfigError:
        return False
    return True


def _env_empty_pins_refused() -> bool:
    """ICR-2-S8 (S1's call): LATTICE_SIDECAR_ALLOWED_PEERS set but empty is a ConfigError, not "no pinning"."""
    from lattice_sidecar import config
    env = {"LATTICE_SIDECAR_LISTEN": "unix:/run/s.sock", "LATTICE_SIDECAR_UPSTREAM": "127.0.0.1:80",
           "LATTICE_SIDECAR_CERT": "/c", "LATTICE_SIDECAR_KEY": "/k", "LATTICE_SIDECAR_TRUST": "/pki/root.crt",
           "LATTICE_SIDECAR_ALLOWED_PEERS": ""}
    try:
        config.load(None, env=env)
    except config.ConfigError as e:
        return "empty allowlist" in str(e)
    except Exception:  # noqa: BLE001 - another error is not the empty-allowlist rule
        return False
    return False


def _conn_closed_lacks_closed_by() -> bool:
    return "closed_by" not in _src("proxy.py")


def _logs_pin_on_accept() -> bool:
    """tls_accepted may carry the full peer pin (v0). On accept that pin is an allowed_peers entry, so a
    config value (review S8 R2 Medium). ICD I-3/I-5 v1: peer_pin_index instead."""
    return "peer_pin" in (events.allowed("tls_accepted") or ())


def _starting_logs_kem() -> bool:
    return "kem" in (events.allowed("starting") or ())


def _conn_closed_logs_ms() -> bool:
    return "ms" in (events.allowed("conn_closed") or ())


def _logs_config_deprecated() -> bool:
    return "config_deprecated" in _src("config.py", "__main__.py")


# --- reload.watch_files (review S8 R4 Medium): what the file watch looks at, asked of S5's reload.py ------

def _watch_listener(source: str):
    from types import SimpleNamespace
    lst = SimpleNamespace(index=0, allowed_peers=frozenset({"aa" * 48}), allowed_peers_source=source)
    return SimpleNamespace(listeners=[lst])


def _watch_file_fields() -> tuple:
    from lattice_sidecar import reload
    return tuple(getattr(reload, "FILE_FIELDS", ()))


def _watch_hashes_the_five_files() -> bool:
    """The watch hashes exactly cert, key, classical_cert, classical_key and trust (I-9)."""
    return set(_watch_file_fields()) == {"cert", "key", "classical_cert", "classical_key", "trust"}


def _watch_hashes_pin_file() -> bool:
    """A pin file's content hash would be a watch trigger (I-9 says it is not)."""
    return "allowed_peers" in _watch_file_fields()


def _watch_compares_file_pin_sets() -> bool:
    """A listener whose pins come from a file is in reload.pin_sets (the loaded set is compared)."""
    from lattice_sidecar import reload
    return bool(getattr(reload, "pin_sets", lambda c: ())(_watch_listener("file")))


def _watch_tracks_inline_pins() -> bool:
    """An inline allowed_peers list would be a watch trigger: pin_sets keeps it, or the config file is hashed."""
    from lattice_sidecar import reload
    cfg = _watch_listener("inline")
    return bool(getattr(reload, "pin_sets", lambda c: ())(cfg)) or "config" in _watch_file_fields()


def _doc(name: str) -> str:
    return (SIDECAR / "README.md").read_text() if name == "sidecar/README.md" else _op(name)


# A claim regex is matched against one visible unit. "stated": the doc states this v1 claim today, so the
# regex must match at least one unit while the code lacks it (the case is not vacuous, review S8 R2 Low 2).
# "guard": wording that was removed (or must never appear) while the code lacks the behaviour; the planted
# faults in test_docs_negative.py show the guard fires. "false": a denial this build contradicts (the pin
# on accept, review S8 R2 Medium); no visible unit may say it, even next to a [TBD] or "not in this build",
# because a status marker elsewhere in the paragraph does not make the denial true.
# (case id, doc file, claim regex, "the code does not do this yet" probe, owner, stated|guard|false)
PENDING = [
    ("never-logs-cn", "SECURITY.md", r"\bCN\b.*\bnever logged\b|\bnever\b.*\bCN\b", _logs_peer_cn, "S5", "stated"),
    ("pin-only-on-reject", "SECURITY.md", r"\bpin only on reject\b", _logs_pin_on_accept, "S5", "stated"),
    ("cli-no-echo", "SECURITY.md", r"\bdoes not echo\b", _cli_echoes_args, "S5", "stated"),
    ("never-prints-config-value", "SECURITY.md", r"\bnever\b.*\bany config value\b", _cli_echoes_args, "S5",
     "guard"),
    ("never-prints-config-value", "TROUBLESHOOTING.md", r"\bno config value is ever printed\b",
     _cli_echoes_args, "S5", "guard"),
    ("never-prints-config-value", "sidecar/README.md", r"\bno config value\b.*\bever printed\b",
     _logs_pin_on_accept, "S5", "false"),
    # review S8 R2 Medium: "config file values (... pins from the config), file contents ... not printed"
    ("pins-not-printed", "SECURITY.md",
     r"\bnot printed\b.*\b(pins?|file contents)\b|\b(pins?|file contents)\b.*\bnot printed\b",
     _logs_pin_on_accept, "S5", "false"),
    ("pins-not-printed", "TROUBLESHOOTING.md",
     r"\bnot printed\b.*\b(pins?|file contents)\b|\b(pins?|file contents)\b.*\bnot printed\b",
     _logs_pin_on_accept, "S5", "false"),
    ("config-values-not-printed", "SECURITY.md", r"\bconfig (file )?values?\b[^.]*\b(are|is) not printed\b",
     _logs_pin_on_accept, "S5", "false"),
    ("config-values-not-printed", "TROUBLESHOOTING.md",
     r"\bconfig (file )?values?\b[^.]*\b(are|is) not printed\b", _logs_pin_on_accept, "S5", "false"),
    ("sighup-reloads", "TROUBLESHOOTING.md", r"SIGHUP reloads", lambda: not _has_sighup(), "S5", "stated"),
    ("sighup-reloads", "INSTALL.md", r"reloads? on .*SIGHUP|Reload on `systemctl reload`",
     lambda: not _has_sighup(), "S5", "stated"),
    ("shutdown-drain", "TROUBLESHOOTING.md", r"live\s+connections up to (`shutdown_grace`|\d+ seconds)",
     lambda: not _has_shutdown_grace(), "S5", "stated"),
    ("stopping-drains", "TROUBLESHOOTING.md", r"`stopping`.*\bdraining\b", lambda: not _has_shutdown_grace(),
     "S5", "guard"),
    ("no-pure-mlkem", "PROFILES.md", r"pure ML-KEM groups\s+are not in\b", _builtin_accepts_pure_mlkem,
     "S1", "stated"),
    ("empty-pin-list-error", "CONFIG-REFERENCE.md", r"empty (inline )?(allow)?list is an error",
     _empty_pin_list_is_fail_open, "S1", "stated"),
    ("conn-closed-closed-by", "TROUBLESHOOTING.md", r"`conn_closed`.*closed_by", _conn_closed_lacks_closed_by,
     "S5", "stated"),
    ("about-v0compat", "CONFIG-REFERENCE.md", r"`/about` shows `cnsa2-v0compat`",
     lambda: "cnsa2-v0compat" not in _src("profile.py", "config.py"), "S1", "stated"),
    ("about-v0compat", "PROFILES.md", r"`/about` shows `cnsa2-v0compat`",
     lambda: "cnsa2-v0compat" not in _src("profile.py", "config.py"), "S1", "stated"),
    ("config-deprecated", "CONFIG-REFERENCE.md", r"`config_deprecated`", lambda: not _logs_config_deprecated(),
     "S1", "stated"),
    ("config-deprecated", "UPGRADE.md", r"`config_deprecated`", lambda: not _logs_config_deprecated(), "S1",
     "stated"),
    ("config-deprecated", "TROUBLESHOOTING.md", r"^\| `config_deprecated` \|", lambda: not _logs_config_deprecated(),
     "S1", "stated"),
    ("profile-in-handshake", "CONFIG-REFERENCE.md", r"handshake events\b.*\bprofile in use",
     lambda: "crypto_profile" not in _src("proxy.py"), "S5", "stated"),
]


@pytest.mark.parametrize("case,doc,claim,pending,owner,kind", PENDING, ids=[f"{c[0]}-{c[1]}" for c in PENDING])
def test_docs_pending_claims_are_marked(case, doc, claim, pending, owner, kind):
    """Review S8 High/Major: a sentence that states v1 behaviour this build lacks must say so visibly.
    Once the code does it, the "this build" text is checked by test_docs_this_build_statements_are_current."""
    if not pending():
        return  # the code does it now: the claim is true
    mark = re.compile(rf"\[TBD-S[0-8/S]*{owner[1]}\b|\bnot in this build\b", re.I)
    units = [u for u in _units(_doc(doc)) if re.search(claim, u, re.I | re.S)]
    bad = [u for u in units if kind == "false" or not mark.search(u)]
    assert not bad, f"{doc}: states {case} as fact, but this build lacks it ({owner}): {bad}"
    if kind == "stated":
        assert units, f"{doc}: case {case} is 'stated' but its regex matches no unit (vacuous: update it)"


# --- this build: statements of current (v0) behaviour stay true (review S8 R2 Low 2) ----------
# The other direction of PENDING: while the probe says the code does it, the doc must state it (one unit
# matches); once the owning section merges and the probe turns false, no unit may still state it. So a
# merge that removes the behaviour fails here until wave 3 rewrites the "This build" text.
# (case id, doc file, regex over one visible unit, "the code does this now" probe, owner)
THIS_BUILD = [
    # one sentence ([^.]*): a unit may name `peer_pin` for peer_rejected next to tls_accepted's peer_pin_index
    ("logs-pin-on-accept", "SECURITY.md", r"`peer_pin`[^.]*`tls_accepted`|`tls_accepted`[^.]*`peer_pin`",
     _logs_pin_on_accept, "S5"),
    ("logs-pin-on-accept", "TROUBLESHOOTING.md", r"^\| `tls_accepted` \|.*`peer_pin`", _logs_pin_on_accept, "S5"),
    ("logs-pin-on-accept", "TROUBLESHOOTING.md", r"`peer_pin`[^.]*\bon accept\b|\bon accept\b[^.]*`peer_pin`",
     _logs_pin_on_accept, "S5"),
    ("logs-pin-on-accept", "LIMITS.md", r"`peer_pin`[^.]*\bon accept\b|\bon accept\b[^.]*`peer_pin`",
     _logs_pin_on_accept, "S5"),
    ("logs-pin-on-accept", "sidecar/README.md", r"`peer_pin`[^.]*`tls_accepted`|`tls_accepted`[^.]*`peer_pin`",
     _logs_pin_on_accept, "S5"),
    ("logs-peer-cn", "SECURITY.md", r"`peer_cn`", _logs_peer_cn, "S5"),
    ("logs-peer-cn", "TROUBLESHOOTING.md", r"^\| `tls_accepted` \|.*`peer_cn`", _logs_peer_cn, "S5"),
    ("logs-peer-cn", "LIMITS.md", r"`peer_cn`", _logs_peer_cn, "S5"),
    ("cli-echo", "SECURITY.md", r"\bechoed\b", _cli_echoes_args, "S5"),
    ("cli-echo", "LIMITS.md", r"\bechoed in the usage error\b", _cli_echoes_args, "S5"),
    ("sighup-ends", "TROUBLESHOOTING.md", r"SIGHUP is not handled", lambda: not _has_sighup(), "S5"),
    ("sighup-ends", "INSTALL.md", r"SIGHUP ends the\s+process", lambda: not _has_sighup(), "S5"),
    ("sighup-ends", "LIMITS.md", r"SIGHUP is not handled", lambda: not _has_sighup(), "S5"),
    ("no-shutdown-grace", "TROUBLESHOOTING.md", r"There is no\s+`shutdown_grace`",
     lambda: not _has_shutdown_grace(), "S5"),
    ("conn-closed-ms", "TROUBLESHOOTING.md", r"^\| `conn_closed` \|.*duration in `ms`", _conn_closed_logs_ms, "S5"),
    ("starting-kem", "TROUBLESHOOTING.md", r"^\| `starting` \|.*`kem`", _starting_logs_kem, "S5"),
    ("pure-mlkem", "PROFILES.md", r"accept pure `MLKEM1024`", _builtin_accepts_pure_mlkem, "S1"),
    ("empty-inline-pins", "CONFIG-REFERENCE.md", r"`allowed_peers = \[\]`.*read as no pinning",
     _empty_pin_list_is_fail_open, "S1"),
    ("empty-inline-pins", "LIMITS.md", r"`allowed_peers = \[\]`.*read as no pinning",
     _empty_pin_list_is_fail_open, "S1"),
    ("empty-inline-pins", "sidecar/README.md", r"(`allowed_peers = \[\]`|empty inline list)[^.]*read as no pinning",
     _empty_pin_list_is_fail_open, "S1"),
    # review S8 R3 Medium 1/2: the v1 behaviour the merged code has, stated ...
    ("pin-index-on-accept", "SECURITY.md", r"`tls_accepted`.*`peer_pin_index`", _logs_pin_index_on_accept, "S5"),
    ("pin-index-on-accept", "TROUBLESHOOTING.md", r"^\| `tls_accepted` \|.*`peer_pin_index`",
     _logs_pin_index_on_accept, "S5"),
    ("pin-index-on-accept", "sidecar/README.md", r"`tls_accepted`.*`peer_pin_index`", _logs_pin_index_on_accept,
     "S5"),
    ("profile-on-accept", "TROUBLESHOOTING.md", r"^\| `tls_accepted` \|.*`crypto_profile`", _accept_logs_profile,
     "S5"),
    ("pin-on-reject", "TROUBLESHOOTING.md", r"^\| `peer_rejected` \|.*`peer_pin`",
     lambda: "peer_pin" in (events.allowed("peer_rejected") or ()), "S5"),
    ("starting-profiles", "TROUBLESHOOTING.md", r"^\| `starting` \|.*`profiles`", _starting_logs_profiles, "S5"),
    ("conn-closed-duration", "TROUBLESHOOTING.md", r"^\| `conn_closed` \|.*`duration_ms`.*`closed_by`",
     _conn_closed_logs_duration_and_closed_by, "S5"),
    ("sighup-reloads", "TROUBLESHOOTING.md", r"SIGHUP reloads the config", _has_sighup, "S5"),
    ("sighup-reloads", "INSTALL.md", r"`systemctl reload`\s+sends SIGHUP, which reloads", _has_sighup, "S5"),
    ("shutdown-grace", "TROUBLESHOOTING.md", r"up to 10 seconds \(`SHUTDOWN_GRACE`", _has_shutdown_grace, "S5"),
    ("stopping-drains", "TROUBLESHOOTING.md", r"^\| `stopping` \|.*up to 10 seconds", _has_shutdown_grace, "S5"),
    ("exit-3-64", "TROUBLESHOOTING.md", r"^\| 64 \|.*\bnot shown\b", lambda: _has_exit_3_and_64() and
     not _cli_echoes_args(), "S5"),
    ("config-deprecated-logged", "CONFIG-REFERENCE.md", r"logs a `config_deprecated` event",
     _logs_config_deprecated, "S1"),
    ("config-deprecated-logged", "TROUBLESHOOTING.md", r"^\| `config_deprecated` \|.*\bLogged each time\b",
     _logs_config_deprecated, "S1"),
    ("v0compat-in-about", "PROFILES.md", r'`"profile":"cnsa2-v0compat"`', _has_v0compat, "S1"),
    ("kex-768-hybrid-as-pqc", "TROUBLESHOOTING.md", r"`X25519MLKEM768`.*logged as `pqc`",
     _kex_labels_768_hybrid_as_pqc, "S5"),
    ("kex-768-hybrid-as-pqc", "LIMITS.md", r"`X25519MLKEM768`.*logged as `pqc`", _kex_labels_768_hybrid_as_pqc,
     "S5"),
    # fix round 4 (sidecar-v1 f577411): ICR-2-S8 (S1) and ICR-4-S8 (S5) applied, stated
    # ("are all refused", not just "refused": the round-3 caveat said "... read as no pinning, not refused")
    ("empty-pin-list-refused", "CONFIG-REFERENCE.md", r"^\| `listener.allowed_peers` \|.*`allowed_peers = \[\]`[^|]*\bare all\s+refused\b",
     lambda: not _empty_pin_list_is_fail_open(), "S1"),
    ("empty-pin-list-refused", "sidecar/README.md", r"`allowed_peers = \[\]`[^.]*\bare all\s+refused\b",
     lambda: not _empty_pin_list_is_fail_open(), "S1"),
    ("env-empty-pins-refused", "CONFIG-REFERENCE.md",
     r"^\| `listener.allowed_peers` \|.*`LATTICE_SIDECAR_ALLOWED_PEERS` set but empty[^|]*\bare all\s+refused\b",
     _env_empty_pins_refused, "S1"),
    ("kex-every-hybrid", "TROUBLESHOOTING.md",
     r"^\| `tls_accepted` \|.*`kex` is `pqc-hybrid` for every hybrid group[^|]*`X25519MLKEM768`[^|]*`SecP256r1MLKEM768`",
     _kex_labels_every_hybrid_pqc_hybrid, "S5"),
    # ... and every old v0 denial, which must be gone once the probe says the code does it
    ("no-bounded-drain", "TROUBLESHOOTING.md", r"\bno bounded drain\b", lambda: not _has_shutdown_grace(), "S5"),
    ("no-bounded-drain", "LIMITS.md", r"\bdo not drain\b", lambda: not _has_shutdown_grace(), "S5"),
    ("peer-rejected-tls-facts", "TROUBLESHOOTING.md",
     r"^\| `peer_rejected` \|.*(\balso the TLS facts\b|`peer_cn`)", _peer_rejected_has_tls_facts, "S5"),
    ("reload-events-not-emitted", "TROUBLESHOOTING.md",
     r"^\| `(reload_\w+|peer_revoked|cert_expiring)` \|.*\bNot emitted by this build\b",
     lambda: not _emits_reload_events(), "S5"),
    ("exit-3-64-not-in-build", "TROUBLESHOOTING.md", r"^\| (3|64) \|.*\bNot in this build\b",
     lambda: not _has_exit_3_and_64(), "S5"),
    ("exit-3-64-not-in-build", "INSTALL.md", r"unsupported environment as a config error, exit 2",
     lambda: not _has_exit_3_and_64(), "S5"),
    ("usage-echo", "sidecar/README.md", r"\bechoed in the argparse usage error\b", _cli_echoes_args, "S5"),
    ("config-deprecated-not-emitted", "TROUBLESHOOTING.md", r"^\| `config_deprecated` \|.*\bNot emitted\b",
     lambda: not _logs_config_deprecated(), "S1"),
    ("config-deprecated-not-emitted", "CONFIG-REFERENCE.md", r"\blogs no `config_deprecated`",
     lambda: not _logs_config_deprecated(), "S1"),
    ("config-deprecated-not-emitted", "UPGRADE.md", r"\blogs no `config_deprecated`",
     lambda: not _logs_config_deprecated(), "S1"),
    ("no-v0compat", "CONFIG-REFERENCE.md", r"\bno `cnsa2-v0compat`|\bhas no such name\b",
     lambda: not _has_v0compat(), "S1"),
    ("no-v0compat", "PROFILES.md", r"\bhas no `cnsa2-v0compat`", lambda: not _has_v0compat(), "S1"),
    ("no-profile-field", "CONFIG-REFERENCE.md", r"\bcarry no profile field\b", lambda: not _accept_logs_profile(),
     "S5"),
    ("no-profile-field", "TROUBLESHOOTING.md", r"\bNo profile field\b", lambda: not _accept_logs_profile(), "S5"),
    ("no-reload", "CONFIG-REFERENCE.md", r"\bhas no reload\b|\bevery change needs a restart\b",
     lambda: not _has_sighup(), "S5"),
    ("no-reload", "sidecar/README.md", r"hot reload of pins and certs \(restart to apply\)",
     lambda: not _has_sighup(), "S5"),
    ("starting-kem", "SECURITY.md", r"`starting` carries\b.*\bthe KEM\b", _starting_logs_kem, "S5"),
    ("conn-closed-ms", "SECURITY.md", r"\bduration in `ms`", _conn_closed_logs_ms, "S5"),
    ("pure-mlkem", "LIMITS.md", r"Built-in profiles accept pure `MLKEM1024`", _builtin_accepts_pure_mlkem, "S1"),
    # fix round 5 (review S8 R4 Medium): reload.watch_files, row and "Reload" paragraph, against reload.py ...
    ("watch-hashes-five-files", "CONFIG-REFERENCE.md",
     r"^\| `reload.watch_files` \|.*content hash of the `cert`, `key`, `classical_cert`, `classical_key` and `trust` files",
     _watch_hashes_the_five_files, "S5"),
    ("watch-hashes-five-files", "CONFIG-REFERENCE.md",
     r"\bwatch reloads on a change of\s+the content \(SHA-384\) of a `cert`, `key`, `classical_cert`, `classical_key` or\s+`trust` file",
     _watch_hashes_the_five_files, "S5"),
    ("watch-compares-pin-set", "CONFIG-REFERENCE.md",
     r"^\| `reload.watch_files` \|.*pin file[^|]*compares the loaded pin set[^|]*\bdoes not reload\b",
     lambda: _watch_compares_file_pin_sets() and not _watch_hashes_pin_file(), "S5"),
    ("watch-compares-pin-set", "CONFIG-REFERENCE.md",
     r"\bchange of the loaded pin set\b.*\bpin file is not hashed\b.*\bdoes not reload\b",
     lambda: _watch_compares_file_pin_sets() and not _watch_hashes_pin_file(), "S5"),
    ("watch-inline-pins-not-watched", "CONFIG-REFERENCE.md",
     r"^\| `reload.watch_files` \|.*Inline `allowed_peers` lists[^|.]*\bare not watched: send SIGHUP or restart",
     lambda: not _watch_tracks_inline_pins(), "S5"),
    ("watch-inline-pins-not-watched", "CONFIG-REFERENCE.md",
     r"\bInline `allowed_peers` lists in the TOML file are not\s+watched\b[^.]*send SIGHUP or restart",
     lambda: not _watch_tracks_inline_pins(), "S5"),
    # ... and the round-4 wording, which must be gone while the code does not do it
    ("watch-hashes-pin-files", "CONFIG-REFERENCE.md",
     r"\bpin files?\b[^.|]*\bby content hash\b|\bcontent of a cert, key, trust or pin file\b",
     _watch_hashes_pin_file, "S5"),
    ("watch-inline-pins", "CONFIG-REFERENCE.md", r"\bor of the inline pins\b|\binline pins?\b[^.|]*\btrigger",
     _watch_tracks_inline_pins, "S5"),
]


def test_pure_mlkem_probe_reads_builtin_table():
    """Review S8 R4 Low: the probe must see the built-in table, not v0's groups(). On the real table it is
    false (no selectable built-in has a pure ML-KEM group); MLKEM1024 added to cnsa2 turns it true; the
    internal cnsa2-v0compat (which keeps MLKEM1024 for v0 files) is not counted."""
    import copy
    real = _builtin_table()
    assert "cnsa2" in real and real["cnsa2"]["groups"], real
    assert _builtin_accepts_pure_mlkem(real) is False
    planted = copy.deepcopy(real)
    planted["cnsa2"]["groups"] = list(planted["cnsa2"]["groups"]) + ["MLKEM1024"]
    assert _builtin_accepts_pure_mlkem(planted) is True
    pure_pq = copy.deepcopy(real)
    pure_pq["web-compatible"]["allow_pure_pq"] = True
    assert _builtin_accepts_pure_mlkem(pure_pq) is True
    assert "cnsa2-v0compat" not in real


def test_watch_probes_ask_reload():
    """The watch_files rows are not vacuous: on this tree the probes agree with ICD I-9."""
    assert _watch_hashes_the_five_files(), _watch_file_fields()
    assert not _watch_hashes_pin_file()
    assert _watch_compares_file_pin_sets()
    assert not _watch_tracks_inline_pins()


@pytest.mark.parametrize("case,doc,stmt,now,owner", THIS_BUILD, ids=[f"{c[0]}-{c[1]}" for c in THIS_BUILD])
def test_docs_this_build_statements_are_current(case, doc, stmt, now, owner):
    units = [u for u in _units(_doc(doc)) if re.search(stmt, u, re.I | re.S)]
    if now():
        assert units, f"{doc}: this build does {case}, and the doc does not say so ({owner})"
    else:
        assert not units, (f"{doc}: says this build does {case}, but the code no longer does ({owner} merged): "
                           f"rewrite the 'This build' text (wave 3): {units}")


def test_docs_cloudflare_only_with_s2_evidence():
    """Packet S8, Do not: "Works with Cloudflare" needs S2's PASS rows and the direction. Until then every
    visible sentence naming Cloudflare carries a [TBD-S2...] or cites results/s2/ (review S8 Medium 2)."""
    bad = []
    for path, _, text in _doc_files():
        for u in _units(text):
            if re.search(r"cloudflare", u, re.I) and not re.search(r"\[TBD-S[0-8/S]*2\b|results/s2/", u):
                bad.append(f"{path.name}: {u[:160]}")
    assert not bad, bad
