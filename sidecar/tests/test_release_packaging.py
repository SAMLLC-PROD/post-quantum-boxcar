"""S6: the image, compose, systemd and version contracts, checked statically (ICD I-7, I-10).

The live proofs (install from zero, upgrade/rollback) run in a container host
and are recorded in results/s6/; these tests keep the files
from drifting away from the contract between those runs.
"""
from __future__ import annotations

import re
import subprocess
import tomllib
from pathlib import Path

import pytest

import lattice_sidecar
from lattice_sidecar import product

SIDECAR = Path(__file__).resolve().parents[1]
PKG = SIDECAR / "packaging"
DOCKERFILE = (SIDECAR / "Dockerfile").read_text()
UNIT = (PKG / "systemd" / "sidecar@.service.in").read_text()
SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)"
                    r"(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?$")


def _code(text: str) -> str:
    """Dockerfile / unit lines without comments."""
    return "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))


# --- version (I-10)

def test_version_is_semver_and_at_least_1_0_0_rc1():
    v = lattice_sidecar.__version__
    assert SEMVER.match(v), v
    core = tuple(int(x) for x in v.split("-")[0].split("."))
    assert core >= (1, 0, 0)


def test_changelog_has_this_version_and_the_v0_changes():
    cl = (SIDECAR / "CHANGELOG.md").read_text()
    assert f"## [{lattice_sidecar.__version__}]" in cl
    assert "Changed from v0" in cl
    for must in ("classical_fallback", "MLKEM1024", "exit 3", "exit 64", "handshakes", "peer_cn",
                 "duration_ms", "3.5.10", "EXPOSE"):
        assert must in cl, f"CHANGELOG 'changed from v0' misses {must}"


# --- image (I-7)

def test_bases_are_pinned_by_index_digest():
    froms = re.findall(r"^ARG (PYTHON_BASE|ALPINE_BASE)=(\S+)$", DOCKERFILE, re.M)
    assert {k for k, _ in froms} == {"PYTHON_BASE", "ALPINE_BASE"}
    for _, ref in froms:
        assert re.search(r"@sha256:[0-9a-f]{64}$", ref), ref
    assert re.findall(r"^FROM (\S+)", DOCKERFILE, re.M) == ["${ALPINE_BASE}", "${PYTHON_BASE}"]


def test_openssl_floor_is_3_5_10_for_python_and_cli():
    code = _code(DOCKERFILE)
    # OPENSSL_VERSION_INFO is (major, minor, 0, patch, status) for OpenSSL 3: the patch is v[3]
    assert "(v[0], v[1], v[3]) >= (3, 5, 10)" in code
    assert "v[:3] >= (3, 5, 10)" not in code
    assert "set_groups" in code
    assert "v[3] >= 10" in code          # the CLI guard


# review finding 3 (Low): the OpenSSL apk packages are pinned by digest, not by a
# version bound, so an apk rebuild cannot change libssl3 without a tree edit.
APK_PINS = PKG / "image" / "apk-pins.txt"
PINNED = {"openssl", "libssl3", "libcrypto3", "ca-certificates"}


def _pins() -> list[tuple[str, str, str]]:
    return [tuple(l.split()) for l in APK_PINS.read_text().splitlines() if l.strip() and not l.startswith("#")]


def test_apk_pins_cover_both_arches_with_sha256():
    pins = _pins()
    assert all(len(p) == 3 for p in pins)
    for arch in ("x86_64", "aarch64"):          # the two arches of the base index (S7)
        names = {}
        for a, f, h in pins:
            if a != arch:
                continue
            m = re.fullmatch(r"([a-z0-9-]+?)-(\d[\w.]*-r\d+)\.apk", f)
            assert m and re.fullmatch(r"[0-9a-f]{64}", h), (a, f, h)
            names[m.group(1)] = m.group(2)
        assert set(names) == PINNED, (arch, names)
        for n in ("openssl", "libssl3", "libcrypto3"):
            v = tuple(int(x) for x in names[n].split("-")[0].split("."))
            assert v >= (3, 5, 10), (arch, n, names[n])


def test_dockerfile_installs_only_the_pinned_files():
    code = _code(DOCKERFILE)
    assert not re.search(r"apk add[^\n]*(openssl|libssl3|libcrypto3)[><=]", code), "no version-bounded install"
    assert "COPY sidecar/packaging/image/apk-pins.txt" in code
    assert "sha256sum -c" in code and "apk --print-arch" in code
    assert re.search(r"apk add --no-cache --no-network [^\n]*\.apk", code)


def test_image_user_ports_healthcheck_entrypoint():
    code = _code(DOCKERFILE)
    assert re.search(r"^USER 10001:10001$", code, re.M)
    assert re.findall(r"^EXPOSE (.+)$", code, re.M) == ["9901"]
    assert 'CMD ["python", "/app/healthcheck.py"]' in code
    assert 'ENTRYPOINT ["python", "-m", "lattice_sidecar"]' in code
    assert "compileall" in code          # read-only root: no bytecode written at run time


def test_image_labels_read_the_constants():
    code = _code(DOCKERFILE)
    for label in ("org.opencontainers.image.title=\"${PRODUCT_NAME}\"", "org.opencontainers.image.version=\"${VERSION}\"",
                  "org.opencontainers.image.revision=\"${REVISION}\"", "org.opencontainers.image.licenses=\"Apache-2.0\"",
                  "io.lattice.openssl=\"${OPENSSL_VERSION}\""):
        assert label in code, label
    assert "from lattice_sidecar.product import PRODUCT_NAME" in code
    assert "from lattice_sidecar import __version__" in code


def test_dockerfile_is_arch_neutral():
    assert not re.search(r"amd64|arm64|x86_64|aarch64|--platform", _code(DOCKERFILE))


def test_no_key_material_copied_into_the_image():
    for src in re.findall(r"^COPY (\S+)", _code(DOCKERFILE), re.M):
        assert not re.search(r"\.(key|pem|crt|p12)$|/pki/?$", src), src


# --- compose examples (I-7)

def _services(yml: str) -> dict[str, str]:
    """Top-level services of a compose file, each as its text block (enough for these files)."""
    body = yml.split("\nservices:\n", 1)[1].split("\nnetworks:", 1)[0]
    out, cur = {}, None
    for line in body.splitlines():
        m = re.match(r"^  ([a-z][a-z0-9_-]*):\s*$", line)
        if m:
            cur = m.group(1)
            out[cur] = ""
        elif cur:
            out[cur] += line + "\n"
    return out


@pytest.mark.parametrize("name,sidecars", [("inbound.yml", ["sidecar"]), ("outbound.yml", ["sidecar"]),
                                           ("pair.yml", ["inbound", "outbound"])])
def test_compose_sidecar_services_are_read_only_and_least_privilege(name, sidecars):
    yml = (PKG / "compose" / name).read_text()
    anchor = yml.split("\nservices:", 1)[0]          # pair.yml keeps the common part in an x- anchor
    svcs = _services(yml)
    assert set(sidecars) <= set(svcs)
    for s in sidecars:
        block = svcs[s] + (anchor if "<<: *sidecar" in svcs[s] else "")
        assert "${SIDECAR_IMAGE:?" in block, s
        assert re.search(r"read_only: true", block), s
        assert re.search(r'user: "10001:10001"', block), s
        assert "cap_drop: [ALL]" in block and "no-new-privileges:true" in block, s
        assert re.search(r"- /tmp:rw,noexec,nosuid", block), s
        mounts = re.findall(r"^\s+- (\S+:/etc/lattice-sidecar/\S+)$", block, re.M)
        assert any(m.endswith("/etc/lattice-sidecar/sidecar.toml:ro") for m in mounts), (s, mounts)
        assert any(m.endswith("/etc/lattice-sidecar/pki:ro") for m in mounts), (s, mounts)
        assert all(m.endswith(":ro") for m in mounts), (s, mounts)
        assert "9901" not in block, "admin is never published"


def test_outbound_plain_side_is_published_on_loopback_only():
    for name in ("outbound.yml", "pair.yml"):
        yml = (PKG / "compose" / name).read_text()
        for port in re.findall(r'^\s+- "([^"]*18080[^"]*)"$', yml, re.M):
            assert port.startswith("127.0.0.1:"), (name, port)


@pytest.mark.parametrize("name", ["inbound.toml", "outbound.toml"])
def test_example_configs(name):
    cfg = tomllib.loads((PKG / "examples" / name).read_text())
    assert cfg["config_version"] == 1
    assert cfg["admin"]["listen"].startswith("127.0.0.1:")
    for lst in cfg["listener"]:
        assert lst["crypto_profile"] == "cnsa2" and lst["classical_fallback"] is False
        for k in ("cert", "key", "allowed_peers"):
            assert lst[k].startswith("/etc/lattice-sidecar/pki/")
        assert all(t.startswith("/etc/lattice-sidecar/pki/") for t in lst["trust"])


# --- systemd (I-7)

def test_unit_contract():
    u = _code(UNIT)
    assert "LoadCredential=pki:/etc/lattice-sidecar/pki/%i" in u
    assert "-v %d:/run/credentials:ro -e CREDENTIALS_DIRECTORY=/run/credentials" in u
    assert "/etc/lattice-sidecar/%i.toml:/etc/lattice-sidecar/sidecar.toml:ro" in u
    # the pre-flight --check is the first step of ExecStart= (review finding 2, ICR-3-S6),
    # not an ExecStartPre=, so its exit 2/3/64 is the main process's status
    assert not [l for l in _directives(UNIT, "ExecStartPre") if "--check" in l]
    assert "--check || exit $$?" in _directives(UNIT, "ExecStart")[0]
    assert "ExecReload=/usr/bin/env ${SIDECAR_RUNTIME} kill --signal HUP %p-%i" in u
    assert "Restart=on-failure" in u
    assert re.search(r"^RestartPreventExitStatus=2 3 64$", u, re.M)
    for flag in ("--read-only", "--tmpfs /tmp:", "--user 10001:10001", "--cap-drop ALL",
                 "--security-opt no-new-privileges", "--pull=never"):
        assert flag in u, flag
    assert "EnvironmentFile=/etc/lattice-sidecar/%i.env" in u


@pytest.mark.parametrize("directive", ["NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes",
                                       "PrivateTmp=yes", "CapabilityBoundingSet=\n", "PrivateDevices=yes",
                                       "RestrictAddressFamilies=AF_UNIX", "SystemCallFilter=@system-service"])
def test_unit_hardening(directive):
    assert re.search(rf"^{re.escape(directive)}", _code(UNIT) + "\n", re.M), directive


def test_unit_renders_under_the_constant_name(tmp_path):
    r = subprocess.run(["sh", str(PKG / "systemd" / "render-unit.sh"), str(tmp_path)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    out = tmp_path / product.SYSTEMD_UNIT
    assert r.stdout.strip() == str(out)
    text = out.read_text()
    assert "{{" not in text
    assert f"Description={product.PRODUCT_NAME} PQC TLS sidecar (%i)" in text


# review finding 4 (Low): the unit comment tells the operator to write
# ${CREDENTIALS_DIRECTORY}/pki_<file>. That must work in every path field on the
# data plane in this tree (v0 _typed() expands trust and allowed_peers too, which
# ICR-2-S6 item 1 had wrong), and the systemd proof must use that form, not a
# fixed-path workaround.
PROOF_SYSTEMD = (PKG / "proofs" / "systemd-proof.sh").read_text()


def test_credentials_directory_expands_in_every_path_field(tmp_path, pki, monkeypatch):
    from lattice_sidecar import config
    cred = tmp_path / "cred"
    cred.mkdir()
    for f in ("server-mldsa87.crt", "server-mldsa87.key", "root-mldsa87.crt"):
        (cred / f"pki_{f}").write_bytes((pki / f).read_bytes())
    (cred / "pki_pins.txt").write_text("0" * 96 + "\n")
    cfg = tmp_path / "c.toml"
    cfg.write_text("""[[listener]]
name = "a"
mode = "inbound"
listen = "127.0.0.1:18443"
upstream = "127.0.0.1:18080"
cert = "${CREDENTIALS_DIRECTORY}/pki_server-mldsa87.crt"
key = "${CREDENTIALS_DIRECTORY}/pki_server-mldsa87.key"
trust = ["${CREDENTIALS_DIRECTORY}/pki_root-mldsa87.crt"]
allowed_peers = "${CREDENTIALS_DIRECTORY}/pki_pins.txt"
""")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(cred))      # v0 expands from os.environ
    (lst,) = config.load(str(cfg), {"CREDENTIALS_DIRECTORY": str(cred)}).listeners
    assert lst.cert == str(cred / "pki_server-mldsa87.crt") and lst.key == str(cred / "pki_server-mldsa87.key")
    assert list(lst.trust) == [str(cred / "pki_root-mldsa87.crt")]
    assert lst.allowed_peers == frozenset({"0" * 96})


def test_systemd_proof_uses_the_documented_credential_form():
    assert '${CREDENTIALS_DIRECTORY}/pki_' in UNIT                 # what the unit tells the operator
    assert "/run/credentials/pki_" not in PROOF_SYSTEMD, "the proof must not work around the documented form"
    assert re.search(r'"/etc/lattice-sidecar/pki/#"\$\{CREDENTIALS_DIRECTORY\}/pki_#g', PROOF_SYSTEMD)


# --- systemd ExecStart= run for real (review findings 2 and 5), with a fake runtime.
# systemd's own processing of the command line is emulated (systemd.syntax(7),
# systemd.service(5) "Command lines"): backslash-newline joined with a space,
# specifiers, word splitting with quotes, then $$ -> $ and ${VAR} from the
# unit environment. The live unit ran in the clean host (results/s6/fix/).

def _directives(text: str, key: str) -> list[str]:
    joined = re.sub(r"\\\n", " ", text)
    return [l.split("=", 1)[1] for l in joined.splitlines() if l.startswith(key + "=")]


def _systemd_argv(cmd: str, env: dict, spec: dict) -> list[str]:
    import shlex
    cmd = re.sub(r"%(.)", lambda m: "%" if m.group(1) == "%" else spec[m.group(1)], cmd)
    words = shlex.split(cmd)
    out = []
    for w in words:
        if re.fullmatch(r"\$[A-Za-z_]\w*", w):           # $VAR alone: split on whitespace
            out += env.get(w[1:], "").split()
            continue
        w = re.sub(r"\$\$|\$\{(\w+)\}", lambda m: "$" if m.group(0) == "$$" else env.get(m.group(1), ""), w)
        out.append(w)
    return out


FAKE_RUNTIME = """#!/bin/sh
printf '%s\\n' "$*" >> "$FAKE_LOG"
case " $* " in *" --check "*) exit "$FAKE_CHECK_RC" ;; esac
exit "$FAKE_RUN_RC"
"""


def _exec_start(tmp_path: Path, check_rc: int, run_rc: int = 0, run_args: str = "") -> tuple[int, list[str], str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    (bin_dir / "fakert").write_text(FAKE_RUNTIME)
    (bin_dir / "fakert").chmod(0o755)
    log = tmp_path / "calls.log"
    log.write_text("")
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "SIDECAR_RUNTIME": "fakert", "SIDECAR_NETWORK": "host",
           "SIDECAR_RUN_ARGS": run_args, "SIDECAR_IMAGE": "img@sha256:" + "a" * 64,
           "FAKE_LOG": str(log), "FAKE_CHECK_RC": str(check_rc), "FAKE_RUN_RC": str(run_rc)}
    (start,) = _directives(UNIT, "ExecStart")
    argv = _systemd_argv(start, env, {"p": "boxcar", "i": "edge", "d": "/run/credentials/boxcar@edge.service",
                                      "t": "/run"})
    r = subprocess.run(argv, env=env, cwd=tmp_path, capture_output=True, text=True, timeout=10)
    return r.returncode, log.read_text().splitlines(), r.stderr


@pytest.mark.parametrize("check_rc", [2, 3, 64, 1])
def test_exec_start_preflight_failure_is_the_main_exit_and_nothing_starts(tmp_path, check_rc):
    rc, calls, _ = _exec_start(tmp_path, check_rc)
    assert rc == check_rc            # RestartPreventExitStatus=2 3 64 now sees it
    assert len(calls) == 1 and calls[0].endswith(" --check") and "--network none" in calls[0]


def test_exec_start_runs_check_then_the_sidecar(tmp_path):
    rc, calls, _ = _exec_start(tmp_path, 0, run_rc=1)
    assert rc == 1                   # the sidecar's own exit code (exec), restarted on-failure
    assert len(calls) == 2 and calls[0].endswith(" --check")
    assert "--name boxcar-edge" in calls[1] and calls[1].endswith(" img@sha256:" + "a" * 64)
    assert "--network host" in calls[1] and "--check" not in calls[1]


def test_run_args_are_words_not_shell(tmp_path):
    (tmp_path / "x").write_text("")        # a glob would match it
    rc, calls, _ = _exec_start(tmp_path, 0, run_args="--cap-add NET_BIND_SERVICE --userns=keep-id *")
    assert rc == 64, "a glob character is refused"
    rc, calls, _ = _exec_start(tmp_path, 0, run_args="--cap-add NET_BIND_SERVICE --userns=keep-id")
    assert rc == 0 and " --cap-add NET_BIND_SERVICE --userns=keep-id img@" in calls[1]


@pytest.mark.parametrize("bad", ["$(touch pwned)", "`touch pwned`", "a;touch pwned", "a|b", "a&b", "a>pwned",
                                 "--label 'x y'", '--label "x"', "a\\b", "${HOME}", "a\nb"])
def test_run_args_shell_syntax_is_a_usage_error(tmp_path, bad):
    rc, calls, err = _exec_start(tmp_path, 0, run_args=bad)
    assert rc == 64 and calls == []      # nothing ran, not even the pre-flight; 64 is not restarted
    assert not (tmp_path / "pwned").exists()
    assert bad not in err                # the value is not echoed


# --- scripts

@pytest.mark.parametrize("script", sorted(str(p.relative_to(PKG)) for p in PKG.rglob("*.sh")))
def test_shell_scripts_parse(script):
    p = PKG / script
    shell = "sh"   # the bash script (build-release.sh) uses nothing sh -n rejects; bash checks it where present
    if p.read_text().startswith("#!/usr/bin/env bash") and not subprocess.run(
            ["sh", "-c", "command -v bash"], capture_output=True).returncode:
        shell = "bash"
    r = subprocess.run([shell, "-n", str(p)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_release_scripts_never_hold_a_key_path():
    for f in ("sign.sh", "verify.sh", "build-release.sh"):
        t = (PKG / "release" / f).read_text()
        assert not re.search(r"--(mldsa|slhdsa)-key\s+/", t), f"{f} must take key paths from the operator"


def test_build_release_has_no_and_list_that_set_e_kills():
    """`[ x ] && cmd` as the last command of a group or loop body returns 1 when the test is
    false; under `set -euo pipefail` that silently ended a clean (non --allow-dirty) build."""
    t = (PKG / "release" / "build-release.sh").read_text()
    assert '[ "$DIRTY" = true ] && git ls-files' not in t
    assert not re.search(r"^\s*\[ -f \"\$f\" \] && ", t, re.M)
