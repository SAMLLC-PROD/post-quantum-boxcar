"""S5: exit codes and signals (ICD I-6) against real processes.

0 clean stop / --check OK / --version / --help; 1 fatal after start;
2 config error; 3 environment unsupported; 64 usage error.
SIGTERM/SIGINT: stop accepting, up to 10 s for live links, exit 0. SIGHUP: reload.
"""
from __future__ import annotations

import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from fixtures import secrets as planted
from fixtures.sidecar import clean_env, run_cli
from test_lifecycle_common import _addr, _start, config, env, inbound, pki, request  # noqa: F401

SIDECAR_DIR = Path(__file__).resolve().parents[1]


def _main(args, pre="", timeout=30):
    code = f"import sys, ssl\n{pre}\nfrom lattice_sidecar.__main__ import main\nsys.exit(main({args!r}))"
    return subprocess.run([sys.executable, "-c", code], cwd=SIDECAR_DIR, env=clean_env(), capture_output=True,
                          text=True, timeout=timeout)


# ------------------------------------------------------------------ codes

@pytest.mark.parametrize("args", [["--no-such-flag"], ["positional"], ["--config"], ["--check", "extra"],
                                  ["--version=3"], ["-x"]])
def test_usage_error_exits_64_and_echoes_nothing(args):
    rc, out = run_cli(args, clean_env())
    assert rc == 64, (args, rc, out)
    assert "error: unrecognized or invalid arguments (not shown)" in out and "usage:" in out
    for a in args:
        if a not in ("--config", "--check", "--version=3"):
            assert a not in out, (a, out)
    assert "Traceback" not in out


def test_usage_error_planted_secret():
    rng = __import__("random").Random(planted.seed() ^ 0x64)
    for _, S in planted.secrets_for_run(rng):
        scan = planted.Scanner(S)
        for args in ([f"--{S}"], [S], [f"--config={S}", f"--x={S}"], ["--check", S], [f"-{S}"]):
            rc, out = run_cli(args, clean_env())
            assert rc == 64 and not scan.hits(out), (args[0][:16], out)


@pytest.mark.parametrize("args", [["--help"], ["--version"]])
def test_help_and_version_exit_0(args):
    rc, out = run_cli(args, clean_env())
    assert rc == 0, out
    if args == ["--help"]:
        assert "exit codes: 0 ok, 1 runtime error, 2 config error, 3 environment unsupported, 64 usage error" in out


def test_check_ok_0_config_error_2(env):
    d = env.d
    good, bad = d / "good.toml", d / "bad.toml"
    good.write_text(config(d, inbound(d, env.pki)))
    bad.write_text(config(d, inbound(d, env.pki, cert=f"{d}/nope.crt")))
    assert run_cli(["--check", "--config", str(good)], clean_env())[0] == 0
    assert run_cli(["--check", "--config", str(bad)], clean_env())[0] == 2
    assert run_cli(["--config", str(bad)], clean_env())[0] == 2


def test_openssl_below_floor_exits_3(env):
    """The floor itself is S1's (3.5.10, I-2 rule 5); v0's check is 3.5. The
    exit code is S5's: below the floor -> 3, for --check and startup."""
    d = env.d
    cfg = d / "c.toml"
    cfg.write_text(config(d, inbound(d, env.pki)))
    for args in (["--check", "--config", str(cfg)], ["--config", str(cfg)]):
        r = _main(args, pre="ssl.OPENSSL_VERSION_INFO = (3, 4, 0, 0, 0)")
        assert r.returncode == 3, r.stdout + r.stderr
        assert '"event":"config_error"' in r.stdout and "Traceback" not in r.stdout + r.stderr


def test_kem_mode_refusal_exits_3(env):
    """LATTICE_KEM_MODE=768 on a node: the environment cannot run the profile."""
    d = env.d
    cfg = d / "c.toml"
    cfg.write_text(config(d, inbound(d, env.pki)))
    r = subprocess.run([sys.executable, "-m", "lattice_sidecar", "--check", "--config", str(cfg)], cwd=SIDECAR_DIR,
                       env=clean_env({"LATTICE_KEM_MODE": "768"}), capture_output=True, text=True, timeout=30)
    assert r.returncode == 3, r.stdout + r.stderr


def test_listener_bind_failure_exits_1(env):
    d = env.d
    cfg = d / "c.toml"
    cfg.write_text(config(d, inbound(d, env.pki, listen=f"unix:{d}/no-such-dir/in.sock"), admin=None))
    r = subprocess.run([sys.executable, "-m", "lattice_sidecar", "--config", str(cfg)], cwd=SIDECAR_DIR,
                       env=clean_env(), capture_output=True, text=True, timeout=30)
    assert r.returncode == 1 and '"event":"fatal"' in r.stdout, r.stdout + r.stderr


# ---------------------------------------------------------------- signals

@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_stop_without_live_links_is_quick_and_0(env, sig):
    sc = _start(env, inbound(env.d, env.pki))
    assert request(_addr(env), env.pki)["relayed"]
    t0 = time.time()
    sc.proc.send_signal(sig)
    assert sc.proc.wait(8) == 0
    assert time.time() - t0 < 3
    assert sc.events("stopping")


def test_sigterm_grace_10s_then_shutdown_closes_live_link(env):
    sc = _start(env, inbound(env.d, env.pki, upstream="ctr.sock"))
    link = env.link(_addr(env))
    assert link.rising()
    t0 = time.time()
    sc.proc.send_signal(signal.SIGTERM)
    time.sleep(0.5)
    s = socket.socket(socket.AF_UNIX)
    with pytest.raises(OSError):  # no longer accepting
        s.settimeout(2)
        s.connect(str(env.d / "in.sock"))
        s.sendall(b"\x16\x03\x01\x00\x01x")
        if not s.recv(10):
            raise ConnectionResetError
    s.close()
    assert link.rising(), "a live link must keep running during the grace period"
    rc = sc.proc.wait(20)
    took = time.time() - t0
    assert rc == 0 and 9.5 <= took <= 14, (rc, took)
    assert link.closed.wait(3)
    ev = sc.wait_event("conn_closed", listener=0)
    assert ev["closed_by"] == "shutdown", ev


def test_sigterm_link_ending_inside_grace_exits_early(env):
    sc = _start(env, inbound(env.d, env.pki, upstream="ctr.sock"))
    link = env.link(_addr(env))
    assert link.rising()
    t0 = time.time()
    sc.proc.send_signal(signal.SIGTERM)
    time.sleep(1.5)
    link.close()
    rc = sc.proc.wait(15)
    assert rc == 0 and time.time() - t0 < 6
    assert sc.wait_event("conn_closed", listener=0)["closed_by"] == "peer"


def test_sighup_reloads_and_does_not_stop(env):
    sc = _start(env, inbound(env.d, env.pki))
    sc.sighup()
    sc.wait_event("reload_ok", generation=2, trigger="sighup")
    assert sc.proc.poll() is None
    assert request(_addr(env), env.pki)["relayed"]
