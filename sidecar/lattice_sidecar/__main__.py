"""Sidecar entrypoint: python -m lattice_sidecar [--config FILE] [--check]

Exit codes (ICD I-6): 0 clean stop / --check OK / --version / --help;
1 fatal runtime error after start; 2 config error; 3 environment unsupported;
64 usage error. SIGTERM/SIGINT: stop accepting, give live connections up to
10 s, exit 0. SIGHUP: reload (ICD I-9).
"""
from __future__ import annotations

import argparse
import asyncio
import signal
import ssl
import sys

from . import __version__
from . import product
from . import profile as prof
from .admin import Admin
from .config import ConfigError, load
from .errors import safe_reason
from .logs import install_json_logging, log
from .proxy import SHUTDOWN_GRACE, ListenerRuntime
from .reload import Reloader, build_generation


class _UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    """argparse prints the offending argument in its error ("unrecognized
    arguments: <arg>"), and a command-line argument is operator input (ICD
    I-4). Usage errors print the usage line and a fixed text, and exit 64."""

    def error(self, message):  # noqa: ARG002 - the message may quote the argument
        raise _UsageError


def _parser() -> argparse.ArgumentParser:
    ap = _Parser(prog=product.CLI_PROG, description=__doc__.split("\n", 1)[0],
                 formatter_class=argparse.RawDescriptionHelpFormatter, add_help=False,
                 epilog="exit codes: 0 ok, 1 runtime error, 2 config error, 3 environment unsupported, "
                        "64 usage error")
    # A plain flag, not argparse's help action: that one prints and exits mid-parse,
    # so `-hXYZ` would exit 0 instead of being a usage error.
    ap.add_argument("-h", "--help", action="store_true", help="show this help message and exit")
    ap.add_argument("--config", help="TOML config (default: $LATTICE_SIDECAR_CONFIG)")
    ap.add_argument("--check", action="store_true", help="validate config + load certs, then exit")
    ap.add_argument("--version", action="store_true")
    return ap


def initial_state(cfg, generation: int = 1) -> dict:
    """What /about serves: allow-listed listener summaries + counters (I-5)."""
    return {"ready": False, "generation": generation, "last_reload": "none",
            "listeners": [l.summary() for l in cfg.listeners],
            "stats": [None] * len(cfg.listeners), "cert_days_left": []}


def _profiles(gen) -> list[str]:
    return list(dict.fromkeys(lg.crypto_profile for lg in gen.listeners))


async def run(gen, config_path: str | None) -> None:
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    state = initial_state(gen.cfg, gen.number)
    runtimes: list[ListenerRuntime] = []
    reloader = Reloader(config_path, gen, state, on_swap=lambda old, new: [rt.on_swap() for rt in runtimes])
    runtimes += [ListenerRuntime(i, reloader, state["stats"]) for i in range(len(gen.listeners))]
    tasks: set[asyncio.Task] = set()

    def spawn(coro) -> None:
        t = loop.create_task(coro)
        tasks.add(t)
        t.add_done_callback(tasks.discard)

    def on_hup() -> None:
        if not stop.is_set() and reloader.on_sighup():
            spawn(reloader.reload("sighup"))

    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    loop.add_signal_handler(signal.SIGHUP, on_hup)
    admin = Admin(gen.cfg.admin, state) if gen.cfg.admin else None
    if admin:
        await admin.start()  # FC11: a bind failure raises -> exit 1
        log("admin_started", **gen.cfg.admin.public())
    for rt in runtimes:
        await rt.start()
    reloader.expiry.check(gen, state)
    state["ready"] = True
    log("ready", listeners=len(runtimes), generation=gen.number)
    background = [loop.create_task(reloader.watch()), loop.create_task(reloader.expiry_loop())]
    background += [loop.create_task(rt.sweeper()) for rt in runtimes]
    await stop.wait()
    state["ready"] = False
    log("stopping")
    for rt in runtimes:
        rt.stop_accepting()
    deadline = loop.time() + SHUTDOWN_GRACE
    await asyncio.gather(*(rt.drain(deadline) for rt in runtimes))
    for t in background + list(tasks):
        t.cancel()
    await asyncio.gather(*background, *tasks, return_exceptions=True)
    if admin:
        await admin.stop()


def main(argv=None) -> int:
    ap = _parser()
    try:
        a = ap.parse_args(argv)
    except _UsageError:
        sys.stderr.write(ap.format_usage() + f"{product.CLI_PROG}: error: unrecognized or invalid arguments "
                         "(not shown); see --help\n")
        return 64
    if a.help:
        ap.print_help()
        return 0
    install_json_logging()
    if a.version:
        print(f"{product.CLI_PROG} {__version__} ({prof.lcrypto.KEM_1024}, ML-DSA-87; {prof.ssl.OPENSSL_VERSION})")
        return 0
    if not a.check:
        # A SIGHUP before the loop installs its handler must not kill the process.
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        prof.check_openssl()  # OpenSSL / Python floor (S1 owns the floor)
        prof.kem()
        cfg = load(a.config)
        gen = build_generation(cfg, 1)  # the --check path: every listener's context, all or nothing (FC4)
    except ConfigError as e:
        log("config_error", level="error", error=safe_reason(e))
        return 2
    except (prof.ProfileError, ssl.SSLError) as e:
        # FC5 / I-6: the running OpenSSL or Python cannot do what the profile
        # asks (floor, missing group / sigalg / cipher). Never silently dropped.
        log("config_error", level="error", error=safe_reason(e))
        return 3
    except Exception as e:  # noqa: BLE001 - every error is printed via safe_reason, never str(e)
        log("config_error", level="error", error=safe_reason(e))
        return 2
    if a.check:
        log("config_ok", listeners=[lg.lst.summary() for lg in gen.listeners])
        return 0
    log("starting", version=__version__, openssl=prof.ssl.OPENSSL_VERSION, profiles=_profiles(gen),
        warnings=cfg.warnings())
    try:
        asyncio.run(run(gen, a.config))
    except Exception as e:  # noqa: BLE001 - no traceback on stderr: it would print values
        log("fatal", level="error", error=safe_reason(e))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
