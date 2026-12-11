"""Architecture vocabulary and emulation detection for the S4 environment record. Stdlib only.

Packet Do 5: no QEMU number is ever published; an ARM64 column is native hardware or NOT MEASURED.
A run is native only when the host CPU architecture equals the architecture of every image that runs
a measured process (test/bench image and sidecar image), and the container's own `uname -m` agrees.
Any mismatch means a user-mode emulator (binfmt/QEMU) ran it: emulated = True. Anything unknown
(an image whose architecture could not be read) is not proof of native: emulated = None, which
report.py treats like True (no number published).
"""
from __future__ import annotations

ARCH = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64", "armv8": "arm64"}


def norm_arch(a: str | None) -> str | None:
    """One vocabulary for I-13 `arch` (docker's): amd64, arm64. Unknown names pass through lower-cased."""
    if not a:
        return None
    return ARCH.get(a.strip().lower(), a.strip().lower())


def emulated(host_machine: str, measured_archs: list) -> bool | None:
    """host_machine: platform.machine() on the host; measured_archs: image Architecture fields and
    `uname -m` seen inside the containers that run measured processes."""
    host = norm_arch(host_machine)
    archs = [norm_arch(a) for a in measured_archs]
    if not host or not archs or any(a is None for a in archs):
        return None
    return any(a != host for a in archs)
