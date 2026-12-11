"""S2 interop harness tests (host side, stdlib + pytest; no docker, no network).

  python3 -m pytest -q sidecar/interop/tests
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent  # sidecar/interop
sys.path.insert(0, str(HERE))
