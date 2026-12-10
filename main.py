"""Thin root-level launcher for Krypher v2."""

from __future__ import annotations

import sys
from pathlib import Path

# Allow running `python main.py` directly without installing the package first
_SRC_DIR = Path(__file__).resolve().parent / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from krypher.cli import main

if __name__ == "__main__":
    sys.exit(main())
