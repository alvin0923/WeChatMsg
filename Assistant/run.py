"""Convenience launcher so `python run.py` works without setting PYTHONPATH."""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wechat_msg.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
