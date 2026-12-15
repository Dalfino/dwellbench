"""pytest bootstrap: the repo root is importable (engine, scorer, adapters).

With this file at the root, any test file runs on its own
(`pytest tests/test_timing.py`) without a per-file sys.path hack.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
