"""Pytest configuration for VulnIntel agent tests."""

from __future__ import annotations

import sys
from pathlib import Path


AGENT_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
ARCP_SRC = REPO_ROOT / "services" / "ARCP" / "src"

for path in (AGENT_ROOT, ARCP_SRC):
    path_str = str(path)
    if path.exists() and path_str not in sys.path:
        sys.path.insert(0, path_str)
