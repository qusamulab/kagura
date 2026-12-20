#!/usr/bin/env python3
"""Run the shared Kagura CLI from a checkout or installed package."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "mcp" / "src"))
from kagura_mcp.cli import main

if __name__ == "__main__":
    sys.exit(main())
