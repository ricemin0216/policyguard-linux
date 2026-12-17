"""Locate bundled engine assets in source checkouts and frozen (PyInstaller) builds."""

import sys
from pathlib import Path


def engine_root() -> Path:
    """Engine package root; contains the assets/ directory (rules, cacert, third-party notices)."""
    if getattr(sys, "frozen", False):
        base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
        candidate = base / "policyguard_engine"
        return candidate if candidate.is_dir() else base
    return Path(__file__).resolve().parent


def engine_assets() -> Path:
    return engine_root() / "assets"


def rules_dir() -> Path:
    return engine_assets() / "rules"
