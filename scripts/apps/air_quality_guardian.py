#!/usr/bin/env python3
"""Compatibility entry point forwarding to `air_quality_hub.py` (`:8182` HTTP + `:8183` TCP)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

_HUB_PATH = Path(__file__).resolve().parent / "air_quality_hub.py"
_SPEC = importlib.util.spec_from_file_location("_phonecluster_air_quality_hub", str(_HUB_PATH))
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)

# Re-export public symbols for backward compatibility
for _name in dir(_MOD):
    if not _name.startswith("_"):
        globals()[_name] = getattr(_MOD, _name)

if __name__ == "__main__":
    _MOD.main()
