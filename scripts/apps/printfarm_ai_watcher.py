#!/usr/bin/env python3
"""Compatibility entry point forwarding to `printfarm_fleet_ai.py` (`:8180`)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

_FLEET_PATH = Path(__file__).resolve().parent / "printfarm_fleet_ai.py"
_SPEC = importlib.util.spec_from_file_location("_phonecluster_printfarm_fleet_ai", str(_FLEET_PATH))
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)

for _name in dir(_MOD):
    if not _name.startswith("_"):
        globals()[_name] = getattr(_MOD, _name)

if __name__ == "__main__":
    _MOD.main()
