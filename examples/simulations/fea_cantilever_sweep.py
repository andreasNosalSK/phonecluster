#!/usr/bin/env python3
# pc-requires: apt=calculix-ccx
"""Parameterized Cantilever Beam FEA Sweep using CalculiX CCX (`pc map` ready).

Generates a compact hex-element cantilever deck (thickness, tip load, Young's modulus),
runs `ccx`, extracts max tip deflection & analytical Euler-Bernoulli reference, and outputs JSON.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


def run_cantilever_fea(length_mm: float, width_mm: float, thick_mm: float, load_n: float, modulus_mpa: float) -> dict[str, object]:
    if not shutil.which("ccx"):
        raise RuntimeError("ccx (CalculiX) not installed (deploy `fea-calculix-solver` toolchain on Tier 2 Debian)")
    # Analytical Euler-Bernoulli tip deflection & root bending stress
    inertia = (width_mm * (thick_mm ** 3)) / 12.0
    delta_theory = (load_n * (length_mm ** 3)) / (3.0 * modulus_mpa * inertia)
    sigma_theory = (load_n * length_mm * (thick_mm / 2.0)) / inertia

    deck = f"""*HEADING
PhoneCluster Cantilever Beam Sweep
*NODE
1, 0.0, 0.0, 0.0
2, {length_mm}, 0.0, 0.0
3, {length_mm}, {width_mm}, 0.0
4, 0.0, {width_mm}, 0.0
5, 0.0, 0.0, {thick_mm}
6, {length_mm}, 0.0, {thick_mm}
7, {length_mm}, {width_mm}, {thick_mm}
8, 0.0, {width_mm}, {thick_mm}
*ELEMENT, TYPE=C3D8, ELSET=EALL
1, 1, 2, 3, 4, 5, 6, 7, 8
*NSET, NSET=FIX
1, 4, 5, 8
*NSET, NSET=TIP
2, 3, 6, 7
*MATERIAL, NAME=MAT1
*ELASTIC
{modulus_mpa}, 0.3
*SOLID SECTION, ELSET=EALL, MATERIAL=MAT1
*BOUNDARY
FIX, 1, 3
*STEP
*STATIC
*CLOAD
2, 3, {-load_n / 4.0:.6f}
3, 3, {-load_n / 4.0:.6f}
6, 3, {-load_n / 4.0:.6f}
7, 3, {-load_n / 4.0:.6f}
*NODE PRINT, NSET=TIP
U
*EL PRINT, ELSET=EALL
S
*END STEP
"""
    with tempfile.TemporaryDirectory() as td:
        inp = Path(td) / "beam.inp"
        inp.write_text(deck, encoding="utf-8")
        proc = subprocess.run(["ccx", "-i", "beam"], cwd=td, capture_output=True, text=True, timeout=120)
        dat_p = Path(td) / "beam.dat"
        max_uz = None
        if dat_p.is_file():
            txt = dat_p.read_text(encoding="utf-8", errors="replace")
            uz_vals = [abs(float(m.group(3))) for m in re.finditer(r"^\s*\d+\s+([0-9.eE+-]+)\s+([0-9.eE+-]+)\s+([0-9.eE+-]+)", txt, re.M)]
            if uz_vals:
                max_uz = round(max(uz_vals), 6)
        return {
            "ok": proc.returncode == 0 and max_uz is not None,
            "node_id": os.environ.get("PHONECLUSTER_NODE_ID", "local"),
            "params": {
                "length_mm": length_mm,
                "width_mm": width_mm,
                "thick_mm": thick_mm,
                "load_n": load_n,
                "modulus_mpa": modulus_mpa,
            },
            "fea_max_deflection_mm": max_uz,
            "euler_bernoulli_deflection_mm": round(delta_theory, 6),
            "euler_bernoulli_max_stress_mpa": round(sigma_theory, 4),
        }


def main() -> None:
    p = argparse.ArgumentParser(description="CalculiX cantilever beam FEA sweep")
    p.add_argument("--length-mm", type=float, default=100.0)
    p.add_argument("--width-mm", type=float, default=10.0)
    p.add_argument("--thick-mm", type=float, default=5.0)
    p.add_argument("--load-n", type=float, default=50.0)
    p.add_argument("--modulus-mpa", type=float, default=210000.0, help="Young's modulus (MPa; steel ~210000)")
    args = p.parse_args()
    print(json.dumps(run_cantilever_fea(args.length_mm, args.width_mm, args.thick_mm, args.load_n, args.modulus_mpa), indent=2))


if __name__ == "__main__":
    main()
