#!/usr/bin/env python3
# pc-requires: apt=ngspice
"""Analog RC Low-Pass Filter Monte Carlo Tolerance Sweep using ngspice (`pc map` ready).

Generates a randomized tolerance RC filter netlist, executes `ngspice -b`, and reports
actual cutoff frequency (-3 dB) and passband gain in JSON.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


def run_spice_trial(r_ohm: float, c_farad: float, tol_pct: float, seed: int) -> dict[str, object]:
    if not math.isfinite(r_ohm) or r_ohm <= 0.0:
        raise ValueError("r_ohm must be a finite positive number")
    if not math.isfinite(c_farad) or c_farad <= 0.0:
        raise ValueError("c_farad must be a finite positive number")
    if not math.isfinite(tol_pct) or not (0.0 <= tol_pct <= 99.0):
        raise ValueError("tol_pct must be between 0 and 99")
    if not shutil.which("ngspice"):
        raise RuntimeError("ngspice not installed (deploy `spice-circuit-lab` toolchain on Tier 2 Debian)")
    rng = random.Random(seed)
    r_val = r_ohm * (1.0 + rng.uniform(-tol_pct, tol_pct) / 100.0)
    c_val = c_farad * (1.0 + rng.uniform(-tol_pct, tol_pct) / 100.0)
    fc_theory = 1.0 / (2.0 * math.pi * r_val * c_val)

    netlist = f"""* PhoneCluster RC Monte Carlo Trial
V1 in 0 AC 1
R1 in out {r_val:.6g}
C1 out 0 {c_val:.6g}
.ac dec 50 1 1e6
.print ac vdb(out)
.meas ac fc_3db WHEN vdb(out)=-3.01
.meas ac gain_10hz FIND vdb(out) AT=10
.end
"""
    with tempfile.TemporaryDirectory() as td:
        cir = Path(td) / "rc_mc.cir"
        cir.write_text(netlist, encoding="utf-8")
        proc = subprocess.run(["ngspice", "-b", str(cir)], cwd=td, capture_output=True, text=True, timeout=60)
        out = proc.stdout + "\n" + proc.stderr
        m_fc = re.search(r"fc_3db\s*=\s*([0-9.eE+-]+)", out)
        m_gn = re.search(r"gain_10hz\s*=\s*([0-9.eE+-]+)", out)
        return {
            "ok": proc.returncode == 0 and m_fc is not None,
            "node_id": os.environ.get("PHONECLUSTER_NODE_ID", "local"),
            "seed": seed,
            "r_ohm": round(r_val, 3),
            "c_farad": c_val,
            "fc_theory_hz": round(fc_theory, 3),
            "fc_simulated_hz": round(float(m_fc.group(1)), 3) if m_fc else None,
            "gain_10hz_db": round(float(m_gn.group(1)), 4) if m_gn else None,
        }


def main() -> None:
    p = argparse.ArgumentParser(description="ngspice RC filter Monte Carlo tolerance sweep")
    p.add_argument("--r-ohm", type=float, default=1000.0, help="Nominal resistance (Ohms)")
    p.add_argument("--c-nf", type=float, default=100.0, help="Nominal capacitance (nF)")
    p.add_argument("--tol-pct", type=float, default=5.0, help="Component tolerance (+/- %)")
    p.add_argument("--seed", type=int, default=1, help="Monte Carlo trial seed")
    args = p.parse_args()
    print(json.dumps(run_spice_trial(args.r_ohm, args.c_nf * 1e-9, args.tol_pct, args.seed), indent=2))


if __name__ == "__main__":
    main()
