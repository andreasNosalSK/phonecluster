#!/usr/bin/env python3
# pc-requires: apt=lammps
"""Compact Lennard-Jones FCC Crystal Thermal Expansion Sweep using LAMMPS (`pc map` ready).

Runs a short NPT Lennard-Jones FCC lattice equilibration at target reduced temperature T*
using `lmp` / `lmp_serial`, extracts equilibrium lattice volume & potential energy as JSON.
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


def run_lammps_sweep(temp_star: float, steps: int = 500) -> dict[str, object]:
    lmp_bin = shutil.which("lmp") or shutil.which("lmp_serial") or shutil.which("lammps")
    if not lmp_bin:
        raise RuntimeError("LAMMPS not installed (deploy `materials-lammps-mpi` toolchain on Tier 2 Debian)")
    t_s = max(0.05, min(5.0, float(temp_star)))
    n_steps = max(50, min(50000, int(steps)))

    deck = f"""# PhoneCluster LJ FCC Thermal Expansion Sweep
units lj
atom_style atomic
lattice fcc 0.8442
region box block 0 4 0 4 0 4
create_box 1 box
create_atoms 1 box
mass 1 1.0
velocity all create {t_s:.4f} 424242 loop geom
pair_style lj/cut 2.5
pair_coeff 1 1 1.0 1.0 2.5
neighbor 0.3 bin
fix 1 all npt temp {t_s:.4f} {t_s:.4f} 0.5 iso 0.0 0.0 2.0
thermo 100
thermo_style custom step temp pe vol density
run {n_steps}
"""
    with tempfile.TemporaryDirectory() as td:
        in_p = Path(td) / "in.lj"
        in_p.write_text(deck, encoding="utf-8")
        proc = subprocess.run([lmp_bin, "-in", str(in_p)], cwd=td, capture_output=True, text=True, timeout=180)
        lines = proc.stdout.splitlines()
        last_thermo = None
        for ln in lines:
            m = re.match(r"^\s*(\d+)\s+([0-9.eE+-]+)\s+([0-9.eE+-]+)\s+([0-9.eE+-]+)\s+([0-9.eE+-]+)\s*$", ln)
            if m:
                last_thermo = {
                    "step": int(m.group(1)),
                    "temp": float(m.group(2)),
                    "pe": float(m.group(3)),
                    "vol": float(m.group(4)),
                    "density": float(m.group(5)),
                }
        return {
            "ok": proc.returncode == 0 and last_thermo is not None,
            "node_id": os.environ.get("PHONECLUSTER_NODE_ID", "local"),
            "target_temp_star": t_s,
            "steps": n_steps,
            "final_thermo": last_thermo,
        }


def main() -> None:
    p = argparse.ArgumentParser(description="LAMMPS LJ FCC thermal expansion sweep")
    p.add_argument("--temp", type=float, default=0.5, help="Target reduced temperature T*")
    p.add_argument("--steps", type=int, default=500, help="MD timesteps")
    args = p.parse_args()
    print(json.dumps(run_lammps_sweep(args.temp, args.steps), indent=2))


if __name__ == "__main__":
    main()
