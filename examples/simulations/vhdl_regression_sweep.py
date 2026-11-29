#!/usr/bin/env python3
# pc-requires: apt=ghdl
"""Parameterized VHDL Adder/Counter Regression Sweep using GHDL (`pc map` ready).

Generates a parameterized N-bit VHDL saturating/wrapping counter & testbench, compiles
with `ghdl -a` / `ghdl -e` / `ghdl -r`, and prints pass/fail + simulated cycle count as JSON.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def generate_vhdl_counter_tb(width: int, cycles: int) -> str:
    """Generate a width-safe (4..64 bit) VHDL testbench avoiding 32-bit `integer` overflow."""
    w = max(4, min(64, int(width)))
    n_cyc = max(4, min(10000, int(cycles)))
    return f"""
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity counter_tb is
end entity;

architecture sim of counter_tb is
  signal cnt : unsigned({w - 1} downto 0) := (others => '0');
begin
  process
    variable expected : unsigned({w - 1} downto 0) := (others => '0');
  begin
    for i in 1 to {n_cyc} loop
      cnt <= cnt + 1;
      wait for 10 ns;
      expected := expected + 1;
      assert cnt = expected
        report "Mismatch at cycle " & integer'image(i) severity failure;
    end loop;
    report "VHDL_PASS cycles=" & integer'image({n_cyc});
    wait;
  end process;
end architecture;
"""


def run_vhdl_regression(width: int, cycles: int) -> dict[str, object]:
    if not shutil.which("ghdl"):
        raise RuntimeError("ghdl not installed (deploy `vhdl-fpga-lab` toolchain or run on Tier 2 Debian)")
    w = max(4, min(64, int(width)))
    n_cyc = max(4, min(10000, int(cycles)))
    vhdl_src = generate_vhdl_counter_tb(w, n_cyc)
    with tempfile.TemporaryDirectory() as td:
        src_p = Path(td) / "counter_tb.vhd"
        src_p.write_text(vhdl_src, encoding="utf-8")
        for cmd in (["ghdl", "-a", str(src_p)], ["ghdl", "-e", "counter_tb"]):
            r = subprocess.run(cmd, cwd=td, capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                return {"ok": False, "width": w, "cycles": n_cyc, "error": (r.stderr or r.stdout).strip()[:400]}
        run_r = subprocess.run(["ghdl", "-r", "counter_tb"], cwd=td, capture_output=True, text=True, timeout=60)
        combined = (run_r.stdout + "\n" + run_r.stderr).strip()
        passed = run_r.returncode == 0 and "VHDL_PASS" in combined
        return {
            "ok": passed,
            "node_id": os.environ.get("PHONECLUSTER_NODE_ID", "local"),
            "width_bits": w,
            "cycles_verified": n_cyc,
            "ghdl_output": combined[-300:],
        }


def main() -> None:
    p = argparse.ArgumentParser(description="Parameterized GHDL VHDL regression test")
    p.add_argument("--width", type=int, default=8, help="Counter bit width (4..64)")
    p.add_argument("--cycles", type=int, default=64, help="Clock cycles to verify")
    args = p.parse_args()
    print(json.dumps(run_vhdl_regression(args.width, args.cycles), indent=2))


if __name__ == "__main__":
    main()
