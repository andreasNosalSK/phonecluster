#!/usr/bin/env python3
"""Monte Carlo Safety-Critical Reliability & Availability Sweep (Simplex vs 1oo2 vs 2oo3 TMR).

Zero external dependencies (pure Python stdlib). Designed for parallel `pc map` sweeps
in FRI UNIZA Safety-Critical Systems & Dependability courses.

Usage:
  python3 reliability_tmr_mc.py --lambda-rate 0.0005 --mu-rate 0.05 --hours 1000 --trials 5000
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random


def simulate_architectures(
    lambda_rate: float,
    mu_rate: float,
    mission_hours: float,
    trials: int,
    seed: int = 42,
) -> dict[str, object]:
    """Compare analytical & Monte Carlo mission reliability + steady-state availability."""
    rng = random.Random(seed)
    lam = float(lambda_rate)
    mu = float(mu_rate)
    t_h = float(mission_hours)
    if not math.isfinite(lam) or lam <= 0.0:
        raise ValueError("lambda_rate must be a finite positive number")
    if not math.isfinite(mu) or mu < 0.0:
        raise ValueError("mu_rate must be a finite non-negative number")
    if not math.isfinite(t_h) or t_h < 0.0:
        raise ValueError("mission_hours must be a finite non-negative number")
    n = max(100, min(500000, int(trials)))

    simplex_ok = 0
    one_oo2_ok = 0
    tmr_2oo3_ok = 0
    for _ in range(n):
        # Independent exponential channel lifetimes: T_i ~ Exp(lambda)
        t1 = rng.expovariate(lam)
        t2 = rng.expovariate(lam)
        t3 = rng.expovariate(lam)
        alive = (1 if t1 > t_h else 0) + (1 if t2 > t_h else 0) + (1 if t3 > t_h else 0)
        if t1 > t_h:
            simplex_ok += 1
        if (t1 > t_h) or (t2 > t_h):
            one_oo2_ok += 1
        if alive >= 2:
            tmr_2oo3_ok += 1

    r_single = math.exp(-lam * t_h)
    r_1oo2_exact = 1.0 - (1.0 - r_single) ** 2
    r_tmr_exact = 3.0 * (r_single ** 2) - 2.0 * (r_single ** 3)

    # Steady-state repairable availability (single channel A = mu / (lambda + mu))
    a_single = (mu / (lam + mu)) if (lam + mu) > 0 else 1.0
    a_1oo2 = 1.0 - (1.0 - a_single) ** 2
    a_tmr = 3.0 * (a_single ** 2) - 2.0 * (a_single ** 3)

    return {
        "node_id": os.environ.get("PHONECLUSTER_NODE_ID", "local"),
        "task_index": os.environ.get("PHONECLUSTER_TASK_INDEX", "0"),
        "params": {
            "lambda_per_hr": lam,
            "mu_per_hr": mu,
            "mission_hours": t_h,
            "trials": n,
            "seed": seed,
        },
        "monte_carlo_reliability": {
            "simplex": round(simplex_ok / n, 6),
            "1oo2": round(one_oo2_ok / n, 6),
            "2oo3_tmr": round(tmr_2oo3_ok / n, 6),
        },
        "analytical_reliability": {
            "simplex": round(r_single, 6),
            "1oo2": round(r_1oo2_exact, 6),
            "2oo3_tmr": round(r_tmr_exact, 6),
        },
        "steady_state_availability": {
            "simplex": round(a_single, 6),
            "1oo2": round(a_1oo2, 6),
            "2oo3_tmr": round(a_tmr, 6),
        },
    }


def main() -> None:
    p = argparse.ArgumentParser(description="Monte Carlo TMR/1oo2/Simplex reliability sweep")
    p.add_argument("--lambda-rate", type=float, default=0.0005, help="Per-channel failure rate per hour")
    p.add_argument("--mu-rate", type=float, default=0.05, help="Per-channel repair rate per hour")
    p.add_argument("--hours", type=float, default=500.0, help="Mission duration in hours")
    p.add_argument("--trials", type=int, default=4000, help="Monte Carlo trial count")
    p.add_argument("--seed", type=int, default=42, help="PRNG seed")
    args = p.parse_args()
    res = simulate_architectures(args.lambda_rate, args.mu_rate, args.hours, args.trials, seed=args.seed)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
