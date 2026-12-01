#!/usr/bin/env python3
"""Mechatronics DC Motor / Robotic Joint PID Controller Tuning Sweep (`pc map` ready).

Zero external dependencies (pure Python stdlib). Simulates a 2nd-order electromechanical
actuator (`J * theta'' + b * theta' = K_t * u`, with voltage/torque saturation) under a
discrete PID controller and reports rise time, peak overshoot %, settling time (2% band),
steady-state error, and ITAE score as JSON.

Usage:
  python3 pid_motor_tuning_sweep.py --kp 8.0 --ki 0.5 --kd 0.6 --inertia 0.05 --damping 0.8
"""

from __future__ import annotations

import argparse
import json
import math
import os


def simulate_pid_step(
    kp: float,
    ki: float,
    kd: float,
    *,
    inertia: float = 0.05,
    damping: float = 0.8,
    torque_const: float = 1.0,
    u_limit: float = 24.0,
    setpoint: float = 1.0,
    dt: float = 0.002,
    duration_sec: float = 3.0,
) -> dict[str, object]:
    """Run a discrete-time PID step-response simulation with anti-windup clamping."""
    for name, val in (
        ("kp", kp),
        ("ki", ki),
        ("kd", kd),
        ("inertia", inertia),
        ("damping", damping),
        ("torque_const", torque_const),
        ("u_limit", u_limit),
        ("setpoint", setpoint),
        ("dt", dt),
        ("duration_sec", duration_sec),
    ):
        if isinstance(val, bool) or not math.isfinite(val):
            raise ValueError(f"{name} must be a finite number")
    if inertia <= 0.0 or torque_const <= 0.0 or u_limit <= 0.0:
        raise ValueError("inertia, torque_const, and u_limit must be positive")
    if damping < 0.0 or kp < 0.0 or ki < 0.0 or kd < 0.0:
        raise ValueError("damping and PID gains (kp, ki, kd) must be non-negative")
    if setpoint <= 0.0:
        raise ValueError("setpoint must be positive")
    if not (1e-4 <= dt <= 0.1) or not (0.1 <= duration_sec <= 60.0):
        raise ValueError("dt must be in [1e-4, 0.1] and duration_sec in [0.1, 60.0]")

    steps = max(10, min(50000, int(round(duration_sec / dt))))
    y = 0.0
    v = 0.0
    integ = 0.0
    prev_err = setpoint
    peak = 0.0
    rise_10: float | None = None
    rise_90: float | None = None
    last_outside_2pct = 0.0
    iae = 0.0
    itae = 0.0

    for k in range(steps):
        t = k * dt
        err = setpoint - y
        deriv = (err - prev_err) / dt if k > 0 else 0.0
        prev_err = err

        cand_integ = integ + err * dt
        u_raw = kp * err + ki * cand_integ + kd * deriv
        u = max(-u_limit, min(u_limit, u_raw))
        # Conditional integration anti-windup
        if u == u_raw or (u_raw > u_limit and err < 0.0) or (u_raw < -u_limit and err > 0.0):
            integ = cand_integ

        accel = (torque_const * u - damping * v) / inertia
        v += accel * dt
        y += v * dt

        if not (math.isfinite(y) and math.isfinite(v)):
            raise ValueError("Simulation diverged (unstable PID gains)")

        if y > peak:
            peak = y
        if rise_10 is None and y >= 0.1 * setpoint:
            rise_10 = t
        if rise_90 is None and y >= 0.9 * setpoint:
            rise_90 = t
        if abs(setpoint - y) > 0.02 * setpoint:
            last_outside_2pct = t
        iae += abs(err) * dt
        itae += t * abs(err) * dt

    overshoot_pct = max(0.0, ((peak - setpoint) / setpoint) * 100.0)
    rise_time = (rise_90 - rise_10) if (rise_10 is not None and rise_90 is not None) else None
    settled = abs(setpoint - y) <= 0.02 * setpoint and last_outside_2pct < (duration_sec - 0.1)

    return {
        "node_id": os.environ.get("PHONECLUSTER_NODE_ID", "local"),
        "task_index": os.environ.get("PHONECLUSTER_TASK_INDEX", "0"),
        "params": {
            "kp": kp,
            "ki": ki,
            "kd": kd,
            "inertia": inertia,
            "damping": damping,
            "setpoint": setpoint,
        },
        "metrics": {
            "rise_time_sec": round(rise_time, 4) if rise_time is not None else None,
            "overshoot_pct": round(overshoot_pct, 2),
            "settling_time_sec": round(last_outside_2pct, 4) if settled else None,
            "steady_state_error": round(abs(setpoint - y), 5),
            "iae": round(iae, 5),
            "itae": round(itae, 5),
            "settled": settled,
        },
    }


def main() -> None:
    p = argparse.ArgumentParser(description="Mechatronics 2nd-order DC motor PID tuning sweep")
    p.add_argument("--kp", type=float, default=8.0, help="Proportional gain")
    p.add_argument("--ki", type=float, default=0.5, help="Integral gain")
    p.add_argument("--kd", type=float, default=0.6, help="Derivative gain")
    p.add_argument("--inertia", type=float, default=0.05, help="Rotor/load inertia J (kg*m^2)")
    p.add_argument("--damping", type=float, default=0.8, help="Viscous damping b (N*m*s/rad)")
    p.add_argument("--duration", type=float, default=3.0, help="Simulation horizon (seconds)")
    args = p.parse_args()
    res = simulate_pid_step(
        args.kp,
        args.ki,
        args.kd,
        inertia=args.inertia,
        damping=args.damping,
        duration_sec=args.duration,
    )
    print(json.dumps(res, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
