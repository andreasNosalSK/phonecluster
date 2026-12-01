#!/usr/bin/env python3
"""3D Printer Enclosure Thermal & VOC Purge Mass-Balance Simulation Sweep (`pc map` ready).

Zero external dependencies (pure Python stdlib). Models a heated 3D printer enclosure
(bed + hotend heat load, passive wall losses, and forced exhaust extraction CFM) together
with filament VOC emission and post-print purge dynamics so you can size fans and purge
timers before deploying `air-quality-ai-guardian`.

Usage:
  python3 thermal_enclosure_pid_sim.py --heater-w 180 --exhaust-cfm 25 --voc-mg-hr 120
"""

from __future__ import annotations

import argparse
import json
import math
import os


def simulate_enclosure(
    *,
    heater_w: float = 180.0,
    exhaust_cfm: float = 25.0,
    voc_mg_hr: float = 120.0,
    ambient_c: float = 22.0,
    volume_m3: float = 0.22,
    wall_ua_w_per_k: float = 3.8,
    safe_voc_mg_m3: float = 0.5,
) -> dict[str, object]:
    """Compute steady-state enclosure temp, peak VOC mg/m³, air changes/hr, and purge minutes."""
    for name, val in (
        ("heater_w", heater_w),
        ("exhaust_cfm", exhaust_cfm),
        ("voc_mg_hr", voc_mg_hr),
        ("ambient_c", ambient_c),
        ("volume_m3", volume_m3),
        ("wall_ua_w_per_k", wall_ua_w_per_k),
        ("safe_voc_mg_m3", safe_voc_mg_m3),
    ):
        if isinstance(val, bool) or not math.isfinite(val):
            raise ValueError(f"{name} must be a finite number")
    if heater_w < 0.0 or exhaust_cfm <= 0.0 or voc_mg_hr < 0.0:
        raise ValueError("exhaust_cfm must be positive; heater_w and voc_mg_hr must be non-negative")
    if volume_m3 <= 0.0 or wall_ua_w_per_k <= 0.0 or safe_voc_mg_m3 <= 0.0:
        raise ValueError("volume_m3, wall_ua_w_per_k, and safe_voc_mg_m3 must be positive")
    if not (-20.0 <= ambient_c <= 60.0):
        raise ValueError("ambient_c must lie in [-20, 60] C")

    # 1 CFM = 0.00047194745 m^3/s; dry air rho*cp ~= 1200 J/(m^3*K)
    flow_m3_s = exhaust_cfm * 0.00047194745
    ach = (flow_m3_s * 3600.0) / volume_m3
    vent_conductance_w_k = 1200.0 * flow_m3_s
    total_conductance_w_k = wall_ua_w_per_k + vent_conductance_w_k
    steady_temp_c = ambient_c + (heater_w / total_conductance_w_k)

    # Well-mixed mass balance: C_ss = E_dot / Q
    voc_mg_s = voc_mg_hr / 3600.0
    steady_voc_mg_m3 = voc_mg_s / flow_m3_s

    # Post-print exponential purge time at 100% exhaust (assuming nominal 2x boost flow cap or current flow)
    if steady_voc_mg_m3 > safe_voc_mg_m3:
        purge_min = ((volume_m3 / flow_m3_s) * math.log(steady_voc_mg_m3 / safe_voc_mg_m3)) / 60.0
    else:
        purge_min = 0.0

    # ABS/ASA sweet spot is typically 40-55 C without exceeding stepper/electronics ~60 C limit
    abs_chamber_ready = 40.0 <= steady_temp_c <= 60.0

    return {
        "node_id": os.environ.get("PHONECLUSTER_NODE_ID", "local"),
        "task_index": os.environ.get("PHONECLUSTER_TASK_INDEX", "0"),
        "params": {
            "heater_w": heater_w,
            "exhaust_cfm": exhaust_cfm,
            "voc_mg_hr": voc_mg_hr,
            "ambient_c": ambient_c,
            "volume_m3": volume_m3,
        },
        "metrics": {
            "air_changes_per_hour": round(ach, 1),
            "steady_enclosure_temp_c": round(steady_temp_c, 2),
            "steady_voc_mg_m3": round(steady_voc_mg_m3, 4),
            "purge_to_safe_min": round(purge_min, 2),
            "abs_chamber_ready": abs_chamber_ready,
            "ventilation_heat_loss_w": round(vent_conductance_w_k * (steady_temp_c - ambient_c), 1),
        },
    }


def main() -> None:
    p = argparse.ArgumentParser(description="3D printer enclosure thermal & VOC purge simulation sweep")
    p.add_argument("--heater-w", type=float, default=180.0, help="Net bed + hotend thermal load (W)")
    p.add_argument("--exhaust-cfm", type=float, default=25.0, help="Exhaust fan volumetric flow (CFM)")
    p.add_argument("--voc-mg-hr", type=float, default=120.0, help="Filament VOC emission rate (mg/hr)")
    p.add_argument("--ambient-c", type=float, default=22.0, help="Room ambient temperature (C)")
    p.add_argument("--volume-m3", type=float, default=0.22, help="Enclosure internal volume (m^3)")
    args = p.parse_args()
    res = simulate_enclosure(
        heater_w=args.heater_w,
        exhaust_cfm=args.exhaust_cfm,
        voc_mg_hr=args.voc_mg_hr,
        ambient_c=args.ambient_c,
        volume_m3=args.volume_m3,
    )
    print(json.dumps(res, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
