#!/usr/bin/env python3
# pc-requires: pip=numpy
"""365-Day Hourly Solar + Battery Microgrid Autonomy & Payback Sweep (`pc map` ready).

Simulates 8760 hourly steps of seasonal solar irradiance, household load, battery state-of-charge,
grid import/export, self-sufficiency ratio, and simple payback period across panel kWp & battery kWh.
"""

from __future__ import annotations

import argparse
import json
import math
import os


def run_microgrid_sweep(
    solar_kwp: float,
    battery_kwh: float,
    daily_load_kwh: float = 12.0,
    grid_eur_per_kwh: float = 0.22,
    panel_eur_per_kwp: float = 950.0,
    battery_eur_per_kwh: float = 380.0,
) -> dict[str, object]:
    for name, val in (
        ("solar_kwp", solar_kwp),
        ("battery_kwh", battery_kwh),
        ("grid_eur_per_kwh", grid_eur_per_kwh),
        ("panel_eur_per_kwp", panel_eur_per_kwp),
        ("battery_eur_per_kwh", battery_eur_per_kwh),
    ):
        if not math.isfinite(val) or val < 0.0:
            raise ValueError(f"{name} must be a finite non-negative number")
    if not math.isfinite(daily_load_kwh) or daily_load_kwh <= 0.0:
        raise ValueError("daily_load_kwh must be a finite positive number")
    try:
        import numpy as np  # type: ignore[import-not-found]
        hours = np.arange(8760, dtype=np.float64)
        day_of_year = hours / 24.0
        hour_of_day = hours % 24.0
        seasonal = 0.55 + 0.45 * np.sin(2.0 * math.pi * (day_of_year - 80.0) / 365.0)
        diurnal = np.maximum(0.0, np.sin(math.pi * (hour_of_day - 6.0) / 12.0))
        pv_kw = (solar_kwp * seasonal * diurnal * 0.85).tolist()
        load_shape = (0.65 + 0.35 * np.sin(2.0 * math.pi * (hour_of_day - 14.0) / 24.0))
        load_kw = (load_shape * (daily_load_kwh / 24.0)).tolist()
    except ImportError:
        pv_kw = []
        load_kw = []
        for h in range(8760):
            d = h / 24.0
            hod = h % 24
            seasonal = 0.55 + 0.45 * math.sin(2.0 * math.pi * (d - 80.0) / 365.0)
            diurnal = max(0.0, math.sin(math.pi * (hod - 6.0) / 12.0))
            pv_kw.append(solar_kwp * seasonal * diurnal * 0.85)
            load_kw.append((0.65 + 0.35 * math.sin(2.0 * math.pi * (hod - 14.0) / 24.0)) * (daily_load_kwh / 24.0))

    soc = battery_kwh * 0.5
    eff = 0.92
    grid_import = 0.0
    grid_export = 0.0
    total_pv = 0.0
    total_load = 0.0
    for pv, ld in zip(pv_kw, load_kw):
        total_pv += pv
        total_load += ld
        net = pv - ld
        if net >= 0.0:
            charge = min(net * eff, max(0.0, battery_kwh - soc))
            soc += charge
            grid_export += max(0.0, net - charge / eff)
        else:
            need = -net
            discharge = min(need, soc * eff)
            soc -= discharge / eff
            grid_import += max(0.0, need - discharge)

    self_sufficiency_pct = (1.0 - grid_import / max(1e-6, total_load)) * 100.0
    capex_eur = solar_kwp * panel_eur_per_kwp + battery_kwh * battery_eur_per_kwh
    annual_savings_eur = (total_load - grid_import) * grid_eur_per_kwh + grid_export * (grid_eur_per_kwh * 0.35)
    payback_years = capex_eur / annual_savings_eur if annual_savings_eur > 1.0 else None

    return {
        "node_id": os.environ.get("PHONECLUSTER_NODE_ID", "local"),
        "params": {"solar_kwp": solar_kwp, "battery_kwh": battery_kwh, "daily_load_kwh": daily_load_kwh},
        "annual_pv_kwh": round(total_pv, 1),
        "annual_load_kwh": round(total_load, 1),
        "annual_grid_import_kwh": round(grid_import, 1),
        "annual_grid_export_kwh": round(grid_export, 1),
        "self_sufficiency_pct": round(self_sufficiency_pct, 2),
        "capex_eur": round(capex_eur, 2),
        "annual_savings_eur": round(annual_savings_eur, 2),
        "simple_payback_years": round(payback_years, 2) if payback_years is not None else None,
    }


def main() -> None:
    p = argparse.ArgumentParser(description="365-day hourly solar + battery microgrid sweep")
    p.add_argument("--solar-kwp", type=float, default=5.0, help="Installed solar PV capacity (kWp)")
    p.add_argument("--battery-kwh", type=float, default=10.0, help="Usable battery storage (kWh)")
    p.add_argument("--daily-load-kwh", type=float, default=12.0, help="Average daily energy consumption (kWh)")
    args = p.parse_args()
    print(json.dumps(run_microgrid_sweep(args.solar_kwp, args.battery_kwh, args.daily_load_kwh), indent=2))


if __name__ == "__main__":
    main()
