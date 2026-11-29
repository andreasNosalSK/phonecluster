#!/usr/bin/env python3
"""Discrete-Event M/M/c Queuing & Throughput Simulation Sweep.

Zero external dependencies (pure Python stdlib `heapq` + `random`). Designed for parallel
`pc map` sweeps in Operations Research, Simulation & Computer Systems Performance labs.

Usage:
  python3 discrete_event_queue.py --arrival-rate 4.0 --service-rate 2.5 --servers 2 --customers 3000
"""

from __future__ import annotations

import argparse
import heapq
import json
import math
import os
import random


def simulate_mmc_queue(
    arrival_rate: float,
    service_rate: float,
    servers: int,
    customers: int,
    seed: int = 42,
) -> dict[str, object]:
    """Event-driven M/M/c queue simulation reporting wait times, utilization & max queue depth."""
    lam = float(arrival_rate)
    mu = float(service_rate)
    if not math.isfinite(lam) or lam <= 0.0:
        raise ValueError("arrival_rate must be a finite positive number")
    if not math.isfinite(mu) or mu <= 0.0:
        raise ValueError("service_rate must be a finite positive number")
    c = max(1, min(10000, int(servers)))
    n_cust = max(50, min(500000, int(customers)))
    rng = random.Random(seed)

    server_free_heap = [0.0] * c
    heapq.heapify(server_free_heap)

    t_arrival = 0.0
    total_wait = 0.0
    total_system = 0.0
    total_busy_time = 0.0
    max_wait = 0.0
    queue_depths: list[int] = []
    active_departures: list[float] = []

    for _ in range(n_cust):
        t_arrival += rng.expovariate(lam)
        while active_departures and active_departures[0] <= t_arrival:
            heapq.heappop(active_departures)
        earliest_free = heapq.heappop(server_free_heap)
        start_service = max(t_arrival, earliest_free)
        wait = start_service - t_arrival
        svc_time = rng.expovariate(mu)
        depart = start_service + svc_time
        heapq.heappush(server_free_heap, depart)
        heapq.heappush(active_departures, depart)

        # Number currently waiting in queue (those in system minus active servers)
        in_queue = max(0, len(active_departures) - c)
        queue_depths.append(in_queue)
        total_wait += wait
        total_system += wait + svc_time
        total_busy_time += svc_time
        if wait > max_wait:
            max_wait = wait

    horizon = max(server_free_heap) if server_free_heap else 1.0
    avg_wait = total_wait / n_cust
    avg_system = total_system / n_cust
    utilization = min(1.0, total_busy_time / max(1e-9, c * horizon))
    throughput = n_cust / max(1e-9, horizon)
    rho_theory = lam / (c * mu)

    return {
        "node_id": os.environ.get("PHONECLUSTER_NODE_ID", "local"),
        "task_index": os.environ.get("PHONECLUSTER_TASK_INDEX", "0"),
        "params": {
            "arrival_rate": lam,
            "service_rate": mu,
            "servers": c,
            "customers": n_cust,
            "seed": seed,
            "traffic_intensity_rho": round(rho_theory, 4),
        },
        "metrics": {
            "avg_wait_time": round(avg_wait, 5),
            "max_wait_time": round(max_wait, 5),
            "avg_system_time": round(avg_system, 5),
            "server_utilization": round(utilization, 4),
            "throughput_per_unit_time": round(throughput, 4),
            "avg_queue_depth": round(sum(queue_depths) / len(queue_depths), 4),
            "max_queue_depth": max(queue_depths),
            "stable": rho_theory < 1.0,
        },
    }


def main() -> None:
    p = argparse.ArgumentParser(description="Discrete-event M/M/c queuing simulation")
    p.add_argument("--arrival-rate", type=float, default=4.0, help="Arrival rate lambda")
    p.add_argument("--service-rate", type=float, default=2.5, help="Per-server service rate mu")
    p.add_argument("--servers", type=int, default=2, help="Number of parallel servers c")
    p.add_argument("--customers", type=int, default=3000, help="Simulated customer arrivals")
    p.add_argument("--seed", type=int, default=42, help="PRNG seed")
    args = p.parse_args()
    res = simulate_mmc_queue(args.arrival_rate, args.service_rate, args.servers, args.customers, seed=args.seed)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
