"""One phone that reports nonsense must not take the overview of all the others down."""

from __future__ import annotations

import json
import unittest
from types import SimpleNamespace

from phonecluster.routing import summarize_pools


def _snap(node_id: str, health: dict) -> SimpleNamespace:
    node = SimpleNamespace(id=node_id, tier=2, pool="debian", role="worker", tags=[])
    return SimpleNamespace(node=node, online=True, ready_for_jobs=True, health=health)


class HostileNumberTests(unittest.TestCase):
    def test_a_huge_number_from_one_phone_counts_as_nothing(self) -> None:
        huge = json.loads("1" + "0" * 400)  # too big for a float
        good = {"cpu_cores": 8, "mem_total_mb": 4000, "mem_available_mb": 2000, "active_jobs": 1}
        rows = summarize_pools([_snap("w1", good), _snap("w2", {k: huge for k in good})])
        self.assertEqual([(r["nodes_online"], r["total_cores"], r["mem_total_mb"], r["mem_available_mb"], r["active_jobs"])
                          for r in rows], [(2, 8, 4000, 2000, 1)])


if __name__ == "__main__":
    unittest.main()
