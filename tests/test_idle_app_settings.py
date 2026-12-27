"""Settings that keep apps quiet while nobody uses them (measured in real containers, see the commit of each)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import Any

APPS = Path(__file__).resolve().parent.parent / "apps"


def profile(name: str) -> dict[str, Any]:
    return json.loads((APPS / f"{name}.json").read_text(encoding="utf-8"))


def seconds(value: str) -> int:
    return int(value[:-1]) * {"s": 1, "m": 60}[value[-1]]


class TestQuietWhileIdle(unittest.TestCase):
    def test_databases_do_not_write_about_themselves(self) -> None:
        # QuestDB stored its own metrics in a table every second; Kafka wrote an empty record twice a second
        self.assertEqual(profile("questdb")["env_defaults"]["QDB_METRICS_PERSIST_ENABLED"], "false")
        self.assertEqual(profile("kafka")["env_defaults"]["KAFKA_METADATA_MAX_IDLE_INTERVAL_MS"], "0")

    def test_surrealdb_renews_its_membership_well_before_it_expires(self) -> None:
        # SurrealDB counts a node as gone 30 seconds after its last sign of life (NODE_LIVENESS in its source)
        self.assertLessEqual(3 * seconds(profile("surrealdb")["env_defaults"]["SURREAL_NODE_MEMBERSHIP_REFRESH_INTERVAL"]), 30)

    def test_couchdb_creates_its_system_databases(self) -> None:
        # Without them it logged an error every 5 seconds, and neither its users nor its replication worked
        self.assertIn("single_node = true", profile("couchdb")["adapters"]["tier3_docker"]["command"][1])

    def test_dotnet_apps_do_not_reserve_memory_per_core(self) -> None:
        # .NET's server garbage collector keeps one heap per CPU core; the workstation one keeps a single heap
        self.assertEqual(profile("kavita")["env_defaults"]["DOTNET_gcServer"], "0")

    def test_pyroscope_does_not_record_itself(self) -> None:
        # It sent profiles of its own work to itself and stored them, about 1 GB a day without any other sender
        self.assertIn("-self-profiling.disable-push=true", profile("pyroscope")["adapters"]["tier3_docker"]["command"])

    def test_solr_starts_with_a_small_heap(self) -> None:
        # SOLR_HEAP sets the first and the largest size to the same value, and Solr's start script touches all of it.
        # SOLR_JAVA_MEM sets them apart, but only counts while SOLR_HEAP is not set.
        env = profile("solr")["adapters"]["tier3_docker"]["env"]
        self.assertEqual(env["SOLR_JAVA_MEM"], "-Xms128m -Xmx512m")
        self.assertNotIn("SOLR_HEAP", env)


if __name__ == "__main__":
    unittest.main()
