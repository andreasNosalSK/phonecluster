"""What the Master does on its own must hold when the clock jumps, a disk is full or it was killed halfway."""

from __future__ import annotations

import unittest
from unittest import mock

import test_failover_backups as fixtures
from phonecluster import failover


class Cluster(fixtures.ClusterFixture):
    def go_down(self, node: str) -> list:
        self.cluster.online[node] = False
        return self.poll(8)

    def with_backup(self, app: str = "db") -> None:
        self.ctrl.config.failover["apps"] = {app: {"mode": "auto_restore", "fencing": "operator"}}
        self.place(app, "w1", {"docker-data/item": b"data"})
        self.assertTrue(self.backups.run_backup(app)["ok"])
        self.assertTrue(self.backups.run_verify(app)["ok"])
        self.poll()


class RestoredVersionTests(Cluster):
    def restored_image(self, image: str | None) -> str:
        self.with_backup()
        with self.ctrl.apps._edit_apps_state(self.cfg_path) as records:
            records["db"].pop("image", None)
            if image is not None:
                records["db"]["image"] = image
        self.go_down("w1")
        self.assertEqual(self.record("db")["node_id"], "w2")
        sent = next(p for n, _m, path, p in self.cluster.calls if path == "/services/deploy-if-absent")
        self.assertEqual(self.record("db")["image"], sent["adapters"]["tier3_docker"]["image"])
        return sent["adapters"]["tier3_docker"]["image"]

    def test_restored_data_gets_the_version_that_wrote_it(self) -> None:
        """The catalog has db:1 by now, but nobody upgraded this app, and a new major version cannot read old files."""
        self.assertEqual(self.restored_image("db:0"), "db:0")

    def test_a_record_from_before_versions_were_noted_uses_the_catalog(self) -> None:
        self.assertEqual(self.restored_image(None), "db:1")


class ClockJumpTests(Cluster):
    """A Raspberry Pi has no clock battery: after a boot its clock jumps by hours once the network answers."""

    def setUp(self) -> None:
        super().setUp()
        self.steady = fixtures.Clock(100.0)
        for patch in (mock.patch.object(failover.time, "time", self.clock), mock.patch.object(failover.time, "monotonic", self.steady)):
            patch.start()
            self.addCleanup(patch.stop)
        self.fo = failover.FailoverManager(self.ctrl, config_path=self.cfg_path, backups=self.backups, run_async=False)
        self.ctrl.failover = self.fo
        self.place("web", "w1")
        self.poll()

    def poll(self, n: int = 1, step: float = 10.0) -> list:
        planned = []
        for _ in range(n):
            planned += super().poll(1, step)
            self.steady.advance(step)
        return planned

    def test_a_jump_forward_does_not_skip_the_grace_period(self) -> None:
        self.cluster.online["w1"] = False
        self.poll(2)
        self.clock.advance(5 * 3600)
        self.poll(2)
        self.assertEqual(self.record("web")["node_id"], "w1")
        self.assertEqual(self.fo.status()["nodes"]["w1"]["offline_for_sec"], 40)
        self.poll(4)  # really gone for a minute
        self.assertEqual(self.record("web")["node_id"], "w2")

    def test_a_jump_back_delays_neither_the_move_nor_stopping_the_old_copy(self) -> None:
        self.cluster.online["w1"] = False
        self.poll(2)
        self.clock.advance(-5 * 3600)
        self.poll(6)
        self.assertEqual(self.record("web")["node_id"], "w2")
        with mock.patch.object(self.fo, "fence_node", side_effect=OSError("just booting")), \
                self.assertLogs(failover.LOG, "ERROR"):
            self.cluster.online["w1"] = True
            self.poll()
        self.clock.advance(-5 * 3600)
        self.poll(7)
        self.assertNotIn("web", self.cluster.services["w1"])


if __name__ == "__main__":
    unittest.main()
