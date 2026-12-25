"""The Master is killed at every single step of an upgrade, a rollback, a failover and a move, and then started again.

"Step" means each file it writes and each request to a phone, once just before it and once just after it.
"""

from __future__ import annotations

import unittest
from typing import Any, Callable
from unittest import mock

import test_app_moves as moves
import test_app_upgrades as upgrades
import test_failover_backups as failovers
from phonecluster import app_backups, apps, failover, state_vault
from phonecluster.app_upgrades import UpgradeRefused
from phonecluster.config import load_config, save_config


class Killed(BaseException):
    pass


class Killer:
    """Counts the steps and ends the Master at step number `at`. Nothing it does afterwards has any effect."""

    def __init__(self, at: int) -> None:
        self.at, self.count, self.dead = at, 0, False

    def point(self) -> None:
        if self.dead:
            raise Killed
        self.count += 1
        if self.count == self.at:
            self.dead = True
            raise Killed

    def wrap(self, fn: Callable[..., Any]) -> Callable[..., Any]:
        def step(*args: Any, **kw: Any) -> Any:
            self.point()
            res = fn(*args, **kw)
            self.point()
            return res
        return step

    def __enter__(self) -> "Killer":
        write = self.wrap(state_vault._atomic_write_bytes)
        self.patches = [mock.patch.object(m, "_atomic_write_bytes", write) for m in (state_vault, apps, app_backups)
                        if hasattr(m, "_atomic_write_bytes")]
        for p in self.patches:
            p.start()
        return self

    def __exit__(self, kind: Any, *_exc: Any) -> bool:
        for p in self.patches:
            p.stop()
        return kind is Killed


class UpgradeKilledTests(unittest.TestCase):
    def check(self, prepare: Callable[[Any], None], act: Callable[[Any], Any], images: set[str], app: str = "db") -> int:
        for at in range(1, 200):
            fx = upgrades.MasterFixture()
            fx.setUp()
            try:
                fx.deploy(app)
                prepare(fx)
                killer = Killer(at)
                ask = fx.ctrl.apps._worker_request
                with killer:
                    fx.ctrl.apps._worker_request = killer.wrap(ask)
                    act(fx)
                fx.ctrl.apps._worker_request = ask
                if not killer.dead:
                    return at - 1
                with self.subTest(killed_at=at):
                    self.recover(fx, app)
                    now, rec = fx.sup._services[app], fx.record(app)
                    self.assertEqual(rec["deployment_id"], now.manifest["_deployment_id"])
                    self.assertEqual(rec["image"], now.image)
                    self.assertEqual({c["image"] for c in fx.eng.containers.values()}, {now.image})
                    self.assertIn(now.image, images)
                    self.assertNotIn("pending", fx.history(app))
            finally:
                fx.doCleanups()
        raise AssertionError("it never ended")

    def recover(self, fx: Any, app: str) -> None:
        """What the owner is told to do: `pc apps upgrade`, and `pc apps rollback` when that says so."""
        for _ in range(3):
            try:
                self.assertIn(fx.up.upgrade_app(app)["result"], ("upgraded", "current", "rolled_back"))
                return
            except UpgradeRefused as exc:
                self.assertIn("pc apps rollback", str(exc))
                self.assertTrue(fx.up.rollback_app(app)["ok"])

    def test_upgrade(self) -> None:
        steps = self.check(lambda fx: fx.pin("db", "db:16.2"), lambda fx: fx.up.upgrade_app("db"), {"db:16.2"})
        self.assertGreater(steps, 20)

    def test_upgrade_that_goes_back(self) -> None:
        def prepare(fx: Any) -> None:
            fx.pin("db", "db:16.2")
            fx.eng.behaviour = {"db:16.2": {"state": "exited"}}

        self.check(prepare, lambda fx: fx.up.upgrade_app("db"), {"db:16.1"})

    def test_rollback(self) -> None:
        def prepare(fx: Any) -> None:
            fx.pin("db", "db:16.2")
            fx.up.upgrade_app("db")

        self.check(prepare, lambda fx: fx.up.rollback_app("db"), {"db:16.1", "db:16.2"})


class FailoverKilledTests(unittest.TestCase):
    def check(self, app: str) -> int:
        for at in range(1, 200):
            fx = failovers.ClusterFixture()
            fx.setUp()
            try:
                fx.ctrl.config.failover["apps"] = {"db": {"mode": "auto_restore", "fencing": "operator"}}
                fx.place(app, "w1", {"docker-data/item": b"data"})
                if app == "db":
                    self.assertTrue(fx.backups.run_backup(app)["ok"] and fx.backups.run_verify(app)["ok"])
                fx.poll()
                fx.cluster.online["w1"] = False
                killer = Killer(at)
                ask = fx.ctrl.apps._worker_request
                with killer:
                    fx.ctrl.apps._worker_request = killer.wrap(ask)
                    fx.poll(8)
                fx.ctrl.apps._worker_request = ask
                if not killer.dead:
                    self.assertEqual(fx.record(app)["node_id"], "w2")
                    return at - 1
                with self.subTest(app, killed_at=at):
                    self.after_restart(fx, app)
            finally:
                fx.doCleanups()
        raise AssertionError("it never ended")

    def running(self, fx: Any, app: str) -> list[str]:
        return [n for n, svcs in fx.cluster.services.items() if svcs.get(app, {}).get("status") == "running"]

    def after_restart(self, fx: Any, app: str) -> None:
        fx.fo = failover.FailoverManager(fx.ctrl, config_path=fx.cfg_path, now_fn=fx.clock, backups=fx.backups, run_async=False)
        fx.poll(10)
        open_end = fx.fo_state()["pending"].get(app, {}).get("uncertain_target")
        self.assertTrue(open_end or fx.record(app)["node_id"] == "w2", fx.fo_state())
        fx.cluster.online["w1"] = True
        fx.poll(10)
        if len(self.running(fx, app)) == 2:  # never without telling the owner, who then looks at both
            self.assertEqual(fx.fo_state()["pending"][app]["uncertain_target"], "w2")
        if open_end:
            if fx.record(app)["node_id"] == "w1":
                fx.cluster.services["w2"].pop(app, None)  # `pc apps remove <app> --node w2`
                self.assertTrue(fx.fo.reconcile(app, confirmed=True)["cleared"])
            else:
                fx.cluster.services["w1"].pop(app, None)
                self.assertTrue(fx.fo.reconcile(app, confirmed=True)["cleared"])
        fx.poll(10)
        self.assertEqual(self.running(fx, app), [fx.record(app)["node_id"]])
        self.assertEqual((fx.fo_state()["pending"], fx.fo_state()["stale_copies"]), ({}, {}))
        self.assertEqual(fx.cluster.data["w1"][app], {"docker-data/item": b"data"})

    def test_redeploy(self) -> None:
        self.assertGreater(self.check("web"), 10)

    def test_restore(self) -> None:
        self.assertGreater(self.check("db"), 10)


class MoveKilledTests(unittest.TestCase):
    def test_move(self) -> None:
        for at in range(1, 200):
            fx = moves.MoveTests()
            fx.setUp()
            try:
                fx.ctrl.config.ingress_routes = [fx.route(29120, enabled=False)]
                save_config(fx.ctrl.config, fx.path)
                killer = Killer(at)
                ask = fx.apps._worker_request
                with killer:
                    fx.apps._worker_request = killer.wrap(ask)
                    fx.move(save_config_fn=killer.wrap(lambda: save_config(fx.ctrl.config, fx.path)))
                fx.apps._worker_request = ask
                if not killer.dead:
                    self.assertGreater(at, 10)
                    return
                with self.subTest(killed_at=at):
                    self.after_restart(fx)
            finally:
                fx.doCleanups()
        raise AssertionError("it never ended")

    def after_restart(self, fx: Any) -> None:
        """The owner repeats the command, and does what the answer says."""
        fx.ctrl.config = load_config(fx.path)
        rec = fx.record()
        self.assertIsNotNone(fx.workers[rec["node_id"]])  # the app is where the Master looks for it
        if rec.get("pending_move"):
            with self.assertRaisesRegex(ValueError, "Use --finish or --cancel"):
                fx.move()
            if fx.workers["new"] is None:  # it never got there, so there is nothing to finish
                self.assertFalse(fx.move(finish=True)["ok"])
                self.assertTrue(fx.move(cancel=True)["ok"])
                self.assertEqual((fx.record()["node_id"], fx.workers["old"]["status"]), ("old", "running"))
                self.assertTrue(fx.move()["ok"])
            else:
                self.assertTrue(fx.move(finish=True)["ok"])
        elif rec.get("previous_copy"):
            with self.assertRaisesRegex(ValueError, "pc apps remove example --node old"):
                fx.move(target_node="old")
            fx.apps.service_action("example", "remove", node_id="old", config_path=fx.path, ingress_manager=fx.manager)
        elif rec["node_id"] == "old":
            self.assertTrue(fx.move()["ok"])
        self.assertEqual((fx.workers["old"], fx.workers["new"]["status"]), (None, "running"))
        rec = fx.record()
        self.assertEqual((rec["node_id"], rec["deployment_id"]), ("new", fx.workers["new"]["deployment_id"]))
        self.assertFalse({"pending_move", "previous_copy"} & set(rec), rec)
        self.assertEqual([r.target_node for r in load_config(fx.path).ingress_routes], ["new"])


if __name__ == "__main__":
    unittest.main()
