"""What the Master does on its own must hold when the clock jumps, a disk is full or it was killed halfway."""

from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import test_failover_backups as fixtures
from phonecluster import charge_loop, failover, ups_guard
from phonecluster.config import ClusterConfig, NodeConfig
from test_power_cuts import Phones, _guard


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


class FullDiskTests(Cluster):
    """An SD card that is full or turned read-only is when alerts matter most."""

    def full(self):
        return mock.patch.object(failover.FailoverStateStore, "edit", side_effect=OSError(28, "No space left on device"))

    def test_the_owner_still_hears_that_an_app_is_down_and_it_is_noted_once_there_is_room(self) -> None:
        for app in ("db", "sensor"):
            self.place(app, "w1")
        self.ctrl.config.failover["apps"] = {"sensor": "pinned"}
        self.poll()
        with self.full(), self.assertLogs(failover.LOG, "WARNING"):
            self.go_down("w1")
        self.assertEqual({"failover:db:down", "failover:sensor:pinned"} - set(self.alerts.keys()), set())
        self.assertEqual(self.fo_state()["pending"], {})
        self.poll()
        self.assertEqual(list(self.fo_state()["pending"]), ["db"])
        sent = len(self.alerts.sent)
        self.poll(3)
        self.assertEqual(len(self.alerts.sent), sent)

    def test_an_app_without_data_is_moved_once_there_is_room(self) -> None:
        self.place("web", "w1")
        self.poll()
        with self.full(), self.assertLogs(failover.LOG, "WARNING"):
            self.go_down("w1")
        self.assertIn("failover:web:failed", self.alerts.keys())
        self.assertEqual(self.record("web")["node_id"], "w1")
        self.assertFalse(self.cluster.services["w2"])
        self.poll()
        self.assertEqual(self.record("web")["node_id"], "w2")

    def test_the_owner_hears_that_failover_is_on_hold(self) -> None:
        self.poll()
        with self.full(), self.assertLogs(failover.LOG, "WARNING"):
            self.cluster.online["w2"] = self.cluster.online["w3"] = False
            self.go_down("w1")
        self.assertIn("failover:held", self.alerts.keys())


class UnfinishedMoveTests(Cluster):
    def test_the_owner_hears_that_an_app_with_an_unfinished_move_is_down(self) -> None:
        for app, left in (("web", {"pending_move": {"to_node": "w2"}}), ("sensor", {"previous_copy": {"node_id": "w2"}})):
            self.place(app, "w1")
            with self.ctrl.apps._edit_apps_state(self.cfg_path) as records:
                records[app].update(left)
        self.poll()
        self.go_down("w1")
        self.assertEqual((self.record("web")["node_id"], self.record("sensor")["node_id"]), ("w1", "w1"))
        for app in ("web", "sensor"):
            sent = [a for a in self.alerts.sent if a["key"] == f"failover:{app}:down"]
            self.assertEqual(len(sent), 1, self.alerts.keys())
            self.assertIn("unfinished move", sent[0]["message"])


class PhoneSwitchedOffOnPurposeTests(Cluster):
    def test_its_apps_move_once_the_charger_is_on_again_and_it_still_does_not_answer(self) -> None:
        self.place("web", "w1")
        self.poll()
        off = {"w1"}
        self.ctrl.charge_loop = SimpleNamespace(is_node_intentionally_off=lambda nid: nid in off)
        self.go_down("w1")
        self.poll(5)
        self.assertEqual(self.record("web")["node_id"], "w1")
        self.assertEqual([e["kind"] for e in self.fo_state()["events"]].count("skipped"), 1)
        off.clear()
        self.poll()
        self.assertEqual(self.record("web")["node_id"], "w2")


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


class ChargerTests(unittest.TestCase):
    """A charger the Master switched off must come on again, whatever happened to the Master in between."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.node = NodeConfig(id="p1", host="192.168.9.2")
        self.config = ClusterConfig(cluster_name="c", auth_token="local-test-token-0123456789", nodes=[self.node])
        self.config._source = (self.dir / "cluster.json", None)
        self.config.charge_loop = {"enabled": True, "backend": "uhubctl_socket", "node_plugs": {"p1": {"serial": "SER1"}}}
        self.alerts = fixtures.FakeAlerts()
        self.power = True
        self.asked: list[tuple[str, str, int]] = []
        self.loop = self.start()

    def start(self) -> charge_loop.ChargeLoopController:
        """A new Master process. Without power the phone is no longer on the USB hub."""
        def verify(_serial, **_kw):
            return {"safe": True, "hub_location": "1-1.4", "port": 3} if self.power else {
                "safe": False, "reason": "USB device serial 'SER1' is not present in sysfs"}

        def call(_path, payload, _timeout):
            self.asked.append((payload["action"], payload["hub_location"], payload["port"]))
            self.power = payload["action"] == "uhubctl_on"
            return {"ok": True}

        ctrl = SimpleNamespace(config=self.config, config_lock=threading.RLock(), alerts=self.alerts, transport=None)
        return charge_loop.ChargeLoopController(ctrl, verify_uhubctl_fn=verify, socket_call_fn=call)

    def tick(self, pct: int | None, now: float, *, online: bool = True, status: str = "DISCHARGING") -> list[str]:
        snap = SimpleNamespace(node=self.node, online=online, health={"battery_pct": pct, "battery_status": status})
        return [a["action"] for a in self.loop.tick([snap], now=now)["actions"]] if self.loop.anything_to_do() else []

    def test_a_restarted_master_remembers_and_can_switch_the_port_on_again(self) -> None:
        self.assertEqual(self.tick(61, 1000, status="CHARGING"), ["uhubctl_off"])
        self.loop = self.start()
        self.assertTrue(self.loop.is_node_intentionally_off("p1"))  # or the guard takes it for a power cut
        self.assertEqual(self.tick(50, 2000), ["hold_band"])
        self.tick(45, 3000)
        self.assertEqual((self.power, self.asked[-1]), (True, ("uhubctl_on", "1-1.4", 3)))

    def test_turning_the_loop_off_turns_the_chargers_on(self) -> None:
        self.tick(61, 1000, status="CHARGING")
        self.config.charge_loop["enabled"] = False
        self.loop = self.start()
        self.tick(55, 2000)
        self.assertTrue(self.power)
        self.assertEqual(self.tick(55, 2010), [])
        self.loop.set_manual_power("p1", False, now=2020)  # by hand it stays off
        self.tick(55, 9000)
        self.assertFalse(self.power)

    def test_a_phone_that_cannot_be_read_gets_its_charger_back_and_keeps_it(self) -> None:
        for lost in ({"online": False, "pct": 60}, {"pct": None}):
            with self.subTest(lost):
                self.power = True
                self.loop = self.start()
                (self.dir / charge_loop.STATE_FILENAME).unlink(missing_ok=True)
                self.tick(61, 1000, status="CHARGING")
                self.tick(now=1010, **lost)
                self.tick(now=1120, **lost)
                self.assertFalse(self.power)
                self.tick(now=1131, **lost)
                self.assertTrue(self.power)
                self.assertFalse(self.loop.is_node_intentionally_off("p1"))
                self.assertIn("charge_loop:p1:back_on", self.alerts.keys())
                self.assertEqual(self.tick(70, 5000, status="CHARGING"), ["hold_on"])
                self.assertEqual(self.tick(70, 30000, status="CHARGING"), ["uhubctl_off"])

    def test_a_plug_that_came_on_by_itself_is_switched_off_again(self) -> None:
        self.tick(61, 1000, status="CHARGING")
        self.power = True
        self.assertEqual(self.tick(80, 1200, status="CHARGING"), ["hold_off"])
        self.assertEqual(self.tick(90, 4700, status="CHARGING"), ["uhubctl_off"])
        self.power = True
        self.loop = self.start()
        self.assertEqual(self.tick(90, 4710, status="CHARGING"), ["uhubctl_off"])

    def test_a_damaged_state_file_is_ignored_and_another_process_is_noticed(self) -> None:
        for text in ("", "[", "[]", '{"intentionally_off": 5, "hub_ports": {"p1": [1]}, "events": {}, "node_power_state": []}'):
            (self.dir / charge_loop.STATE_FILENAME).write_text(text)
            self.loop = self.start()
            with mock.patch.object(charge_loop.LOG, "warning"):
                self.assertFalse(self.loop.is_node_intentionally_off("p1"))
        self.start().set_manual_power("p1", False, now=1000)
        self.assertTrue(self.loop.is_node_intentionally_off("p1"))

    def test_the_cooldown_does_not_wait_for_a_clock_that_was_set_back(self) -> None:
        wall, steady = [1_800_000_000.0], [50.0]
        with mock.patch.object(charge_loop.time, "time", lambda: wall[0]), \
                mock.patch.object(charge_loop.time, "monotonic", lambda: steady[0]):
            self.loop = self.start()
            snap = SimpleNamespace(node=self.node, online=True, health={"battery_pct": 61, "battery_status": "CHARGING"})
            self.loop.tick([snap])
            wall[0] -= 6 * 3600
            steady[0] += 200
            snap.health = {"battery_pct": 40, "battery_status": "DISCHARGING"}
            self.assertEqual(self.loop.tick([snap])["actions"][0]["action"], "uhubctl_on")
        self.assertTrue(self.power)


class PowerCutTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.phones = Phones(a=["jotty:heavy"], b=["memos-notes"])
        self.wall, self.steady = fixtures.Clock(1_800_000_000), fixtures.Clock(100)
        for patch in (mock.patch.object(ups_guard.time, "time", self.wall), mock.patch.object(ups_guard.time, "monotonic", self.steady)):
            patch.start()
            self.addCleanup(patch.stop)

    def run_for(self, guard, seconds: float) -> None:
        for _ in range(int(seconds / 10)):
            guard.tick(self.phones.snaps())
            self.wall.advance(10)
            self.steady.advance(10)

    def lose_power(self) -> None:
        for nid in self.phones.status:
            self.phones.status[nid] = "DISCHARGING"

    def power_back(self) -> None:
        for nid in self.phones.status:
            self.phones.status[nid] = "CHARGING"

    def test_a_jumping_clock_neither_invents_nor_hides_a_power_cut(self) -> None:
        guard = _guard(self.phones, self.dir)
        self.lose_power()
        self.run_for(guard, 20)
        self.wall.advance(5 * 3600)
        self.run_for(guard, 20)
        self.assertEqual(guard.hold_reason(), "")  # the minute of grace is not over
        self.wall.advance(-9 * 3600)
        self.run_for(guard, 40)
        self.assertIn("in progress", guard.hold_reason())
        self.assertNotIn("jotty", self.phones.running())

        self.power_back()
        self.wall.advance(-9 * 3600)
        self.run_for(guard, 80)
        self.assertIn("jotty", self.phones.running())
        self.wall.advance(20 * 3600)
        self.assertIn("just came back", guard.hold_reason())  # phones are still starting: failover waits
        self.run_for(guard, 610)
        self.assertEqual(guard.hold_reason(), "")

    def test_a_restarted_master_still_lets_the_phones_settle(self) -> None:
        guard = _guard(self.phones, self.dir)
        self.lose_power()
        self.run_for(guard, 80)
        self.power_back()
        self.run_for(guard, 80)
        self.steady.t = 5.0  # the Master itself was started again
        self.wall.advance(60)
        guard = _guard(self.phones, self.dir)
        self.assertIn("just came back", guard.hold_reason())
        self.steady.advance(600)
        self.assertEqual(guard.hold_reason(), "")

    def test_apps_whose_pause_outlasts_the_power_cut_start_again(self) -> None:
        """An older phone does not remember why an app was stopped, and stopping it can take longer than the cut."""
        self.phones.old = {"a", "b"}
        guard = _guard(self.phones, self.dir)
        self.lose_power()
        self.run_for(guard, 50)
        late: list = []
        with mock.patch.object(guard, "_launch", side_effect=late.append), mock.patch.object(guard, "_busy", lambda: bool(late)):
            self.run_for(guard, 30)
            self.power_back()
            self.run_for(guard, 80)
            self.assertEqual((len(late), guard.status()["state"]), (1, "ac_power"))
            late.pop()()
        self.assertNotIn("jotty", self.phones.running())
        self.run_for(guard, 20)
        self.assertIn("jotty", self.phones.running())

    def test_a_ups_that_was_taken_out_of_the_settings_does_not_leave_a_power_cut_behind(self) -> None:
        for nid in self.phones.nodes:
            self.phones.status[nid], self.phones.pct[nid] = "UNKNOWN", None  # phones without a battery
        mains = SimpleNamespace(read=lambda target, now: {"on_battery": True if target else None, "source": target, "error": ""})
        guard = _guard(self.phones, self.dir, mains, nut_ups="ups@localhost")
        self.run_for(guard, 80)
        self.assertIn("in progress", guard.hold_reason())
        guard.controller.config.ups_guard["nut_ups"] = ""
        self.run_for(guard, 80)
        self.assertIn("just came back", guard.hold_reason())


if __name__ == "__main__":
    unittest.main()
