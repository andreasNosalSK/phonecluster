"""Power cuts: what is paused, what survives a dead battery on every device, and what starts again."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phonecluster.attention import collect
from phonecluster.config import NodeConfig, SafetyConfig
from phonecluster.supervisor import ManagedService, ServiceSupervisor
from phonecluster.ups_guard import (
    ClusterUpsGuard,
    MainsProbe,
    UpsGuardConfig,
    WorkerAutonomousPowerGuard,
    parse_nut_target,
    query_nut,
    worker_config_digest,
)
from phonecluster.worker import WorkerState


def _node(nid: str) -> NodeConfig:
    return NodeConfig(id=nid, host="192.168.1.20", tags=["phone"])


class Phones:
    """Phones with a battery, apps and (unless old) the `power_hold` memory."""

    def __init__(self, **apps: list[str]) -> None:
        self.nodes = {nid.replace("_", "-"): _node(nid.replace("_", "-")) for nid in apps}
        self.pct = {n: 90 for n in self.nodes}
        self.status = {n: "CHARGING" for n in self.nodes}
        self.online = set(self.nodes)
        self.old: set[str] = set()
        self.apps = {(a.split(":")[0], nid.replace("_", "-")): {"status": "running", "heavy": a.endswith(":heavy"), "hold": False}
                     for nid, names in apps.items() for a in names}
        self.log: list[tuple[str, str, str]] = []
        self.pushed: list[str] = []
        self.config_on_phone = ""

    def service_action(self, name: str, action: str, *, node_id: str, reason: str = "") -> dict[str, Any]:
        self.log.append((action, name, node_id))
        app = self.apps[(name, node_id)]
        if node_id not in self.online:
            return {"ok": False, "error": "unreachable"}
        if action == "stop":
            app["status"] = "stopped"
            app["hold"] = reason == "power" and node_id not in self.old
        elif action == "power_resume" and node_id in self.old:
            return {"ok": False, "error": "HTTP 400"}
        else:
            app.update(status="running", hold=False)
        return {"ok": True}

    def _worker_request(self, node: NodeConfig, _m: str, path: str, payload: Any = None, timeout_sec: float = 0) -> Any:
        self.pushed.append(f"{node.id}{path}")
        self.config_on_phone = worker_config_digest(UpsGuardConfig.from_dict(payload))
        return 200, {"ok": True}

    def snaps(self) -> list[Any]:
        out = []
        for nid, node in self.nodes.items():
            rows = [{"name": n, "status": a["status"], "thermal_pausable": a["heavy"], **({"power_hold": True} if a["hold"] else {})}
                    for (n, where), a in self.apps.items() if where == nid]
            health = {
                "arch": "aarch64", "battery_pct": self.pct[nid], "battery_status": self.status[nid],
                "managed_services": rows, "managed_services_count": len(rows),
            }
            if nid not in self.old:
                health["service_features"] = ["power_hold"]
                health["power_guard"] = {"config": self.config_on_phone, "held": sum(1 for r in rows if r.get("power_hold"))}
            out.append(SimpleNamespace(node=node, online=nid in self.online, health=health))
        return out

    def running(self) -> set[str]:
        return {n for (n, _w), a in self.apps.items() if a["status"] == "running"}


def _guard(phones: Phones, tmp: str, mains: Any = None, **cfg: Any) -> ClusterUpsGuard:
    ctrl = SimpleNamespace(
        config=SimpleNamespace(ups_guard={"enabled": True, **cfg}), config_lock=threading.RLock(), alerts=None,
        apps=phones,
    )
    return ClusterUpsGuard(ctrl, state_path=Path(tmp) / "ups_state.json", mains_probe=mains)


class ClusterPowerCutTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = self._td.name

    def run_for(self, guard: ClusterUpsGuard, phones: Phones, start: float, seconds: float, step: float = 10.0) -> float:
        t = start
        while t <= start + seconds:
            guard.tick(phones.snaps(), now=t)
            t += step
        return t

    def test_one_loose_cable_is_not_a_power_cut(self) -> None:
        phones = Phones(a=["jotty"], b=["memos-notes"], c=["whoami"])
        phones.status["b"] = "DISCHARGING"
        guard = _guard(phones, self.tmp)
        self.run_for(guard, phones, 0, 600)
        self.assertEqual(guard.status()["state"], "ac_power")
        self.assertEqual(phones.log, [])

    def test_a_flicker_shorter_than_the_grace_period_pauses_nothing(self) -> None:
        phones = Phones(a=["jotty"])
        guard = _guard(phones, self.tmp)
        phones.status["a"] = "DISCHARGING"
        t = self.run_for(guard, phones, 0, 40)
        phones.status["a"] = "CHARGING"
        self.run_for(guard, phones, t, 200)
        self.assertEqual((guard.status()["state"], phones.log), ("ac_power", []))

    def test_pauses_in_stages_by_each_phones_own_battery(self) -> None:
        phones = Phones(a=["llama-server:heavy", "jotty", "vaultwarden"], b=["memos-notes", "adguard-home"])
        for n in "ab":
            phones.status[n] = "DISCHARGING"
        guard = _guard(phones, self.tmp)
        t = self.run_for(guard, phones, 0, 80)
        self.assertEqual(phones.running(), {"jotty", "vaultwarden", "memos-notes", "adguard-home"})  # only heavy ones
        phones.pct["a"] = 55
        t = self.run_for(guard, phones, t, 10)
        self.assertEqual(phones.running(), {"vaultwarden", "memos-notes", "adguard-home"})
        phones.pct["a"] = 14
        t = self.run_for(guard, phones, t, 10)
        self.assertEqual(guard.status()["state"], "critical_floor")
        self.assertEqual(phones.running(), {"memos-notes", "adguard-home"})  # b still has 90%
        self.assertEqual(sum(1 for a, *_ in phones.log if a == "stop"), 3)  # nothing is stopped twice

        phones.status.update(a="CHARGING", b="CHARGING")
        t = self.run_for(guard, phones, t, 80)
        self.assertEqual(guard.status()["state"], "ac_power")
        self.assertNotIn("jotty", phones.running())  # a is at 14%: another flicker would kill it mid-start
        phones.pct["a"] = 25
        self.run_for(guard, phones, t, 10)
        self.assertEqual(len(phones.running()), 5)
        outage = guard.status()["outages"][0]
        self.assertTrue(outage["reached_floor"])
        self.assertEqual(outage["min_battery_pct"], 14)

    def test_a_phone_that_still_charges_is_left_alone(self) -> None:
        phones = Phones(a=["whoami:heavy"], b=["jotty:heavy"], c=["memos-notes:heavy"])
        phones.status.update(a="DISCHARGING", b="DISCHARGING")
        self.run_for(_guard(phones, self.tmp), phones, 0, 80)
        self.assertEqual(phones.running(), {"memos-notes"})

    def test_apps_come_back_after_the_master_lost_power_too(self) -> None:
        for old in (False, True):
            with self.subTest(old_worker=old), tempfile.TemporaryDirectory() as tmp:
                phones = Phones(a=["postgres-db", "jotty"])
                phones.old = {"a"} if old else set()
                phones.status["a"] = "DISCHARGING"
                phones.pct["a"] = 10
                t = self.run_for(_guard(phones, tmp), phones, 0, 80)
                self.assertEqual(phones.running(), set())
                # Everything went dark. A new Master process starts with the power back.
                phones.status["a"], phones.pct["a"] = "CHARGING", 60
                phones.log.clear()
                self.run_for(_guard(phones, tmp), phones, t + 7200, 90)
                self.assertEqual(phones.running(), {"postgres-db", "jotty"})
                self.assertEqual([n for _a, n, _w in phones.log], ["postgres-db", "jotty"])  # database first
                saved = json.loads((Path(tmp) / "ups_state.json").read_text())
                self.assertEqual(saved["outages"][0]["min_battery_pct"], 10)

    def test_an_app_the_owner_stopped_stays_stopped(self) -> None:
        phones = Phones(a=["jotty", "whoami"])
        phones.apps[("whoami", "a")]["status"] = "stopped"
        phones.status["a"], phones.pct["a"] = "DISCHARGING", 10
        guard = _guard(phones, self.tmp)
        t = self.run_for(guard, phones, 0, 80)
        phones.apps[("jotty", "a")]["hold"] = False  # the owner stops it for good during the power cut
        phones.status["a"], phones.pct["a"] = "CHARGING", 90
        self.run_for(guard, phones, t, 100)
        self.assertEqual(phones.running(), set())
        self.assertEqual(guard.status()["ready_to_resume"], [])

    def test_an_app_started_again_during_the_power_cut_keeps_running(self) -> None:
        phones = Phones(a=["whoami:heavy"])
        phones.status["a"] = "DISCHARGING"
        guard = _guard(phones, self.tmp)
        t = self.run_for(guard, phones, 0, 80)
        phones.service_action("whoami", "start", node_id="a")
        t = self.run_for(guard, phones, t, 60)
        self.assertEqual(phones.running(), {"whoami"})
        phones.pct["a"] = 12
        self.run_for(guard, phones, t, 10)
        self.assertEqual(phones.running(), set())

    def test_manual_resume_and_auto_resume_off(self) -> None:
        phones = Phones(a=["whoami:heavy"])
        phones.status["a"] = "DISCHARGING"
        guard = _guard(phones, self.tmp, auto_resume_on_recovery=False)
        t = self.run_for(guard, phones, 0, 80)
        phones.status["a"] = "CHARGING"
        self.run_for(guard, phones, t, 200)
        self.assertEqual(phones.running(), set())
        self.assertEqual([a["name"] for a in guard.status()["ready_to_resume"]], ["whoami"])
        self.assertTrue(all(r["ok"] for r in guard.resume_now(phones.snaps())))
        self.assertEqual(phones.running(), {"whoami"})

    def test_starting_apps_by_hand_during_the_power_cut_sticks(self) -> None:
        phones = Phones(a=["whoami:heavy"])
        phones.status["a"] = "DISCHARGING"
        guard = _guard(phones, self.tmp)
        t = self.run_for(guard, phones, 0, 80)
        guard.resume_now(phones.snaps())
        self.run_for(guard, phones, t, 60)
        self.assertEqual((guard.status()["state"], phones.running()), ("blackout", {"whoami"}))

    def test_failover_and_backups_wait_until_phones_have_settled(self) -> None:
        phones = Phones(a=["whoami"])
        guard = _guard(phones, self.tmp)
        self.assertEqual(guard.hold_reason(now=0), "")
        phones.status["a"] = "DISCHARGING"
        t = self.run_for(guard, phones, 0, 80)
        self.assertIn("power cut", guard.hold_reason(now=t))
        phones.status["a"] = "CHARGING"
        t = self.run_for(guard, phones, t, 80)
        self.assertIn("just came back", guard.hold_reason(now=t))
        self.assertEqual(guard.hold_reason(now=t + 900), "")

    def test_ups_reports_the_cut_and_a_low_battery(self) -> None:
        phones = Phones(pi=["postgres-db", "vaultwarden"])
        phones.status["pi"], phones.pct["pi"] = "UNKNOWN", None  # a Pi: no battery of its own
        said = {"ups.status": "OL", "battery.charge": "100"}
        guard = _guard(phones, self.tmp, mains=MainsProbe(query_fn=lambda _t: dict(said)), nut_ups="ups@localhost")
        t = self.run_for(guard, phones, 0, 80)
        self.assertEqual(guard.status()["state"], "ac_power")
        said.update({"ups.status": "OB DISCHRG", "battery.charge": "55"})
        t = self.run_for(guard, phones, t, 80)
        self.assertEqual((guard.status()["state"], phones.running()), ("blackout", {"vaultwarden"}))
        said["ups.status"] = "OB LB"
        t = self.run_for(guard, phones, t, 20)
        self.assertEqual((guard.status()["state"], phones.running()), ("critical_floor", set()))
        said["ups.status"] = "OL CHRG"
        self.run_for(guard, phones, t, 90)
        self.assertEqual(phones.running(), {"postgres-db", "vaultwarden"})

    def test_settings_are_sent_to_a_phone_once(self) -> None:
        phones = Phones(a=["whoami"])
        guard = _guard(phones, self.tmp)
        self.run_for(guard, phones, 0, 200)
        self.assertEqual(phones.pushed, ["a/config/power"])

    def test_time_left_and_plan(self) -> None:
        phones = Phones(a=["whoami:heavy", "jotty", "vaultwarden"])
        phones.status["a"] = "DISCHARGING"
        guard = _guard(phones, self.tmp)
        self.assertEqual(guard.preview(phones.snaps()),
                         [{"node_id": "a", "at_once": ["whoami"], "later": ["jotty"], "at_floor": ["vaultwarden"]}])
        guard.tick(phones.snaps(), now=0)
        phones.pct["a"] = 85
        guard.tick(phones.snaps(), now=1800)
        self.assertEqual(guard.status()["monitored_nodes"][0]["minutes_left"], 420)  # 5% per half hour, 70% to go

    def test_attention_names_the_paused_apps(self) -> None:
        phones = Phones(a=["whoami:heavy"])
        phones.status["a"] = "DISCHARGING"
        guard = _guard(phones, self.tmp)
        t = self.run_for(guard, phones, 0, 80)
        item = next(i for i in collect(login_required=True, power=guard.status(), now=t) if i["id"] == "power-cut")
        self.assertIn("whoami", item["detail"])
        self.assertIn("90%", item["detail"])


class SettingsTests(unittest.TestCase):
    def test_turning_it_on_turns_on_all_of_it(self) -> None:
        saved_by_an_old_version = {"enabled": False, "auto_resume_on_recovery": False, "autonomous_shutdown_enabled": False}
        cfg = UpsGuardConfig.merged(saved_by_an_old_version, {"enabled": True})
        self.assertTrue(cfg.auto_resume_on_recovery and cfg.autonomous_shutdown_enabled)
        again = UpsGuardConfig.merged({**cfg.to_dict(), "auto_resume_on_recovery": False}, {"enabled": True})
        self.assertFalse(again.auto_resume_on_recovery)
        self.assertFalse(UpsGuardConfig.from_dict({}).enabled)

    def test_bad_values_are_refused(self) -> None:
        for bad in ({"grace_sec": -1}, {"blackout_share_pct": 0}, {"nut_ups": "http://x"}, {"shed_start_pct": "60"}):
            with self.subTest(bad), self.assertRaises(ValueError):
                UpsGuardConfig.from_dict(bad)
        self.assertEqual(parse_nut_target("ups@localhost"), ("ups", "localhost", 3493))

    def test_ups_server_must_be_on_the_home_network(self) -> None:
        with self.assertRaises(OSError):
            query_nut("ups@8.8.8.8")

    def test_talks_to_a_real_nut_server(self) -> None:
        import socketserver

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                for raw in self.rfile:
                    var = raw.decode().split()[-1]
                    val = {"ups.status": "OB LB", "battery.charge": "17"}[var]
                    self.wfile.write(f'VAR ups {var} "{val}"\n'.encode())

        with socketserver.TCPServer(("127.0.0.1", 0), Handler) as srv:
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            res = MainsProbe().read(f"ups@127.0.0.1:{srv.server_address[1]}", now=0)
            srv.shutdown()
        self.assertEqual((res["on_battery"], res["low"], res["battery_pct"], res["error"]), (True, True, 17, ""))

    def test_reads_a_laptop_charger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for name, files in {"AC": {"type": "Mains", "online": "0"}, "BAT0": {"type": "Battery", "capacity": "44"},
                                "hidpp": {"type": "Battery", "scope": "Device", "capacity": "3"}}.items():
                (Path(td) / name).mkdir()
                for k, v in files.items():
                    (Path(td) / name / k).write_text(v + "\n")
            res = MainsProbe(power_supply_dir=Path(td)).read("", now=0)
            self.assertEqual((res["on_battery"], res["battery_pct"]), (True, 44))
            self.assertIsNone(MainsProbe(power_supply_dir=Path(td) / "none").read("", now=0)["on_battery"])


class PhoneTests(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.dir = Path(td.name)

    def supervisor(self) -> ServiceSupervisor:
        ok = SimpleNamespace(returncode=0, stdout="", stderr="")
        state = SimpleNamespace(node_id="a", lock=threading.RLock(), safety=SafetyConfig(), role="worker")
        sup = ServiceSupervisor(state, state_dir=self.dir, docker_data_root=self.dir / "data", cmd_runner=lambda *_a, **_k: ok)
        sup._container_engine = lambda: SimpleNamespace(argv=lambda a: ["docker", *a], kind="docker", label="Docker")  # type: ignore
        return sup

    def add(self, sup: ServiceSupervisor, name: str, category: str = "notes") -> None:
        manifest = {"name": name, "category": category, "adapters": {"tier3_docker": {}}}
        sup._services[name] = ManagedService(name=name, adapter="tier3_docker", manifest=manifest, desired_state="running",
                                             status="running")
        sup._save_services_locked()

    def test_the_mark_survives_a_reboot_and_only_power_stops_set_it(self) -> None:
        sup = self.supervisor()
        for name, cat in (("jotty", "notes"), ("postgres-db", "databases"), ("whoami", "dev")):
            self.add(sup, name, cat)
        self.assertEqual(sup.service_action("whoami", {"action": "stop"})[0], 200)
        for name in ("jotty", "postgres-db", "whoami"):
            self.assertEqual(sup.service_action(name, {"action": "stop", "reason": "power"})[0], 200)
        again = self.supervisor()
        self.assertEqual(again.power_held(), ["postgres-db", "jotty"])  # databases first; whoami was stopped by its owner
        code, body = again.service_action("whoami", {"action": "power_resume"})
        self.assertEqual((code, body["changed"]), (200, False))
        self.assertEqual(again._services["whoami"].desired_state, "stopped")
        again.service_action("jotty", {"action": "stop"})  # now stopped for good
        self.assertEqual(self.supervisor().power_held(), ["postgres-db"])

    def test_the_app_list_survives_a_half_written_file(self) -> None:
        self.add(self.supervisor(), "jotty")
        (self.dir / "services.json").write_text("")  # what a power cut leaves on some SD cards
        self.assertIn("jotty", self.supervisor()._services)
        self.assertTrue((self.dir / "services.json.damaged").is_file())

    def test_one_engine_process_reports_on_every_app(self) -> None:
        sup = self.supervisor()
        for name in ("jotty", "whoami", "ghost"):
            self.add(sup, name)
        calls: list[list[str]] = []

        def runner(argv: list[str], **_k: Any) -> Any:
            calls.append(argv)
            if len(argv) > 5:  # Docker puts a slash before the name, Podman does not
                return SimpleNamespace(returncode=1, stderr="no such object: pc-app-ghost",
                                       stdout="/pc-app-jotty|running|2|abc\npc-app-whoami|exited|0|def\n")
            return SimpleNamespace(returncode=1, stdout="", stderr="no such object")

        sup._cmd_runner = runner
        self.assertEqual(sup.refresh_docker_statuses(force=True)["succeeded"], 2)
        self.assertEqual([sup._services[n].status for n in ("jotty", "whoami")], ["running", "failed"])
        self.assertEqual(sup._services["jotty"].restarts, 2)
        self.assertFalse(sup._last_inspect_ok["ghost"])
        self.assertEqual([c[-1] for c in calls], ["pc-app-ghost", "pc-app-ghost"])  # all three, then the missing one

    def test_the_phone_recovers_alone_when_the_master_is_gone(self) -> None:
        t = [0.0]
        guard = WorkerAutonomousPowerGuard(UpsGuardConfig(enabled=True), now_fn=lambda: t[0])
        charging = {"battery_pct": 40, "battery_status": "CHARGING"}
        self.assertFalse(guard.resume_due(charging, held=True))
        t[0] = 130.0
        self.assertTrue(guard.resume_due(charging, held=True))
        self.assertFalse(guard.resume_due({**charging, "battery_pct": 9}, held=True))
        self.assertFalse(guard.resume_due({**charging, "battery_status": "DISCHARGING"}, held=True))
        self.assertFalse(guard.resume_due(charging, held=True))  # the power must be steady again first
        guard.record_master_contact(now=300.0)
        t[0] = 310.0
        self.assertFalse(guard.resume_due(charging, held=True))  # the Master is there and decides
        t[0] = 900.0
        guard.record_master_contact()
        self.assertTrue(guard.resume_due(charging, held=True))  # but never leaves apps paused for good

    def test_a_board_without_battery_resumes_only_after_it_rebooted(self) -> None:
        for held_at_start in (True, False):
            t = [0.0]
            guard = WorkerAutonomousPowerGuard(UpsGuardConfig(enabled=True), now_fn=lambda: t[0])
            guard.resume_due({}, held=held_at_start, has_battery=False)
            t[0] = 1000.0
            self.assertEqual(guard.resume_due({}, held=True, has_battery=False), held_at_start)

    def test_last_resort_does_not_wait_for_the_master(self) -> None:
        guard = WorkerAutonomousPowerGuard(UpsGuardConfig(autonomous_shutdown_enabled=True), now_fn=lambda: 0.0)
        stops: list[int] = []
        guard.evaluate({"battery_pct": 9, "battery_status": "DISCHARGING"}, stop_services_fn=lambda: stops.append(9))
        guard.evaluate({"battery_pct": 5, "battery_status": "DISCHARGING"}, stop_services_fn=lambda: stops.append(5))
        self.assertEqual(stops, [5])

    def test_the_phone_keeps_the_masters_settings(self) -> None:
        def state() -> WorkerState:
            return WorkerState(node_id="a", role="worker", auth_token="t" * 24, safety=SafetyConfig(), workdir=self.dir,
                               supervisor_dir=self.dir)

        first = state()
        self.assertFalse(first.autonomous_power_guard.config.enabled)
        code, body = first.apply_power_config({"enabled": True, "autonomous_shutdown_battery_pct": 20})
        self.assertEqual(code, 200)
        cfg = state().autonomous_power_guard.config
        self.assertEqual((cfg.autonomous_shutdown_enabled, cfg.autonomous_shutdown_battery_pct), (True, 20))
        self.assertEqual(body["config"], worker_config_digest(cfg))
        self.assertEqual(first.apply_power_config({"enabled": "yes"})[0], 400)
        self.assertTrue(json.loads((self.dir / "power.json").read_text())["enabled"])


if __name__ == "__main__":
    unittest.main()
