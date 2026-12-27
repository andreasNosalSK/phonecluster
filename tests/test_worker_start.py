"""The worker answers at once while the apps of a rebooted phone start one after another in the background.

Every `docker run` of the fake engine waits at a gate, so each test decides what happens between two starts.
"""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_app_lifecycle
import test_failover_backups
import test_failover_health
from free_ports import free_port
from phonecluster import supervisor
from phonecluster.app_upgrades import AppUpgradeManager
from phonecluster.config import ClusterConfig, NodeConfig, SafetyConfig
from phonecluster.master import MasterController
from phonecluster.supervisor import ServiceSupervisor
from phonecluster.ups_guard import ClusterUpsGuard, UpsGuardConfig
from phonecluster.worker import WorkerState

REPO = Path(__file__).resolve().parent.parent


def soon(what, why: str = "", timeout: float = 60.0) -> None:
    end = time.monotonic() + timeout
    while not what():
        if time.monotonic() > end:
            raise AssertionError(f"timed out: {why}")
        time.sleep(0.005)


class Engine(test_app_lifecycle.Engine):
    def __init__(self) -> None:
        super().__init__()
        self.gates: dict[str, threading.Event] = {}  # apps whose `docker run` waits
        self.begun: list[str] = []  # apps in the order of their `docker run`
        self.running_now = self.most_at_once = 0

    def __call__(self, argv, **kw):
        args = argv[1:]
        if args[0] == "run":
            app = args[args.index("--name") + 1][len("pc-app-"):]
            self.begun.append(app)
            self.running_now += 1
            self.most_at_once = max(self.most_at_once, self.running_now)
            if app in self.gates:
                self.gates[app].wait(20)
            self.running_now -= 1
        elif args[0] == "stop":
            self.calls.append(args)
            if args[-1] not in self.box:
                return SimpleNamespace(returncode=1, stdout="", stderr=f"No such container: {args[-1]}")
            self.box[args[-1]]["status"] = "exited"
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        elif args[0] == "inspect" and "--type" not in args:  # the status refresh
            rows = [f"/{n}|{c['status']}|0|{c['id']}|0" for n, c in self.box.items() if n in args]
            return SimpleNamespace(returncode=0, stdout="\n".join(rows), stderr="")
        return super().__call__(argv, **kw)


class StartFixture(unittest.TestCase):
    """A phone with `zdb` (a database), `api` and `web`, just rebooted: the containers exist but do not run."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.eng = Engine()
        self.temp: float | None = 30.0
        first = self.worker()
        for name in ("web", "api", "zdb"):
            self.deploy(first, name)
        first.stop()
        self.reboot()

    def reboot(self) -> None:
        for c in self.eng.box.values():
            c["status"] = "exited"
        self.eng.begun.clear()
        self.eng.calls.clear()
        self.sup = self.worker()

    def worker(self) -> ServiceSupervisor:
        state = SimpleNamespace(node_id="n1", on_battery=False, lock=threading.RLock(), safety=SafetyConfig(),
                                get_health=lambda: {"temp_c": self.temp})
        sup = ServiceSupervisor(state, state_dir=self.dir, docker_data_root=self.dir / "data", cmd_runner=self.eng)
        sup._container_engine = lambda: self.eng  # type: ignore[method-assign]
        sup._monitor_loop = sup._status_refresh_loop = lambda: None  # type: ignore[method-assign]
        return sup

    def deploy(self, sup: ServiceSupervisor, name: str, image: str = "", **extra) -> tuple[int, dict]:
        return sup.deploy_service({
            "name": name, "adapter": "tier3_docker", "category": "databases" if name.endswith("db") else "web", "max_ram_mb": 64,
            "adapters": {"tier3_docker": {"image": image or f"{name}:1", "mounts": [{"subpath": "d", "container": "/d"}]}}, **extra})

    def begin(self, *gated: str) -> None:
        """Start in the background; the start of each app in `gated` waits until `go` is called for it."""
        for name in gated:
            gate = self.eng.gates[name] = threading.Event()
            self.addCleanup(gate.set)
        self.addCleanup(self.finish)
        self.sup.start(wait=False)
        if gated:
            soon(lambda: gated[0] in self.eng.begun, f"the start of {gated[0]}")

    def go(self, name: str) -> None:
        self.eng.gates.pop(name).set()

    def finish(self) -> None:
        for name in list(self.eng.gates):
            self.go(name)
        thread = self.sup._start_thread
        if thread is not None:
            thread.join(10)
            self.assertFalse(thread.is_alive())

    def status(self) -> dict[str, str]:
        return {s["name"]: s["status"] for s in self.sup.health_snapshot()["managed_services"]}


class BackgroundStartTests(StartFixture):
    def test_the_worker_reports_what_still_starts_and_keeps_the_order(self) -> None:
        self.begin("zdb")
        snap = self.sup.health_snapshot()
        self.assertEqual({(s["name"], s["status"], s.get("starting")) for s in snap["managed_services"]},
                         {(n, "restarting", True) for n in ("zdb", "api", "web")})
        self.assertEqual(snap["ram_reserved_mb"], 3 * 64)  # or the Master would place another app on it
        self.sup.refresh_docker_statuses(force=True)  # the old containers say "exited", which means nothing now
        self.assertEqual(set(self.status().values()), {"restarting"})
        self.assertTrue(all(s["starting"] for s in self.sup.list_services()))
        self.finish()
        self.assertEqual(self.eng.begun, ["zdb", "api", "web"])
        self.assertEqual(self.eng.most_at_once, 1)
        self.assertEqual(set(self.status().values()), {"running"})
        self.assertFalse([s for s in self.sup.list_services() if "starting" in s])
        self.assertFalse(self.sup.starting())

    def test_apps_that_ran_on_are_not_touched(self) -> None:
        for c in self.eng.box.values():
            c["status"] = "running"
        self.begin()
        self.finish()
        self.assertEqual((self.eng.begun, set(self.eng.verbs())), ([], {"inspect", "image"}))
        self.assertEqual(set(self.status().values()), {"running"})

    def test_an_app_stopped_while_the_engine_is_asked_is_not_taken_over(self) -> None:
        for c in self.eng.box.values():
            c["status"] = "running"
        real, asked = self.eng.__call__, []

        def runner(argv, **kw):
            out = real(argv, **kw)
            if argv[1] == "inspect" and not asked:
                asked.append(1)
                self.assertEqual(self.sup.service_action("web", {"action": "stop"})[0], 200)
                self.assertEqual(self.sup.service_action("api", {"action": "remove"})[0], 200)
            return out

        self.sup._cmd_runner = runner
        self.begin()
        self.finish()
        self.assertEqual(self.status(), {"web": "stopped", "zdb": "running"})
        self.assertEqual(self.eng.begun, [])

    def test_a_start_that_fails_is_tried_once_and_the_others_go_on(self) -> None:
        real = self.sup._start_with_adapter

        def start(name, **kw):
            if name == "api":
                raise RuntimeError("broken settings")
            return real(name, **kw)

        self.sup._start_with_adapter = start  # type: ignore[method-assign]
        with self.assertLogs("phonecluster", "WARNING"):
            self.begin()
            self.finish()
        self.assertEqual(self.status(), {"zdb": "running", "api": "failed", "web": "running"})
        self.assertEqual(self.sup._services["api"].last_error, "broken settings")

    def test_shutting_down_starts_nothing_more(self) -> None:
        self.begin("zdb")
        with mock.patch.object(supervisor, "APP_BUSY_WAIT_SEC", 0.0):
            stopper = threading.Thread(target=self.sup.stop)
            stopper.start()
            soon(self.sup._monitor_stop.is_set)
            self.go("zdb")
            stopper.join(10)
        self.finish()
        self.assertEqual(self.eng.begun, ["zdb"])


class RequestTests(StartFixture):
    """Requests that arrive before the app's turn, or during it."""

    def test_a_stopped_or_removed_app_does_not_start_any_more(self) -> None:
        self.eng.box.pop("pc-app-web")  # "nothing to stop" is no error for an app that only waits
        self.begin("zdb")
        code, reply = self.sup.service_action("web", {"action": "stop"})
        self.assertEqual((code, reply["service"]["status"]), (200, "stopped"), reply)
        self.assertNotIn("starting", reply["service"])
        self.assertEqual(self.sup.service_action("api", {"action": "remove"})[0], 200)
        self.finish()
        self.assertEqual(self.eng.begun, ["zdb"])
        self.assertEqual(self.status(), {"zdb": "running", "web": "stopped"})

    def test_a_stop_during_the_start_wins(self) -> None:
        self.begin("zdb")
        replies = []
        t = threading.Thread(target=lambda: replies.append(self.sup.service_action("zdb", {"action": "stop"})))
        t.start()
        self.finish()
        t.join(10)
        self.assertEqual(replies[0][0], 200)
        self.assertEqual((self.status()["zdb"], self.eng.box["pc-app-zdb"]["status"]), ("stopped", "exited"))

    def test_an_app_started_or_replaced_by_a_request_starts_once(self) -> None:
        self.begin("zdb")
        self.assertEqual(self.sup.service_action("web", {"action": "restart"})[0], 200)
        self.assertEqual(self.deploy(self.sup, "api", "api:2")[0], 200)
        self.finish()
        self.assertEqual(sorted(self.eng.begun), ["api", "web", "zdb"])
        self.assertEqual(self.eng.box["pc-app-api"]["image"], "sha256:api")
        self.assertEqual(self.sup._services["api"].image, "api:2")
        self.assertEqual(set(self.status().values()), {"running"})

    def test_an_app_that_is_removed_and_deployed_again_starts_once(self) -> None:
        self.begin("zdb")
        self.assertEqual(self.sup.service_action("web", {"action": "remove"})[0], 200)
        self.assertEqual(self.deploy(self.sup, "web", "web:2")[0], 200)
        self.finish()
        self.assertEqual(self.eng.begun.count("web"), 1)

    def test_going_back_to_the_previous_version_during_the_start(self) -> None:
        old = self.sup._services["web"].manifest["_deployment_id"]
        code, reply = self.deploy(self.sup, "web", "web:2", upgrade={"from_deployment_id": old, "deployment_id": "b" * 32, "keep_env": []})
        self.assertEqual(code, 200, reply)
        self.reboot()
        self.begin("zdb")
        code, reply = self.sup.service_action("web", {"action": "rollback", "to_deployment_id": old, "deployment_id": "c" * 32})
        self.assertEqual((code, reply["service"]["image"]), (200, "web:1"), reply)
        self.finish()
        self.assertEqual(self.eng.begun.count("web"), 1)
        self.assertEqual(self.sup._services["web"].image, "web:1")

    def test_an_app_whose_new_version_downloads_does_not_hold_up_the_others(self) -> None:
        with mock.patch.object(supervisor, "APP_BUSY_WAIT_SEC", 0.01), self.sup._service_op_lock("zdb"):
            self.begin()
            soon(lambda: self.status()["web"] == "running", "the other apps")
            self.assertEqual(self.eng.begun, ["api", "web"])
            self.assertEqual(self.status()["zdb"], "restarting")
        self.finish()  # nobody started it in the end, so it gets its turn
        self.assertEqual(self.eng.begun, ["api", "web", "zdb"])

    def test_a_restore_waits_for_the_app_that_starts_and_the_next_one_waits_for_the_restore(self) -> None:
        self.begin("zdb")
        with self.assertRaises(TimeoutError), self.sup.starts_paused(wait_sec=0.01):
            self.fail("an app was still starting")
        inside, leave = threading.Event(), threading.Event()
        self.addCleanup(leave.set)

        def restore() -> None:
            with self.sup.starts_paused():
                inside.set()
                leave.wait(10)
                saved = json.loads(self.sup.services_file.read_text())
                new = json.loads(json.dumps(saved["services"][0]))
                new.update(name="beta", manifest={**new["manifest"], "name": "beta", "category": "web"})
                next(s for s in saved["services"] if s["name"] == "web")["desired_state"] = "stopped"
                saved["services"].append(new)
                self.sup.services_file.write_text(json.dumps(saved))
                self.sup.reconcile_from_disk()

        t = threading.Thread(target=restore)
        t.start()
        soon(lambda: self.sup._start_pauses == 1)
        self.go("zdb")
        self.assertTrue(inside.wait(10))
        self.assertEqual(self.eng.begun, ["zdb"])
        leave.set()
        t.join(10)
        self.finish()
        # The app that came with the backup lines up with the ones that still wait.
        self.assertEqual(self.eng.begun, ["zdb", "api", "beta"])
        self.assertEqual(self.status()["web"], "stopped")

    def test_the_status_check_of_an_upgrade_is_told_to_wait(self) -> None:
        self.begin("zdb")
        check = self.sup.service_action("web", {"action": "check"})[1]["check"]
        self.assertEqual((check["state"], bool(check["paused"])), ("restarting", True))
        self.finish()
        self.assertNotIn("paused", self.sup.service_action("web", {"action": "check"})[1]["check"])


class ProtectionTests(StartFixture):
    """Heat, battery and power cuts count from the first moment."""

    def heavy(self) -> None:
        for name in ("api", "web"):
            self.sup._services[name].thermal_pausable = True

    def test_a_hot_phone_does_not_start_the_apps_that_may_be_paused(self) -> None:
        self.heavy()
        self.temp = 80.0
        self.begin()
        self.finish()
        self.assertEqual(self.eng.begun, ["zdb"])
        self.assertEqual(self.status(), {"zdb": "running", "api": "thermal_paused", "web": "thermal_paused"})
        self.temp = 25.0
        self.assertEqual(sorted(self.sup.check_thermal_once()["resumed"]), ["api", "web"])
        self.assertEqual(set(self.status().values()), {"running"})

    def test_the_heat_check_pauses_waiting_apps_and_does_not_wait_for_the_one_that_starts(self) -> None:
        self.heavy()
        self.sup._services["zdb"].thermal_pausable = True
        self.eng.box.pop("pc-app-web")
        self.begin("zdb")
        self.assertEqual(sorted(self.sup.check_thermal_once(80.0)["paused"]), ["api", "web"])
        self.finish()
        self.assertEqual(self.eng.begun, ["zdb"])
        self.assertEqual(self.sup.check_thermal_once(80.0)["paused"], ["zdb"])

    def test_a_power_cut_pauses_a_waiting_app_and_the_power_brings_it_back(self) -> None:
        self.eng.box.pop("pc-app-web")
        self.begin("zdb")
        self.assertEqual(self.sup.service_action("web", {"action": "stop", "reason": "power"})[0], 200)
        self.finish()
        self.assertEqual((self.sup.power_held(), self.eng.begun), (["web"], ["zdb", "api"]))
        self.assertTrue(self.sup.service_action("web", {"action": "power_resume"})[1]["ok"])
        self.assertEqual(self.status()["web"], "running")

    def test_the_empty_battery_stop_catches_every_waiting_app(self) -> None:
        self.begin("zdb")
        with self.sup.starts_paused(wait_sec=0):  # does not wait for zdb
            for name in ("web", "api"):
                self.assertEqual(self.sup.service_action(name, {"action": "stop", "reason": "power"})[0], 200)
            self.go("zdb")
            self.assertEqual(self.sup.service_action("zdb", {"action": "stop", "reason": "power"})[0], 200)
        self.finish()
        self.assertEqual(self.eng.begun, ["zdb"])
        self.assertEqual(set(self.status().values()), {"stopped"})

    def test_apps_paused_by_a_power_cut_come_back_after_the_others(self) -> None:
        held = SimpleNamespace(power_held=lambda: ["web"], starting=lambda: True)
        state = SimpleNamespace(supervisor=held, _power_resume_thread=None,
                                autonomous_power_guard=SimpleNamespace(resume_due=lambda *_a, **_k: True))
        with mock.patch("phonecluster.worker.threading.Thread") as thread:
            WorkerState.resume_after_power_cut(state, {}, has_battery=True)  # type: ignore[arg-type]
            thread.assert_not_called()
            held.starting = lambda: False
            WorkerState.resume_after_power_cut(state, {}, has_battery=True)  # type: ignore[arg-type]
            thread.assert_called_once()


class MasterViewTests(StartFixture):
    """What the Master makes of an app that still waits."""

    def test_secrets_are_asked_for_after_the_turn_of_an_app(self) -> None:
        svc = self.sup._services["web"]
        svc.secret_refs = ["token"]
        self.begin("zdb")
        self.assertEqual(self.sup.health_snapshot()["needs_secret_hydration"], [])

    def test_an_upgrade_neither_accepts_nor_undoes_the_new_version(self) -> None:
        self.begin("zdb")
        dep = self.sup._services["web"].manifest["_deployment_id"]
        clock = [0.0]
        ctrl = SimpleNamespace(apps=SimpleNamespace(
            _worker_request=lambda _n, _m, _p, payload=None, **_k: self.sup.service_action("web", payload)))
        up = AppUpgradeManager(ctrl, sleep=lambda s: clock.__setitem__(0, clock[0] + s), clock=lambda: clock[0], now=lambda: clock[0])
        state, why = up._wait_ready(SimpleNamespace(id="n1"), "web", dep, {"modern": True}, {}, 60.0)
        self.assertEqual(state, "unknown", why)  # "bad" would bring the old version back

    def test_a_power_cut_pauses_it_like_a_running_app(self) -> None:
        self.begin("zdb")
        rows = [{**s, "node_id": "n1"} for s in self.sup.health_snapshot()["managed_services"]]
        battery = [{"node_id": "n1", "status": "DISCHARGING", "battery_pct": 1}]
        guard = ClusterUpsGuard.__new__(ClusterUpsGuard)
        guard._shed_apps, guard._retry_after = [], {}
        guard._is_stateful = lambda _svc: False  # type: ignore[method-assign]
        plan = guard._plan_stops(UpsGuardConfig(enabled=True), rows, battery, 1, {}, 0.0)
        self.assertEqual({p["name"] for p in plan}, {"api", "web", "zdb"})


class FailoverViewTests(test_failover_backups.ClusterFixture):
    go_down = test_failover_backups.FailoverTests.go_down
    _waiting = test_failover_health.FailoverHealthTests._waiting

    def test_a_phone_that_returns_with_apps_still_starting(self) -> None:
        """No copy elsewhere, and the incident closes when the app runs."""
        dep = self._waiting()
        svc = self.cluster.services["w1"]["db"]
        svc.update(status="restarting", starting=True)
        self.poll(20)
        self.assertIn("db", self.fo_state()["pending"])
        self.assertEqual(self.record("db")["node_id"], "w1")
        self.assertNotIn("db", self.cluster.services["w2"])
        self.assertFalse([c for c in self.cluster.calls if c[1] == "POST"])
        self.assertEqual(svc["deployment_id"], dep)
        svc.pop("starting")
        svc["status"] = "running"
        self.poll(2)
        self.assertNotIn("db", self.fo_state()["pending"])


CHILD = """
import sys, threading
from pathlib import Path
sys.path.insert(0, sys.argv[1] + "/tests")
import test_worker_start as t
from phonecluster import supervisor, worker
supervisor.APP_BUSY_WAIT_SEC = 0.0
state = worker.WorkerState(node_id="n1", role="worker", auth_token="local-test-token-0123456789", safety=t.SafetyConfig(),
                           supervisor_dir=Path(sys.argv[2]), workdir=Path(sys.argv[2]))
eng = t.Engine()
class NeverOpened(threading.Event):
    def wait(self, timeout=None):
        Path(sys.argv[2], "zdb-begun").touch()
        return super().wait(timeout)
eng.gates["zdb"] = NeverOpened()
state.supervisor.docker_data_root = Path(sys.argv[2]) / "data"
state.supervisor._cmd_runner = eng
state.supervisor._container_engine = lambda: eng
worker.serve_worker("127.0.0.1", int(sys.argv[3]), state)
print("left cleanly", eng.begun, flush=True)
"""


class WholeWorkerTests(StartFixture):
    def test_it_answers_during_the_first_start_and_stops_when_told_to(self) -> None:
        port = free_port()
        env = {**os.environ, "HOME": str(self.dir), "PYTHONPATH": str(REPO), "PHONECLUSTER_NO_BOOT_SETUP": "1"}
        proc = subprocess.Popen([sys.executable, "-c", CHILD, str(REPO), str(self.dir), str(port)], env=env, cwd=str(self.dir),
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            node = NodeConfig(id="n1", host="127.0.0.1", worker_port=port, tier=3)
            ctrl = MasterController(ClusterConfig("c", "local-test-token-0123456789", [node]))
            snaps = []

            def online() -> bool:
                with contextlib.redirect_stderr(None):
                    snaps.append(ctrl.check_node_health(node))
                return snaps[-1].online

            soon(online, "an answer", 30.0)
            self.assertEqual({s["name"]: s["status"] for s in snaps[-1].health["managed_services"]},
                             {n: "restarting" for n in ("api", "web", "zdb")})
            soon((self.dir / "zdb-begun").exists, "the start of the database", 60.0)
            proc.send_signal(signal.SIGTERM)
            out, err = proc.communicate(timeout=180)
        finally:
            proc.kill()
            proc.wait()
        self.assertEqual((proc.returncode, out.strip()), (0, "left cleanly ['zdb']"), err[-2000:])


if __name__ == "__main__":
    unittest.main()
