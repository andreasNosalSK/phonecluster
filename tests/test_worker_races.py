"""What a worker's apps do when two things happen at once, or when the phone runs short of something."""

from __future__ import annotations

import errno
import os
import signal
import socket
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

import test_worker_start
from free_ports import free_port
from phonecluster import supervisor
from phonecluster.config import SafetyConfig
from phonecluster.supervisor import HOSTS_ENV, ServiceSupervisor
from test_worker_start import soon


class HotPhoneTests(test_worker_start.StartFixture):
    def running(self, *names: str) -> None:
        for name in names:
            self.deploy(self.sup, name, thermal_pausable=True)

    def check(self, temp: float) -> dict:
        """One round of the heat monitor, which must not hang."""
        out: list[dict] = []
        t = threading.Thread(target=lambda: out.append(self.sup.check_thermal_once(temp)), daemon=True)
        t.start()
        t.join(20.0)
        self.assertTrue(out, "the heat check waits for an app that somebody else works on")
        return out[0]

    def test_an_app_that_is_being_deployed_does_not_keep_the_others_running_hot(self) -> None:
        self.running("api", "web")
        with self.sup._service_op_lock("api"):  # as a deploy holds it while the new image downloads
            self.assertEqual(self.check(99.0)["paused"], ["web"])
        self.assertEqual(self.check(99.0)["paused"], ["api"])

    def test_an_app_that_is_being_deployed_does_not_keep_the_others_paused(self) -> None:
        self.running("api", "web")
        self.check(99.0)
        with self.sup._service_op_lock("api"):
            self.assertEqual(self.check(20.0)["resumed"], ["web"])

    def test_secrets_from_the_master_do_not_start_an_app_that_heat_paused(self) -> None:
        self.deploy(self.sup, "web", thermal_pausable=True, secret_env={"TOKEN": "a"}, secret_refs=["tok"])
        self.check(99.0)
        self.assertEqual(self.status()["web"], "thermal_paused")
        self.assertEqual(self.sup.health_snapshot()["needs_secret_hydration"], [])
        self.eng.begun.clear()
        code, body = self.sup.hydrate_service_secrets("web", {"TOKEN": "b"})
        self.assertEqual((code, body["ok"], body["recreated"]), (200, True, False))
        self.assertEqual((self.eng.begun, self.status()["web"]), ([], "thermal_paused"))
        self.assertEqual(self.check(20.0)["resumed"], ["web"])
        self.assertEqual(self.sup._services["web"]._runtime_secret_env, {"TOKEN": "b"})

    def test_secrets_from_the_master_do_not_start_an_app_that_was_stopped_meanwhile(self) -> None:
        self.deploy(self.sup, "web", secret_env={"TOKEN": "a"}, secret_refs=["tok"])
        self.sup.service_action("web", {"action": "stop", "reason": "power"})
        self.eng.begun.clear()
        self.sup.hydrate_service_secrets("web", {"TOKEN": "b"})
        self.assertEqual((self.eng.begun, self.status()["web"]), ([], "stopped"))


class ReloadTests(test_worker_start.StartFixture):
    def test_a_reload_leaves_an_app_alone_that_is_being_deployed(self) -> None:
        gate = self.eng.gates["web"] = threading.Event()
        self.addCleanup(gate.set)
        deploy = threading.Thread(target=self.deploy, args=(self.sup, "web", "web:2"), daemon=True)
        deploy.start()
        soon(lambda: "web" in self.eng.begun, "the deploy")
        with mock.patch.object(supervisor, "APP_BUSY_WAIT_SEC", 0.05):
            t = threading.Thread(target=self.sup.reconcile_from_disk, daemon=True)
            t.start()
            soon(lambda: not t.is_alive() or self.eng.begun.count("web") > 1, "the reload")
        self.assertEqual(self.eng.begun.count("web"), 1, "two starts of one app at the same time")
        gate.set()
        deploy.join(20.0)

    def test_a_reload_does_not_start_an_app_that_was_stopped_meanwhile(self) -> None:
        real = self.sup._start_service_internal

        def start(name: str, **kw):
            if name == "api":  # the first one to start; meanwhile somebody stops the next
                self.sup.service_action("web", {"action": "stop"})
            return real(name, **kw)

        with mock.patch.object(self.sup, "_start_service_internal", start):
            for name in ("api", "web", "zdb"):
                self.sup._services[name].status = "stopped"
            self.sup._services = {n: self.sup._services[n] for n in ("api", "web", "zdb")}
            self.sup.reconcile_from_disk()
        self.assertEqual(self.eng.begun, ["api", "zdb"])


class HostNameTests(test_worker_start.StartFixture):
    """Apps made by `pc apps split` name the phones of their other parts."""

    def deploy_split(self) -> None:
        with mock.patch.object(supervisor.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("192.0.2.7", 0))]):
            self.assertEqual(self.deploy(self.sup, "web", env={HOSTS_ENV: "db=phone4.lan"})[0], 200)

    def test_a_router_that_still_starts_does_not_cost_the_running_app(self) -> None:
        self.deploy_split()
        before = self.eng.box["pc-app-web"]["id"]
        with mock.patch.object(supervisor.socket, "getaddrinfo", side_effect=OSError("no DNS yet")):
            code, body = self.sup.service_action("web", {"action": "start"})
        self.assertEqual(code, 500)
        self.assertIn("phone4.lan", body["error"])
        self.assertEqual(self.eng.box["pc-app-web"]["id"], before)

    def test_an_unknown_name_does_not_restart_the_other_apps(self) -> None:
        for name in ("api", "zdb"):
            self.deploy(self.sup, name)
        self.deploy_split()
        self.sup.stop()
        self.eng.begun.clear()
        self.sup = self.worker()
        with mock.patch.object(supervisor.socket, "getaddrinfo", side_effect=OSError("no DNS yet")):
            self.sup.start()
        self.assertEqual(self.eng.begun, [])

    def test_the_worker_answers_while_a_name_is_looked_up(self) -> None:
        self.deploy_split()
        self.sup.stop()
        self.sup = self.worker()
        asked, go = threading.Event(), threading.Event()
        self.addCleanup(go.set)

        def slow(*_a, **_k):
            asked.set()
            go.wait(20)
            return [(2, 1, 6, "", ("192.0.2.7", 0))]

        with mock.patch.object(supervisor.socket, "getaddrinfo", slow):
            self.addCleanup(self.finish)
            self.sup.start(wait=False)
            self.assertTrue(asked.wait(20.0))
            t = threading.Thread(target=self.sup.health_snapshot, daemon=True)
            t.start()
            t.join(20.0)
            hangs = t.is_alive()
            go.set()
            self.finish()
        self.assertFalse(hangs, "a health request waits for DNS")

    def test_a_failed_start_closes_the_port_guards_again(self) -> None:
        port = free_port()
        ports = [{"proto": "tcp", "internal": 80, "expose": port, "allow_from": ["192.0.2.1"]}]
        with mock.patch.object(supervisor.socket, "getaddrinfo", side_effect=OSError("no DNS yet")):
            code, body = self.deploy(self.sup, "web", ports=ports, env={HOSTS_ENV: "db=phone4.lan"})
        self.assertEqual(code, 500, body)
        with socket.socket() as s:
            self.assertNotEqual(s.connect_ex(("127.0.0.1", port)), 0, "nobody owns this open port any more")


class ProcessTests(unittest.TestCase):
    """Apps that are plain processes (Tier 1 and 2)."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        state = SimpleNamespace(node_id="n1", on_battery=False, lock=threading.RLock(), safety=SafetyConfig(),
                                get_health=lambda: {"temp_c": 30.0})
        self.sup = ServiceSupervisor(state, state_dir=self.dir, docker_data_root=self.dir / "data")
        self.addCleanup(self.sup.stop)

    def deploy(self, cmd: str) -> tuple[int, dict]:
        return self.sup.deploy_service({"name": "web", "adapter": "tier1_termux", "adapters": {"tier1_termux": {"start_cmd": cmd}}})

    def child(self) -> int:
        pid_file = self.dir / "services" / "web" / "pid"
        soon(lambda: pid_file.is_file() and pid_file.read_text().strip(), "the app's own process")
        pid = int(pid_file.read_text())
        self.addCleanup(self.kill, pid)
        # The app can be quicker than the worker, which notes the new process only after it began.
        soon(lambda: self.sup._procs.get("web") is not None, "the worker's note of the process")
        return pid

    @staticmethod
    def kill(pid: int) -> None:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass

    def test_stop_also_ends_an_app_whose_start_script_is_gone(self) -> None:
        self.deploy("sleep 300 & echo $! > pid")
        pid = self.child()
        soon(lambda: self.sup._procs["web"].poll() is not None, "the start script")
        self.sup.service_action("web", {"action": "stop"})
        self.assertEqual(supervisor._process_start(pid), "", "stopped, but still running")

    def test_stop_ends_an_app_that_ignores_the_request(self) -> None:
        self.deploy("(trap '' TERM; echo ready > ready; while :; do sleep 1; done) & echo $! > pid; wait")
        pid = self.child()
        soon((self.dir / "services" / "web" / "ready").is_file, "the app")
        with mock.patch.object(supervisor, "GROUP_STOP_SEC", 0.2):
            self.sup.service_action("web", {"action": "stop"})
        self.assertEqual(supervisor._process_start(pid), "", "stopped, but still running")

    def test_an_app_that_runs_without_a_shell_gets_the_same_time_to_save(self) -> None:
        self.deploy("trap '' TERM; echo $$ > pid; while :; do sleep 0.2; done")
        pid = self.child()
        waited = {}
        for category, name, seconds in (("tools", "GROUP_STOP_SEC", 0.3), ("gaming", "GAME_STOP_SEC", 3.5)):
            self.sup._services["web"].manifest["category"] = category
            with mock.patch.object(supervisor, name, seconds):
                began = time.monotonic()
                self.sup.service_action("web", {"action": "stop"})
                waited[category] = time.monotonic() - began
            self.assertEqual(supervisor._process_start(pid), "")
            if category == "tools":
                (self.dir / "services" / "web" / "pid").unlink()
                self.sup.service_action("web", {"action": "start"})
                pid = self.child()
        self.assertGreaterEqual(waited["tools"], 0.3)
        self.assertGreaterEqual(waited["gaming"], 3.5)  # it had a fixed 3 seconds, whatever the limit was

    def test_an_app_comes_back_after_the_phone_was_short_of_memory(self) -> None:
        real, failed = subprocess.Popen, []

        def popen(*a, **kw):
            if len(failed) < 2:
                failed.append(1)
                raise OSError(errno.EAGAIN, "Resource temporarily unavailable")
            return real(*a, **kw)

        with mock.patch.object(supervisor.subprocess, "Popen", popen), \
                mock.patch.object(supervisor, "BACKOFF_STEPS_SEC", (0.01,)):
            self.deploy("echo $$ > pid; exec sleep 300")
            self.child()
        self.assertEqual(self.sup._services["web"].status, "running")

    def test_a_download_can_be_tried_again_after_the_phone_was_short_of_processes(self) -> None:
        eng = SimpleNamespace(argv=lambda args: ["engine", *args])
        self.sup._cmd_runner = lambda *_a, **_k: SimpleNamespace(returncode=0, stdout="", stderr="")
        self.sup._container_engine = lambda: eng  # type: ignore[method-assign]
        self.sup._image_present = lambda *_a: False  # type: ignore[method-assign]
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            for ask in (lambda: self.sup._pull(eng, "a:1"), lambda: self.sup.prefetch_images({"images": ["b:1"]})):
                try:
                    ask()
                except RuntimeError:
                    pass
        self.assertTrue(self.sup._pull(eng, "a:1").done.wait(20.0), "the download never ends")
        self.sup.prefetch_images({"images": ["b:1"]})
        soon(lambda: self.sup._prefetch_thread is None and not self.sup._prefetch_queue, "the download ahead of time")

    def test_an_app_without_a_thread_is_not_shown_as_running(self) -> None:
        self.deploy("exec sleep 300")
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            try:
                self.sup.service_action("web", {"action": "restart"})
            except RuntimeError:
                pass
            self.assertEqual(self.sup._services["web"].status, "failed")
            self.sup.service_action("web", {"action": "remove"})
            code, _ = self.deploy("exec sleep 300")
        self.assertEqual((code, self.sup._services), (500, {}), "an app that is new is not kept either")

    def test_nothing_starts_any_more_once_the_worker_stops(self) -> None:
        self.sup.stop()
        code, body = self.deploy("echo $$ > pid; exec sleep 300")
        self.assertEqual(code, 500, body)
        self.assertEqual(self.sup._threads, {})


if __name__ == "__main__":
    unittest.main()
