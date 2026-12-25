"""Upgrades of deployed apps: the phone's side, the Master's steps, going back, CLI and API.

The Master talks to a real `ServiceSupervisor` in this process; only its container engine is a fake. Time is
injected, so nothing sleeps.
"""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import app_upgrades, supervisor
from phonecluster.app_upgrades import AppUpgradeManager, UpgradeRefused, compare_images
from phonecluster.apps import validate_profile
from phonecluster.config import ClusterConfig, IngressRouteConfig, NodeConfig, load_config, save_config
from phonecluster.master import MasterController, NodeSnapshot
from phonecluster.state_vault import create_worker_state_snapshot
from phonecluster.supervisor import SERVICE_FEATURES, ServiceSupervisor

PASSWORD = "hunter2-only-on-the-phone"


class Engine:
    """A container engine that keeps its containers in a dict. `images` says how each image behaves."""

    label = kind = "docker"
    passes_process_env = True
    socket_path = ""

    def __init__(self) -> None:
        self.here: set[str] = set()
        self.calls: list[str] = []
        self.containers: dict[str, dict] = {}
        self.behaviour: dict[str, dict] = {}
        self.pull_error = ""
        self.gate = threading.Event()
        self.gate.set()

    def argv(self, args: list[str]) -> list[str]:
        return ["docker", *args]

    def __call__(self, argv, **kw):
        verb, last = argv[1], argv[-1]
        out = SimpleNamespace(returncode=0, stdout="c0ffee", stderr="")
        if verb == "image":
            out.returncode = 0 if last in self.here else 1
        elif verb == "pull":
            self.calls.append(f"pull {last}")
            self.gate.wait(5)
            if self.pull_error:
                return SimpleNamespace(returncode=1, stdout="", stderr=self.pull_error)
            self.here.add(last)
        elif verb == "run":
            name = argv[argv.index("--name") + 1]
            image = next(a for a in argv if a in self.here)
            how = {"state": "running", "restarts": 0, "health": "", "answers": True, **self.behaviour.get(image, {})}
            self.calls.append(f"run {image}")
            if how.get("run_error"):
                return SimpleNamespace(returncode=125, stdout="", stderr=how["run_error"])
            self.containers[name] = {"image": image, "argv": argv, **how}
        elif verb in ("stop", "rm"):
            self.calls.append(verb)
            self.containers.pop(last, None)
        elif verb == "inspect" and "--type" in argv and last in self.containers:
            c = self.containers[last]
            out.stdout = f"{c['state']}|{c['restarts']}|{c['health']}"
        elif verb == "inspect":
            out.returncode = 1
        return out


def payload(image: str, **extra) -> dict:
    return {"name": "web", "adapter": "tier3_docker", "adapters": {"tier3_docker": {"image": image}}, **extra}


class WorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.eng = Engine()
        self.sup = self.start()

    def start(self) -> ServiceSupervisor:
        sup = ServiceSupervisor(SimpleNamespace(node_id="n1", on_battery=False), state_dir=self.dir,
                                docker_data_root=self.dir / "data", cmd_runner=self.eng)
        sup._container_engine = lambda: self.eng  # type: ignore[method-assign]
        return sup

    def upgrade(self, image: str, old: str, new: str = "b" * 32, *, keep=(), known=(), **extra):
        return self.sup.deploy_service(payload(image, upgrade={
            "from_deployment_id": old, "deployment_id": new, "keep_env": None if keep is None else list(keep), "known_env": list(known)}, **extra))

    def first(self, **extra) -> str:
        code, reply = self.sup.deploy_service(payload("web:1", **extra))
        self.assertEqual(code, 200, reply)
        return reply["service"]["deployment_id"]

    def test_an_upgrade_keeps_the_old_definition_and_rollback_returns_to_it(self) -> None:
        old = self.first(env={"TZ": "UTC", "DB_PASSWORD": PASSWORD}, user_note="old")
        code, reply = self.upgrade("web:2", old, keep=["DB_PASSWORD"], env={"TZ": "CET"})
        self.assertEqual((code, reply["service"]["kept_env"]), (200, ["DB_PASSWORD"]), reply)
        self.assertNotIn(PASSWORD, json.dumps(reply))
        self.assertEqual(self.sup._services["web"].env, {"TZ": "CET", "DB_PASSWORD": PASSWORD})
        self.assertEqual(reply["service"]["previous"], {"deployment_id": old, "image": "web:1"})
        self.assertNotIn("upgrade", self.sup._services["web"].manifest)
        self.assertEqual(stat.S_IMODE(self.sup.services_file.stat().st_mode), 0o600)

        self.sup = self.start()  # a restarted worker still has it
        ask = {"action": "rollback", "if_deployment_id": "b" * 32, "to_deployment_id": old, "deployment_id": "c" * 32}
        self.assertEqual(self.sup.service_action("web", {**ask, "to_deployment_id": "other"})[0], 409)
        self.assertEqual(self.sup.service_action("web", {**ask, "deployment_id": "short"})[0], 400)
        self.assertEqual(self.sup.service_action("web", {**ask, "if_deployment_id": old})[0], 409)
        code, reply = self.sup.service_action("web", ask)
        self.assertEqual(code, 200, reply)
        svc = self.sup._services["web"]
        self.assertEqual((svc.image, svc.env, svc.manifest["user_note"]), ("web:1", {"TZ": "UTC", "DB_PASSWORD": PASSWORD}, "old"))
        self.assertEqual(reply["service"]["deployment_id"], "c" * 32)
        self.assertNotIn("previous", reply["service"])
        self.assertEqual(self.sup.service_action("web", {**ask, "if_deployment_id": "c" * 32})[0], 409)  # used up
        self.assertNotIn("previous", json.loads(self.sup.services_file.read_text()))

    def test_an_upgrade_of_another_deployment_or_without_its_password_changes_nothing(self) -> None:
        old = self.first()
        self.eng.calls.clear()
        self.assertEqual(self.upgrade("web:2", "another")[0], 409)
        code, reply = self.upgrade("web:2", old, keep=["DB_PASSWORD"])
        self.assertEqual((code, "DB_PASSWORD" in reply["error"]), (409, True))
        for bad in ({"deployment_id": "x"}, {"keep_env": "all"}, {"from_deployment_id": 3}):
            ask = {"from_deployment_id": old, "deployment_id": "b" * 32, "keep_env": [], **bad}
            self.assertEqual(self.sup.deploy_service(payload("web:2", upgrade=ask))[0], 400, bad)
        self.assertEqual(self.eng.calls, [])

    def test_unknown_passwords_of_an_older_deployment_are_kept(self) -> None:
        old = self.first(env={"DB_PASSWORD": PASSWORD, "API_KEY": "made-by-master", "HTTP_PROXY": "http://u:p@m:1", "TZ": "UTC"})
        code, reply = self.upgrade("web:2", old, keep=None, known=["API_KEY"], env={"DB_PASSWORD": "from-the-profile", "API_KEY": "new"})
        self.assertEqual((code, reply["service"]["kept_env"]), (200, ["DB_PASSWORD"]))
        self.assertEqual(self.sup._services["web"].env, {"DB_PASSWORD": PASSWORD, "API_KEY": "new"})

    def test_a_deploy_or_removal_forgets_the_previous_definition(self) -> None:
        self.upgrade("web:2", self.first())
        self.assertIn("web", self.sup._previous)
        self.sup.deploy_service(payload("web:3"))
        self.assertEqual(self.sup._previous, {})
        self.upgrade("web:4", self.sup._services["web"].manifest["_deployment_id"])
        self.assertEqual(self.sup.service_action("web", {"action": "remove"})[0], 200)
        self.assertEqual(self.sup._previous, {})

    def test_a_failed_download_keeps_the_running_version(self) -> None:
        old = self.first()
        self.eng.calls.clear()
        self.eng.pull_error = "manifest unknown"
        self.assertEqual(self.upgrade("web:2", old)[0], 500)
        self.assertEqual((self.eng.calls, self.sup._services["web"].image, self.sup._previous), (["pull web:2"], "web:1", {}))

    def test_check_reports_what_the_engine_and_the_port_say(self) -> None:
        self.first(ports=[{"proto": "tcp", "internal": 80, "expose": 18080}])
        self.eng.containers["pc-app-web"].update(restarts=2, health="starting")
        with mock.patch.object(supervisor, "_answers", return_value=False) as probe:
            code, reply = self.sup.service_action("web", {"action": "check"})
        probe.assert_called_once_with(18080)
        self.assertEqual(code, 200)
        self.assertEqual({k: reply["check"][k] for k in ("state", "restarts", "health", "port")},
                         {"state": "running", "restarts": 2, "health": "starting", "port": {"port": 18080, "answers": False}})
        self.eng.containers.clear()
        self.assertEqual(self.sup.service_action("web", {"action": "check"})[1]["check"]["state"], "missing")
        self.sup.service_action("web", {"action": "stop"})
        self.assertEqual(self.sup.service_action("web", {"action": "check"})[1]["check"]["paused"], "stopped by hand")

    def test_a_port_that_drops_connections_at_once_does_not_answer(self) -> None:
        import socket

        with socket.create_server(("127.0.0.1", 0)) as srv:
            port = srv.getsockname()[1]
            held: list = []

            def serve() -> None:
                srv.accept()[0].close()
                held.append(srv.accept()[0])

            t = threading.Thread(target=serve, daemon=True)
            t.start()
            self.assertFalse(supervisor._answers(port, 2.0))
            self.assertTrue(supervisor._answers(port, 0.2))
            t.join(5)
            for s in held:
                s.close()
        self.assertFalse(supervisor._answers(port))

    def test_prefetch_can_wait_and_says_how_it_went(self) -> None:
        def ask(wait=5, image="web:1"):
            code, reply = self.sup.prefetch_images({"images": [image], "wait_sec": wait})
            self.assertEqual(code, 200)
            return reply["images"][image]

        self.eng.gate.clear()
        self.assertEqual(ask(0), {"state": "downloading"})
        self.eng.gate.set()
        self.assertEqual(ask(), {"state": "present"})
        self.eng.pull_error = "manifest unknown"
        self.assertEqual(ask(image="web:9"), {"state": "error", "error": "manifest unknown"})
        # A download that fails between two questions is reported once and then tried again.
        self.eng.gate.clear()
        self.assertEqual(ask(0, "web:9"), {"state": "downloading"})
        pull = self.sup._pulls["web:9"]
        self.eng.gate.set()
        self.assertTrue(pull.done.wait(5))
        pulls = len(self.eng.calls)
        self.assertEqual((ask(image="web:9")["state"], len(self.eng.calls)), ("error", pulls))
        self.eng.pull_error = ""
        self.assertEqual(ask(image="web:9"), {"state": "present"})
        self.sup.worker_state.on_battery = True
        self.assertEqual(ask()["state"], "error")
        for bad in (-1, 61, "5", True):
            self.assertEqual(self.sup.prefetch_images({"images": ["web:1"], "wait_sec": bad})[0], 400, bad)


if __name__ == "__main__":
    unittest.main()
