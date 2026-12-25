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
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_worker_start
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
        t.join(5)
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
        deploy.join(5)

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


if __name__ == "__main__":
    unittest.main()
