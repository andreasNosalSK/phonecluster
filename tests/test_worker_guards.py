"""The worker's own protections: empty battery, strangers on its port, a changed certificate, odd log lines."""

from __future__ import annotations

import os
import signal
import socket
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
from phonecluster import log_stream, supervisor, telemetry, worker, workertls
from phonecluster.config import SafetyConfig
from phonecluster.ups_guard import UpsGuardConfig
from phonecluster.worker import BatteryGuardLoop, WorkerHTTPServer, WorkerState
from test_worker_start import soon


class EmptyBatteryTests(test_worker_start.StartFixture):
    def setUp(self) -> None:
        super().setUp()
        self.health = {"battery_pct": 3, "battery_status": "DISCHARGING", "battery_health": "GOOD", "temp_c": 30.0,
                       "has_battery": True}
        self.state = WorkerState("n1", "worker", "tok-12345678", SafetyConfig(), health_provider=lambda: dict(self.health))
        self.state.supervisor = self.sup
        self.state.autonomous_power_guard.apply_config(
            UpsGuardConfig(autonomous_shutdown_enabled=True, auto_resume_on_recovery=True, resume_stagger_sec=0))
        self.sup.start()

    def test_an_app_that_is_being_deployed_does_not_keep_the_others_from_stopping(self) -> None:
        guard = BatteryGuardLoop(self.state, threading.Event())
        lock = self.sup._service_op_lock("api")  # as a deploy holds it while the new image downloads
        lock.acquire()
        t = threading.Thread(target=guard.check_once, daemon=True)
        t.start()
        try:
            soon(lambda: self.status()["web"] == self.status()["zdb"] == "stopped", "the apps that nobody works on")
        finally:
            lock.release()
            t.join(10)
        self.assertEqual(set(self.status().values()), {"stopped"})

    def test_apps_stay_off_when_the_power_goes_again_while_they_start(self) -> None:
        for name in ("api", "web", "zdb"):
            self.sup.service_action(name, {"action": "stop", "reason": "power"})
        self.health["battery_status"] = "CHARGING"
        guard, real, started = BatteryGuardLoop(self.state, threading.Event()), self.sup.service_action, []

        def action(name: str, payload: dict):
            if payload["action"] == "power_resume":
                started.append(name)
                self.health["battery_status"] = "DISCHARGING"  # the power goes while the first app starts
                guard.check_once()
            return real(name, payload)

        with mock.patch.object(self.state.autonomous_power_guard, "resume_due", return_value=True), \
                mock.patch.object(self.sup, "service_action", action):
            guard.check_once()
            self.state._power_resume_thread.join(10)
        self.assertEqual(started, ["zdb"])


if __name__ == "__main__":
    unittest.main()
