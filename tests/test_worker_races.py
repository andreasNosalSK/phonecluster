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


if __name__ == "__main__":
    unittest.main()
