"""The services PhoneCluster ships must sleep while nothing happens, and stop when told to."""

from __future__ import annotations

import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

APPS_DIR = Path(__file__).resolve().parent.parent / "scripts" / "apps"
SERVICES = (
    "air_quality_hub", "canbus_analyzer", "dsp_workbench", "printfarm_ai_node", "printfarm_fleet_ai",
    "printfarm_hub", "tuya_local_bridge", "usb_pm_sds011_bridge", "vibration_fft_service",
)
LOOPBACK_MAIN = (
    "import runpy, socketserver, sys\n"
    "real = socketserver.TCPServer.server_bind\n"
    "def bind(self):\n"
    "    self.server_address = ('127.0.0.1', self.server_address[1])\n"
    "    real(self)\n"
    "socketserver.TCPServer.server_bind = bind\n"
    "sys.argv = [sys.argv[1]]\n"
    "runpy.run_path(sys.argv[0], run_name='__main__')\n"
)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wakeups(pid: int) -> int:
    total = 0
    for task in Path(f"/proc/{pid}/task").iterdir():
        found = re.search(r"^voluntary_ctxt_switches:\s*(\d+)", (task / "status").read_text(), re.M)
        total += int(found.group(1)) if found else 0
    return total


@unittest.skipUnless(sys.platform == "linux", "reads /proc")
class TestServicesSleepAndStop(unittest.TestCase):
    def test_idle_services_sleep_and_sigterm_ends_them_cleanly(self) -> None:
        procs: dict[str, subprocess.Popen[bytes]] = {}
        with tempfile.TemporaryDirectory() as td:
            try:
                for name in SERVICES:
                    port = _free_port()
                    env = {
                        "PATH": os.environ.get("PATH", ""), "HOME": td, "PORT": str(port), "TCP_PORT": "0",
                        "DATA_DIR": f"{td}/{name}", "SDS011_PORT": f"{td}/no-such-port", "APP_API_TOKEN": "t",
                    }
                    procs[name] = subprocess.Popen(
                        [sys.executable, "-c", LOOPBACK_MAIN, str(APPS_DIR / f"{name}.py")],
                        env=env, cwd=td, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
                    self._wait_for(port, procs[name], name)
                time.sleep(0.5)
                before = {name: _wakeups(proc.pid) for name, proc in procs.items()}
                time.sleep(3.0)
                for name, proc in procs.items():
                    with self.subTest(service=name):
                        # It was 6 or more in these 3 seconds.
                        self.assertLessEqual(_wakeups(proc.pid) - before[name], 3)
                for proc in procs.values():
                    proc.send_signal(signal.SIGTERM)
                for name, proc in procs.items():
                    with self.subTest(service=name):
                        # -15 would mean the default action, which process 1 of a container does not get.
                        self.assertEqual(proc.wait(timeout=10), 0)
            finally:
                for proc in procs.values():
                    if proc.poll() is None:
                        proc.kill()
                    proc.wait()

    def _wait_for(self, port: int, proc: subprocess.Popen[bytes], name: str) -> None:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                return
            except OSError:
                time.sleep(0.05)
        self.fail(f"{name} did not start")


if __name__ == "__main__":
    unittest.main()
