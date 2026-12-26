"""Images are downloaded before the running version stops, once, and ahead of time for templates."""

from __future__ import annotations

import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import supervisor, telemetry
from phonecluster.supervisor import ServiceSupervisor


class Engine:
    """A container engine with slow downloads that writes down what it is asked."""

    label = kind = "docker"
    passes_process_env = True

    def __init__(self) -> None:
        self.here: set[str] = set()
        self.calls: list[str] = []
        self.gate = threading.Event()
        self.gate.set()
        self.pull_error = ""

    def argv(self, args: list[str]) -> list[str]:
        return ["docker", *args]

    def __call__(self, argv, **_kw):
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
        elif verb in ("run", "stop", "rm"):
            self.calls.append(verb)
        return out

    def pulls(self) -> list[str]:
        return [c.split()[1] for c in self.calls if c.startswith("pull")]


class DownloadTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.eng = Engine()
        self.state = SimpleNamespace(node_id="n1", on_battery=False)
        self.sup = ServiceSupervisor(self.state, state_dir=self.dir, docker_data_root=self.dir / "data", cmd_runner=self.eng)
        self.sup._container_engine = lambda: self.eng  # type: ignore[method-assign]

    def deploy(self, image: str) -> tuple[int, dict]:
        return self.sup.deploy_service({"name": "web", "adapter": "tier3_docker", "adapters": {"tier3_docker": {"image": image}}})

    def wait_for(self, check) -> None:
        end = time.monotonic() + 20.0
        while not check():
            self.assertLess(time.monotonic(), end, self.eng.calls)
            time.sleep(0.005)

    def test_the_old_version_runs_until_the_new_one_is_downloaded(self) -> None:
        self.assertEqual(self.deploy("web:1")[0], 200)
        self.eng.calls.clear()
        self.eng.gate.clear()
        res: list = []
        t = threading.Thread(target=lambda: res.append(self.deploy("web:2")))
        t.start()
        self.wait_for(lambda: self.eng.pulls())
        self.assertEqual(self.eng.calls, ["pull web:2"])  # nothing stopped yet
        self.assertEqual(self.sup._services["web"].status, "running")
        self.eng.gate.set()
        t.join(20.0)
        self.assertEqual(res[0][0], 200)
        self.assertEqual(self.eng.calls[0], "pull web:2")
        self.assertEqual(self.eng.calls[-1], "run")

    def test_a_failed_download_leaves_the_old_version_alone(self) -> None:
        self.deploy("web:1")
        self.eng.calls.clear()
        self.eng.pull_error = "manifest unknown"
        code, reply = self.deploy("web:9")
        self.assertEqual(code, 500)
        self.assertIn("manifest unknown", reply["error"])
        self.assertIn("was not changed", reply["error"])
        self.assertEqual(self.eng.calls, ["pull web:9"])
        self.assertEqual(self.sup._services["web"].manifest["adapters"]["tier3_docker"]["image"], "web:1")

    def test_an_image_that_is_here_is_not_downloaded(self) -> None:
        self.eng.here.add("web:1")
        self.assertEqual(self.deploy("web:1")[0], 200)
        self.assertEqual(self.eng.pulls(), [])

    def test_a_slow_download_goes_on_after_the_deploy_gave_up(self) -> None:
        self.eng.gate.clear()
        with mock.patch.object(supervisor, "IMAGE_WAIT_SEC", 0.05):
            code, reply = self.deploy("web:1")
        self.assertEqual((code, "still downloading" in reply["error"]), (500, True))
        self.assertNotIn("web", self.sup._services)
        self.eng.gate.set()
        self.wait_for(lambda: "web:1" in self.eng.here and not self.sup._pulls)
        self.assertEqual(self.deploy("web:1")[0], 200)
        self.assertEqual(self.eng.pulls(), ["web:1"])

    def test_early_downloads_run_one_by_one_and_a_deploy_joins_them(self) -> None:
        self.eng.gate.clear()
        self.assertEqual(self.sup.prefetch_images({"images": ["web:1", "db:1", "web:1"]}), (200, {"ok": True, "queued": 2}))
        self.wait_for(lambda: self.eng.pulls())
        self.assertEqual(self.eng.pulls(), ["web:1"])
        res: list = []
        t = threading.Thread(target=lambda: res.append(self.deploy("web:1")))
        t.start()
        self.eng.gate.set()
        t.join(20.0)
        self.assertEqual(res[0][0], 200)
        self.wait_for(lambda: self.sup._prefetch_thread is None)
        self.assertEqual(self.eng.pulls(), ["web:1", "db:1"])

    def test_no_early_downloads_on_battery_or_for_bad_names(self) -> None:
        self.state.on_battery = True
        self.assertEqual(self.sup.prefetch_images({"images": ["web:1"]})[1]["queued"], 0)
        for bad in ({"images": ["--all"]}, {"images": "web:1"}, {"images": ["a"] * 33}, {"images": [3]}, None):
            self.assertEqual(self.sup.prefetch_images(bad)[0], 400, bad)
        self.assertEqual(self.eng.calls, [])


class ListeningPortTests(unittest.TestCase):
    def test_both_ways_find_the_same_sockets(self) -> None:
        with socket.create_server(("127.0.0.1", 0)) as local, socket.create_server(("0.0.0.0", 0)) as lan:
            a, b = local.getsockname()[1], lan.getsockname()[1]
            with mock.patch.object(telemetry, "_sock_diag_works", False):
                slow = telemetry._read_listening_tcp_map()
            try:
                fast = telemetry._listening_tcp_from_kernel()
            except OSError:
                self.skipTest("no sock_diag here")
        for found in (slow, fast):
            self.assertEqual((found[a], found[b]), (False, True))

    def test_a_phone_that_forbids_the_fast_way_is_asked_once(self) -> None:
        with mock.patch.object(telemetry, "_sock_diag_works", True), \
                mock.patch.object(telemetry, "_listening_tcp_from_kernel", side_effect=PermissionError) as fast, \
                socket.create_server(("0.0.0.0", 0)) as lan:
            # Only our own port: other programs open and close theirs between two reads.
            for _ in range(2):
                self.assertTrue(telemetry._read_listening_tcp_map()[lan.getsockname()[1]])
            fast.assert_called_once()


if __name__ == "__main__":
    unittest.main()
