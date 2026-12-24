"""Without an engine socket (Podman), a container's living main process answers for its status."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import supervisor
from phonecluster.config import SafetyConfig
from phonecluster.container_engine import ContainerEngine
from phonecluster.supervisor import ManagedService, ServiceSupervisor, _process_start

CID = "cd" * 32


@unittest.skipUnless(Path("/proc/self/stat").exists(), "needs /proc")
class ContainerProcessTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.asked = 0
        self.status = "running"
        self.main = self.spawn()
        state = SimpleNamespace(node_id="n1", on_battery=False, lock=threading.Lock(), safety=SafetyConfig())
        self.sup = ServiceSupervisor(state, state_dir=Path(tmp.name), load_persisted=False, cmd_runner=self.podman)
        self.sup._container_engine = lambda: ContainerEngine("podman", "podman")
        for name in ("one", "two"):
            self.sup._services[name] = ManagedService(name=name, adapter="tier3_docker", manifest={}, status="running")
        self.cgroup = f"0::/machine.slice/libpod-{CID}.scope\n"
        read_text = Path.read_text

        def fake_read(path: Path, *args, **kwargs) -> str:
            return self.cgroup if str(path).endswith("/cgroup") else read_text(path, *args, **kwargs)

        patch = mock.patch.object(Path, "read_text", fake_read)
        patch.start()
        self.addCleanup(patch.stop)

    def spawn(self) -> subprocess.Popen:
        proc = subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE)
        self.addCleanup(lambda: (proc.kill(), proc.wait(), proc.stdin.close()))
        return proc

    def podman(self, argv: list[str], **_kw) -> subprocess.CompletedProcess:
        self.asked += 1
        pid = self.main.pid if self.status == "running" else 0
        rows = [f"/{a}|{self.status}|0|{CID}|{pid}" for a in argv if a.startswith("pc-app-")]
        if "{{.Name}}" not in argv[3]:
            rows = [row.partition("|")[2] for row in rows]
        return subprocess.CompletedProcess(argv, 0, "\n".join(rows) + "\n", "")

    def refresh(self) -> int:
        """How often the engine was asked by one status round."""
        before = self.asked
        result = self.sup.refresh_docker_statuses(force=True)
        self.assertEqual((result["refreshed"], result["succeeded"]), (2, 2))
        return self.asked - before

    def test_the_engine_is_not_asked_while_the_process_lives(self) -> None:
        self.assertEqual([self.refresh() for _ in range(4)], [1, 0, 0, 0])
        self.assertEqual({s.status for s in self.sup._services.values()}, {"running"})
        self.assertIsNot(self.sup.list_services()[0].get("inspection_ok"), False)

    def test_a_container_that_stopped_is_noticed_at_once(self) -> None:
        self.refresh()
        self.main.kill()  # not waited for: a zombie is as dead as one that is gone
        while _process_start(self.main.pid):
            pass
        self.status = "exited"
        self.assertEqual(self.refresh(), 1)
        self.assertEqual({s.status for s in self.sup._services.values()}, {"failed"})
        self.assertEqual(self.refresh(), 1)

    def test_a_restarted_container_is_asked_for_again(self) -> None:
        self.refresh()
        self.main.kill()
        self.main.wait()
        self.main = self.spawn()
        self.assertEqual([self.refresh(), self.refresh()], [1, 0])

    def test_a_reused_pid_is_not_the_container(self) -> None:
        self.refresh()
        pid, _started, *rest = self.sup._container_procs["one"]
        self.sup._container_procs["one"] = (pid, "1", *rest)
        self.assertEqual(self.refresh(), 1)

    def test_a_start_or_stop_of_the_app_asks_again(self) -> None:
        self.refresh()
        with self.sup._lock:
            self.sup._mark_service_mutated_locked("one")
        self.assertEqual([self.refresh(), self.refresh()], [1, 0])
        self.sup._services["two"].status = "thermal_paused"
        self.assertEqual(self.refresh(), 1)

    def test_the_engine_is_still_asked_now_and_then(self) -> None:
        self.refresh()
        with mock.patch.object(supervisor, "CONTAINER_RECHECK_SEC", 0.0):
            self.assertEqual(self.refresh(), 1)

    def test_a_process_that_is_not_the_container_s_proves_nothing(self) -> None:
        """For example a PID from inside a virtual machine, or a kernel that hides the control group."""
        self.cgroup = "0::/user.slice\n"
        self.assertEqual([self.refresh(), self.refresh()], [1, 1])


if __name__ == "__main__":
    unittest.main()
