"""One log request per phone for all its apps, and Podman's own log files instead of `podman logs`."""

from __future__ import annotations

import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import supervisor
from phonecluster.config import SafetyConfig
from phonecluster.container_engine import ContainerEngine, read_podman_log
from phonecluster.supervisor import ManagedService, ServiceSupervisor


class Phone:
    """A supervisor with Tier 1 apps whose logs the test writes itself."""

    def __init__(self, case: unittest.TestCase, names: list[str], cmd_runner=subprocess.run) -> None:
        tmp = tempfile.TemporaryDirectory()
        case.addCleanup(tmp.cleanup)
        state = SimpleNamespace(node_id="n1", on_battery=False, lock=threading.Lock(), safety=SafetyConfig())
        self.sup = ServiceSupervisor(state, state_dir=Path(tmp.name), load_persisted=False, cmd_runner=cmd_runner)
        self.sup.logs_dir.mkdir(parents=True, exist_ok=True)
        self.root = Path(tmp.name)
        for name in names:
            self.sup._services[name] = ManagedService(name=name, adapter="tier1_native", manifest={}, status="running")
            self.write(name, f"{name} started\n")

    def write(self, name: str, text: str) -> None:
        with open(self.sup.logs_dir / f"{name}.log", "a", encoding="utf-8") as fh:
            fh.write(text)

    def ask(self, *rows: dict) -> dict:
        status, body = self.sup.get_many_service_logs({"apps": list(rows)})
        assert status == 200, body
        return body


class ManyLogsTests(unittest.TestCase):
    def test_an_unchanged_log_is_not_sent_again(self) -> None:
        phone = Phone(self, ["a", "b"])
        first = phone.ask({"name": "a", "tail": 5}, {"name": "b", "tail": 5})["apps"]
        self.assertEqual(first["a"]["logs"].strip(), "a started")
        phone.write("b", "more\n")
        again = phone.ask(*({"name": n, "tail": 5, "mark": first[n]["mark"]} for n in "ab"))["apps"]
        self.assertTrue(again["a"]["same"])
        self.assertNotIn("logs", again["a"])
        self.assertEqual(again["b"]["logs"].strip().splitlines(), ["b started", "more"])
        wider = phone.ask({"name": "a", "tail": 6, "mark": first["a"]["mark"]})["apps"]
        self.assertIn("logs", wider["a"])

    def test_what_does_not_fit_is_named_for_the_next_request(self) -> None:
        phone = Phone(self, ["a", "b", "c"])
        for name in "abc":
            phone.write(name, "\x01" * 9000 + "\n")
        with mock.patch.object(supervisor, "MAX_LOG_REPLY_BYTES", 60_000):
            body = phone.ask(*({"name": n, "tail": 5} for n in "abc"))
            self.assertEqual((list(body["apps"]), body["later"]), (["a"], ["b", "c"]))
        with mock.patch.object(supervisor, "MAX_LOG_REPLY_BYTES", 20_000):  # one app alone is too much: its newest part
            self.assertTrue(0 < len(phone.ask({"name": "a", "tail": 5})["apps"]["a"]["logs"]) < 9000)
        with mock.patch.object(supervisor, "LOG_REPLY_SEC", 0.0):
            self.assertEqual(phone.ask({"name": "a"}, {"name": "b"})["later"], ["b"])

    def test_bad_requests(self) -> None:
        phone = Phone(self, ["a"])
        self.assertIn("error", phone.ask({"name": "gone"})["apps"]["gone"])
        for payload in (None, {}, {"apps": "a"}, {"apps": ["a"]}, {"apps": [{"name": "../a"}]}, {"apps": [{}] * 129},
                        {"apps": [{"name": "a", "tail": "x"}]}):
            self.assertEqual(phone.sup.get_many_service_logs(payload)[0], 400, payload)


class PodmanLogFileTests(unittest.TestCase):
    def test_reads_what_podman_logs_prints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "ctr.log")
            path.write_bytes(b"t stdout F one\nt stdout P tw\nt stderr F err F x\nt stdout F o\nt stdout F \nt stdout F l\xff\n")
            self.assertEqual(read_podman_log(path, 9, 1000), "one\nerr F x\ntwo\n\nl\ufffd")
            self.assertEqual(read_podman_log(path, 2, 1000), "\nl\ufffd")
            path.write_bytes(b"".join(b"t stdout F %06d%s\n" % (i, b"x" * 500) for i in range(1000)))
            self.assertEqual([ln[:6] for ln in read_podman_log(path, 300, 10**6).split("\n")],
                             [f"{i:06d}" for i in range(700, 1000)])
            self.assertEqual(len(read_podman_log(path, 300, 1000)), 1000)
            path.write_bytes(b'{"log":"x"}\n{"log":"y"}\n')
            with self.assertRaises(ValueError):
                read_podman_log(path, 9, 1000)

    def test_podman_is_asked_once_for_the_file_and_again_for_a_new_container(self) -> None:
        calls: list[str] = []

        def podman(argv, **_kw):
            calls.append(argv[1])
            out = f"json-file|{log}" if argv[1] == "inspect" else "from podman\n"
            return subprocess.CompletedProcess(argv, 0, out, "")

        phone = Phone(self, [], cmd_runner=podman)
        log = phone.root / "ctr.log"
        log.write_bytes(b"t stdout F hello\n")
        phone.sup._container_engine = lambda: ContainerEngine("podman", "podman")
        phone.sup._services["web"] = ManagedService(name="web", adapter="tier3_docker", manifest={}, status="running")
        for _ in range(3):
            self.assertEqual(phone.sup.get_service_logs("web")[1]["logs"], "hello")
        self.assertEqual(calls, ["inspect"])
        log.unlink()
        self.assertEqual(phone.sup.get_service_logs("web")[1]["logs"], "from podman")
        self.assertEqual(calls, ["inspect", "logs"])
        log.write_bytes(b"t stdout F again\n")
        with phone.sup._lock:
            phone.sup._mark_service_mutated_locked("web")
        self.assertEqual(phone.sup.get_service_logs("web")[1]["logs"], "again")
        self.assertEqual(calls, ["inspect", "logs", "inspect"])


if __name__ == "__main__":
    unittest.main()
