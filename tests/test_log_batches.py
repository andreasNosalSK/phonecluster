"""One log request per phone for all its apps, and a log view that covers more than 128 of them."""

from __future__ import annotations

import subprocess
import tempfile
import threading
import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import log_stream, supervisor
from phonecluster.config import SafetyConfig
from phonecluster.container_engine import ContainerEngine, read_podman_log
from phonecluster.log_stream import ClusterLogStream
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


class FollowTests(unittest.TestCase):
    def follow(self, phone: Phone, *, old_worker: bool = False) -> ClusterLogStream:
        self.requests: list[str] = []
        self.listed = 0

        def send(_node, method, path, payload=None, timeout_sec=15.0):
            self.requests.append(method)
            if method == "POST":
                return (404, {"error": "Not found"}) if old_worker else phone.sup.get_many_service_logs(payload)
            return phone.sup.get_service_logs(path.split("/")[2], tail=200)

        def rows(**_kw):
            self.listed += 1
            return [{"name": s.name, "node_id": "n1", "adapter": s.adapter} for s in phone.sup._services.values()]

        apps = SimpleNamespace(
            _worker_request=send, list_deployed=rows,
            service_logs=lambda name, node_id=None, tail=200: send(None, "GET", f"/services/{name}/logs")[1],
        )
        controller = SimpleNamespace(
            apps=apps, config_lock=nullcontext(), config=SimpleNamespace(get_node=lambda nid: SimpleNamespace(id=nid)))
        return ClusterLogStream(controller)

    @staticmethod
    def messages(entries: list[dict]) -> list[str]:
        return [e["message"] for e in entries]

    def test_one_request_per_round(self) -> None:
        phone = Phone(self, ["a", "b", "c"])
        stream = self.follow(phone)
        self.assertEqual(self.messages(stream.poll_once()), ["a started", "b started", "c started"])
        self.assertEqual(stream.poll_once(), [])
        phone.write("b", "x\nx\n")
        self.assertEqual(self.messages(stream.poll_once()), ["x", "x"])
        self.assertEqual(self.requests, ["POST"] * 3)

    def test_a_recreated_app_is_shown_from_its_start(self) -> None:
        phone = Phone(self, ["a"])
        stream = self.follow(phone)
        self.assertEqual(self.messages(stream.poll_once()), ["a started"])
        phone.sup._services["a"].manifest["_deployment_id"] = "second"
        self.assertEqual(stream.poll_once(), [])  # its log is still the same
        phone.write("a", "x\n")
        self.assertEqual(self.messages(stream.poll_once()), ["a started", "x"])

    def test_the_service_list_is_reused_while_answers_name_their_container(self) -> None:
        phone = Phone(self, ["a"])
        for old_worker, lists in ((False, 0), (True, 2)):
            stream = self.follow(phone, old_worker=old_worker)
            stream.poll_once()
            self.listed = 0
            with mock.patch.object(log_stream, "_SERVICE_LIST_SEC", 60.0):
                for _ in range(2):
                    log_stream.time.sleep(0.02)
                    stream.poll_once(min_interval_sec=0.01)
            self.assertEqual(self.listed, lists)

    def test_an_older_worker_is_asked_for_each_app(self) -> None:
        phone = Phone(self, ["a", "b"])
        stream = self.follow(phone, old_worker=True)
        self.assertEqual(self.messages(stream.poll_once()), ["a started", "b started"])
        phone.write("b", "x\n")
        self.assertEqual(self.messages(stream.poll_once()), ["x"])
        self.assertEqual(self.requests, ["POST", "GET", "GET", "GET", "GET"])

    def test_more_apps_than_fit_into_one_round(self) -> None:
        names = [f"app{i:03d}" for i in range(300)]
        phone = Phone(self, names)
        stream = self.follow(phone)
        self.assertEqual(sorted(self.messages(stream.poll_once())), [f"{n} started" for n in names])
        phone.write("app299", "last\n")
        self.assertEqual(self.messages(stream.poll_once()), ["last"])

    def test_a_poll_that_runs_out_of_time_starts_with_the_others_next_time(self) -> None:
        phone = Phone(self, ["a", "b", "c", "d"])
        stream = self.follow(phone)
        now = [100.0]
        poll = stream._poll_targets

        def slow_round(*args, **kwargs):
            out = poll(*args, **kwargs)
            now[0] += 60.0
            return out

        with mock.patch.object(log_stream, "_MAX_TARGETS_PER_ROUND", 2), \
                mock.patch.object(stream, "_poll_targets", slow_round), \
                mock.patch.object(log_stream.time, "monotonic", lambda: now[0]):
            self.assertEqual(self.messages(stream.poll_once()), ["a started", "b started"])
            self.assertEqual(self.messages(stream.poll_once()), ["c started", "d started"])

    def test_only_lines_that_stay_in_the_buffer_are_redacted(self) -> None:
        phone = Phone(self, ["a"])
        phone.write("a", "".join(f"line {i}\n" for i in range(150)))
        stream = self.follow(phone)
        stream._buffer = type(stream._buffer)(maxlen=20)
        with mock.patch.object(log_stream, "redact_log_line", wraps=log_stream.redact_log_line) as redact:
            self.assertEqual(self.messages(stream.poll_once())[-1], "line 149")
        self.assertLessEqual(redact.call_count, 40)


if __name__ == "__main__":
    unittest.main()
