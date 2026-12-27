"""The worker's idle cost: fewer processes, /proc reads, log lines and flash writes for the same health data."""

from __future__ import annotations

import http.client
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import container_engine, supervisor, sysinfo, telemetry, worker
from phonecluster.auth import build_auth_headers
from phonecluster.config import SafetyConfig
from phonecluster.container_engine import ContainerEngine, inspect_over_socket
from phonecluster.supervisor import ManagedService, RollingLogFile, ServiceSupervisor
from phonecluster.telemetry import BatteryInfo, ThermalGate, collect_node_health

TOKEN = "local-test-token-0123456789"
CID = "ab" * 32


class TempDirCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def supervisor(self, **kwargs) -> ServiceSupervisor:
        state = SimpleNamespace(node_id="n1", on_battery=False, lock=threading.Lock(), safety=SafetyConfig())
        return ServiceSupervisor(state, state_dir=self.dir, load_persisted=False, **kwargs)


class _DockerApi(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        self.server.asked.append(self.path)
        code, body = self.server.answers.get(self.path, (404, {"message": "No such container"}))
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_args) -> None:
        pass


class _DockerServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class DockerSocketTests(TempDirCase):
    def setUp(self) -> None:
        super().setUp()
        self.sock = str(self.dir / "docker.sock")
        self.srv = _DockerServer(self.sock, _DockerApi)
        self.srv.asked, self.srv.answers = [], {}
        self.addCleanup(self.srv.server_close)
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(self.srv.shutdown)

    def answer(self, app: str, status: str = "running", restarts: int = 0) -> None:
        body = {"Name": f"/pc-app-{app}", "Id": CID, "RestartCount": restarts, "State": {"Status": status}}
        self.srv.answers[f"/containers/pc-app-{app}/json"] = (200, body)

    def refresh(self, *apps: str, cli=None) -> tuple[ServiceSupervisor, mock.Mock]:
        """One status refresh with the real engine lookup replaced and every CLI start recorded."""
        run = mock.Mock(side_effect=cli or (lambda argv, **_kw: subprocess.CompletedProcess(argv, 1, "", "no such container")))
        with mock.patch.object(supervisor.subprocess, "run", run), \
                mock.patch.object(ContainerEngine, "socket_path", new_callable=mock.PropertyMock, return_value=self.sock):
            sup = self.supervisor()
            sup._container_engine = lambda: ContainerEngine("docker", "docker")
            for app in apps:
                sup._services[app] = ManagedService(name=app, adapter="tier3_docker", manifest={}, status="running")
            sup.refresh_docker_statuses(force=True)
        return sup, run

    def test_status_comes_from_the_engine_without_starting_its_cli(self) -> None:
        self.answer("one", restarts=3)
        self.answer("two", status="exited")
        sup, run = self.refresh("one", "two")
        run.assert_not_called()
        one, two = sup._services["one"], sup._services["two"]
        self.assertEqual((one.status, one.restarts, one.pid_or_id), ("running", 3, CID[:12]))
        self.assertEqual(two.status, "failed")
        self.assertEqual(sup._last_inspect_ok, {"one": True, "two": True})

    def test_a_single_app_needs_no_cli_either(self) -> None:
        self.answer("one")
        self.refresh("one")[1].assert_not_called()

    def test_cli_decides_when_the_socket_cannot(self) -> None:
        def cli(argv, **_kw):
            return subprocess.CompletedProcess(argv, 0, f"/pc-app-one|running|1|{CID}\n/pc-app-two|running|1|{CID}\n", "")

        for answer in ((404, {}), (500, {}), (200, b"not json"), (200, {"State": None})):
            with self.subTest(answer):
                self.answer("one")
                self.srv.answers["/containers/pc-app-two/json"] = answer
                sup, run = self.refresh("one", "two", cli=cli)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(sup._services["two"].restarts, 1)

    def test_a_missing_container_is_reported(self) -> None:
        sup, run = self.refresh("gone")
        self.assertEqual(run.call_count, 1)
        self.assertEqual(sup._last_inspect_ok, {"gone": False})
        self.assertEqual(sup._services["gone"].status, "failed")

    def test_unreachable_socket_raises_oserror(self) -> None:
        with self.assertRaises(OSError):
            inspect_over_socket(str(self.dir / "none.sock"), ["pc-app-one"], 1.0)

    def test_only_the_cli_s_own_default_socket_is_used(self) -> None:
        docker = ContainerEngine("docker", "/usr/bin/docker")
        cfg = self.dir / "config.json"
        env = {"DOCKER_CONFIG": str(self.dir), "DOCKER_HOST": "", "DOCKER_CONTEXT": ""}
        with mock.patch.object(container_engine, "DOCKER_SOCKET", self.sock), mock.patch.dict(os.environ, env):
            self.assertEqual(docker.socket_path, self.sock)
            self.assertEqual(ContainerEngine("podman", "/usr/bin/podman").socket_path, "")
            for name in ("DOCKER_HOST", "DOCKER_CONTEXT"):
                with mock.patch.dict(os.environ, {name: "elsewhere"}):
                    self.assertEqual(docker.socket_path, "")
            for text, expected in (('{"auths": {}}', self.sock), ('{"currentContext": "default"}', self.sock),
                                   ('{"currentContext": "rootless"}', ""), ("broken", ""), ("[]", "")):
                with self.subTest(text):
                    cfg.write_text(text, encoding="utf-8")
                    self.assertEqual(docker.socket_path, expected)


class SampleTests(TempDirCase):
    def test_a_battery_reading_is_not_asked_for_twice(self) -> None:
        for source, info in (("termux-api", BatteryInfo(percentage=70, temperature_c=30.0, source="termux-api")),
                             ("upower", BatteryInfo(percentage=70, temperature_c=30.0, source="upower"))):
            with self.subTest(source), mock.patch.object(telemetry, "read_battery_info", return_value=info), \
                    mock.patch.object(telemetry, "detect_has_battery") as again:
                health = collect_node_health("n", "worker", SafetyConfig(), ThermalGate(), safety_only=True)
                self.assertIs(health["has_battery"], True)
                again.assert_not_called()

    def test_other_readings_still_check_for_a_battery(self) -> None:
        for source in ("none", "sysfs:thermal_zone", "sysfs:bms"):
            with self.subTest(source), mock.patch.object(telemetry, "read_battery_info", return_value=BatteryInfo(source=source)), \
                    mock.patch.object(telemetry, "detect_has_battery", return_value=False):
                health = collect_node_health("n", "worker", SafetyConfig(), ThermalGate(), safety_only=True)
                self.assertIs(health["has_battery"], False)

    def test_thermal_zone_types_are_read_once_and_temperatures_every_time(self) -> None:
        thermal = self.dir / "thermal"
        for idx, (ztype, temp) in enumerate((("battery", "31000"), ("cpu-0", "52000"))):
            zone = thermal / f"thermal_zone{idx}"
            zone.mkdir(parents=True)
            (zone / "type").write_text(ztype, encoding="utf-8")
            (zone / "temp").write_text(temp, encoding="utf-8")
        (self.dir / "cpuinfo").write_text("processor : 0\nHardware : SM8150\n", encoding="utf-8")
        paths = (self.dir / "cpuinfo", self.dir / "cpu", thermal, self.dir / "hwmon")
        first = sysinfo.read_cpu_info(*paths)
        (thermal / "thermal_zone1" / "temp").write_text("61000", encoding="utf-8")
        with mock.patch.object(sysinfo, "_read", side_effect=sysinfo._read) as read:
            second = sysinfo.read_cpu_info(*paths)
        self.assertEqual((first["cpu_model"], first["cpu_temp_c"]), ("SM8150", 52.0))
        self.assertEqual((second["cpu_model"], second["cpu_temp_c"]), ("SM8150", 61.0))
        self.assertEqual([c.args[0] for c in read.call_args_list], [thermal / "thermal_zone1" / "temp"])
        with mock.patch.object(sysinfo, "_CPU_SOURCES_TTL_SEC", 0.0), \
                mock.patch.object(sysinfo, "_read", side_effect=sysinfo._read) as read:
            sysinfo.read_cpu_info(*paths)
        self.assertGreater(read.call_count, 1)


class ProcessTableTests(TempDirCase):
    def setUp(self) -> None:
        super().setUp()
        self.state = worker.WorkerState("n1", "worker", TOKEN, SafetyConfig(), workdir=self.dir, supervisor_dir=self.dir)
        self.state._sample_health_in_background = True
        self.tables = 0

        def collect(include_processes: bool = True, **_kw) -> dict:
            self.tables += include_processes
            return {"top_processes": [{"pid": self.tables}] if include_processes else []}

        patch = mock.patch.object(worker, "collect_node_health", side_effect=collect)
        patch.start()
        self.addCleanup(patch.stop)

    def pid(self) -> int:
        return self.state._collect_health()["top_processes"][0]["pid"]

    def test_kept_for_a_while_when_nobody_looks(self) -> None:
        self.assertEqual([self.pid(), self.pid(), self.pid()], [1, 1, 1])
        sampled, table = self.state._process_table
        self.state._process_table = sampled - worker.PROCESS_TABLE_QUIET_INTERVAL_SEC, table
        self.assertEqual(self.pid(), 2)

    def test_always_fresh_for_a_viewer(self) -> None:
        self.assertEqual(self.pid(), 1)
        self.state.note_health_request()
        self.state.note_health_request()
        self.assertEqual([self.pid(), self.pid()], [2, 3])

    def test_always_fresh_without_the_background_sampler(self) -> None:
        self.state._sample_health_in_background = False
        self.assertEqual([self.pid(), self.pid()], [1, 2])


class HttpTests(TempDirCase):
    def setUp(self) -> None:
        super().setUp()
        self.state = worker.WorkerState("n1", "worker", TOKEN, SafetyConfig(), workdir=self.dir, supervisor_dir=self.dir,
                                        health_provider=lambda: {"ready_for_jobs": True})
        self.srv, _guard, _stop = worker.create_worker_server("127.0.0.1", 0, self.state)
        self.addCleanup(self.srv.server_close)
        self.thread = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 60.0}, daemon=True)
        self.thread.start()

    def get(self, path: str, token: str = TOKEN) -> int:
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=20.0)
        self.addCleanup(conn.close)
        conn.request("GET", path, headers=build_auth_headers(token))
        resp = conn.getresponse()
        resp.read()
        return resp.status

    def test_only_routine_health_polls_stay_out_of_the_log(self) -> None:
        self.addCleanup(self.srv.shutdown)
        with self.assertLogs(worker.LOG, "INFO") as logs:
            self.assertEqual(self.get("/health"), 200)
            self.assertEqual(self.get("/health-jobs"), 200)
            self.assertEqual(self.get("/jobs"), 200)
            self.assertEqual(self.get("/health", token="wrong-token-0123456789"), 401)
        lines = [r.getMessage() for r in logs.records]
        self.assertEqual(len(lines), 2, lines)
        self.assertIn("GET /jobs", lines[0])
        self.assertIn('GET /health HTTP/1.1" 401', lines[1])

    def test_host_facts_are_not_read_for_every_request(self) -> None:
        self.addCleanup(self.srv.shutdown)
        with mock.patch("phonecluster.host_tuning.read_host_facts", return_value={"page_kb": 4}) as read, \
                mock.patch("phonecluster.ssh_host_keys.ssh_key_facts", return_value={}):  # this computer may run sshd
            self.get("/health")
            self.get("/health")
            self.assertEqual(read.call_count, 1)
            self.state._host_facts = time.monotonic() - worker.HOST_FACTS_MAX_AGE_SEC, {}
            self.assertEqual(self.state.host_facts(), {"page_kb": 4})

    @unittest.skipUnless(sys.platform.startswith("linux"), "wakes the server by shutting its listening socket")
    def test_shutdown_does_not_wait_for_the_poll_interval(self) -> None:
        self.assertEqual(self.get("/health"), 200)
        stopper = threading.Thread(target=self.srv.shutdown, daemon=True)
        stopper.start()
        stopper.join(10)
        self.thread.join(10)
        self.assertFalse(stopper.is_alive() or self.thread.is_alive())


class FlashWriteTests(TempDirCase):
    def test_unchanged_state_is_not_written_again(self) -> None:
        sup = self.supervisor()
        path = self.dir / "state.json"
        with mock.patch.object(supervisor.os, "fsync", side_effect=os.fsync) as fsync:
            sup._atomic_write_json(path, {"a": 1})
            sup._atomic_write_json(path, {"a": 1})
            self.assertEqual(fsync.call_count, 1)
            sup._atomic_write_json(path, {"a": 2})
            self.assertEqual(fsync.call_count, 2)
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"a": 2})

    def test_lost_damaged_or_readable_by_others_is_written_again(self) -> None:
        sup = self.supervisor()
        path = self.dir / "state.json"
        for harm in (path.unlink, lambda: path.write_text("", encoding="utf-8"), lambda: path.chmod(0o644)):
            sup._atomic_write_json(path, {"a": 1})
            harm()
            sup._atomic_write_json(path, {"a": 1})
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"a": 1})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_app_output_is_logged_completely_and_cut_only_at_line_ends(self) -> None:
        sup = self.supervisor()
        cmd = "i=0; while [ $i -lt 4000 ]; do echo line $i; i=$((i+1)); done; printf end"
        sup._services["app"] = ManagedService(name="app", adapter="tier1_termux", manifest={"adapters": {"tier1_termux": {"start_cmd": cmd}}})
        log = RollingLogFile(self.dir / "app.log")
        chunks: list[bytes] = []
        stop = threading.Event()
        with mock.patch.object(log, "write_bytes", side_effect=chunks.append), \
                mock.patch.object(log, "write_line", side_effect=lambda _text: stop.set()):
            sup._supervise_loop("app", stop, log)
        chunks = [c for c in chunks if c]
        self.assertEqual(b"".join(chunks), b"".join(b"line %d\n" % i for i in range(4000)) + b"end")
        self.assertTrue(all(c.endswith(b"\n") for c in chunks[:-1]))

    def test_finished_lines_do_not_wait_for_an_unfinished_one(self) -> None:
        sup = self.supervisor()
        go = self.dir / "go"
        cmd = f"printf 'ready\\nhalf'; i=0; while [ ! -e {go} ] && [ $i -lt 200 ]; do sleep 0.02; i=$((i+1)); done; [ -e {go} ] && echo ' done'"
        sup._services["app"] = ManagedService(name="app", adapter="tier1_termux", manifest={"adapters": {"tier1_termux": {"start_cmd": cmd}}})
        log = RollingLogFile(self.dir / "app.log")
        chunks: list[bytes] = []
        stop = threading.Event()

        def write(data: bytes) -> None:
            chunks.append(data)
            if data == b"ready\n":
                go.touch()

        with mock.patch.object(log, "write_bytes", side_effect=write), \
                mock.patch.object(log, "write_line", side_effect=lambda _text: stop.set()):
            sup._supervise_loop("app", stop, log)
        self.assertEqual([c for c in chunks if c], [b"ready\n", b"half done\n"])


if __name__ == "__main__":
    unittest.main()
