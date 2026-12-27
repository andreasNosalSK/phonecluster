"""Container logs and simple container actions: asked from the engine itself where possible, and in the right order."""

from __future__ import annotations

import json
import socketserver
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import supervisor
from phonecluster.config import SafetyConfig
from phonecluster.container_engine import ContainerEngine, logs_over_socket
from phonecluster.log_stream import ClusterLogStream
from phonecluster.supervisor import MAX_LOG_TAIL_BYTES, ManagedService, ServiceSupervisor


def frame(stream: int, text: str | bytes) -> bytes:
    raw = text if isinstance(text, bytes) else text.encode()
    return bytes([stream, 0, 0, 0]) + len(raw).to_bytes(4, "big") + raw


class _Api(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _answer(self) -> None:
        asked = f"{self.command} {self.path}"
        self.server.asked.append(asked)
        code, body = self.server.answers.get(asked, (404, b"{}"))
        self.send_response(code)
        if code == 200 and "/logs?" in self.path:  # the engine does not know the length of a log beforehand
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (body[:5], body[5:11], body[11:]):
                if part:
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
            self.wfile.write(b"0\r\n\r\n")
            return
        if code != 204:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if code != 204:
            self.wfile.write(body)

    do_GET = do_POST = do_DELETE = _answer

    def log_message(self, *_args) -> None:
        pass


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def handle_error(self, *_args) -> None:
        pass  # a client that saw enough hangs up


class EngineCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.sock = str(self.dir / "docker.sock")
        self.srv = _Server(self.sock, _Api)
        self.srv.asked, self.srv.answers = [], {}
        self.addCleanup(self.srv.server_close)
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(self.srv.shutdown)
        self.cli = mock.Mock(side_effect=lambda argv, **_kw: subprocess.CompletedProcess(argv, 0, "from the CLI\n", ""))
        for patch in (mock.patch.object(supervisor.subprocess, "run", self.cli),
                      mock.patch.object(ContainerEngine, "socket_path", new_callable=mock.PropertyMock,
                                        side_effect=lambda: self.sock)):
            patch.start()
            self.addCleanup(patch.stop)
        state = SimpleNamespace(node_id="n1", on_battery=False, lock=threading.Lock(), safety=SafetyConfig())
        self.sup = ServiceSupervisor(state, state_dir=self.dir, load_persisted=False)
        self.engine = ContainerEngine("docker", "docker")
        self.sup._container_engine = lambda: self.engine
        self.sup._services["web"] = ManagedService(name="web", adapter="tier3_docker", manifest={}, status="running")

    def logs(self, tail: int = 200) -> str:
        status, body = self.sup.get_service_logs("web", tail)
        self.assertEqual(status, 200)
        return body["logs"]


class LogTests(EngineCase):
    ASK = "GET /containers/pc-app-web/logs?stdout=1&stderr=1&tail=200"

    def test_both_streams_in_the_order_they_were_written(self) -> None:
        self.srv.answers[self.ASK] = (200, frame(1, "out 1\n") + frame(2, "err 1\n") + frame(1, "out 2 ž\n"))
        self.assertEqual(self.logs(), "out 1\nerr 1\nout 2 ž")
        self.cli.assert_not_called()

    def test_an_empty_log(self) -> None:
        self.srv.answers[self.ASK] = (200, b"")
        self.assertEqual(self.logs(), "")
        self.cli.assert_not_called()

    def test_a_flood_keeps_only_its_end(self) -> None:
        self.srv.answers[self.ASK] = (200, frame(1, "ž" * 60000 + "\n") * 20 + frame(2, "the end\n"))
        text = self.logs()
        self.assertTrue(text.endswith("the end"))
        self.assertLessEqual(len(text.encode()), MAX_LOG_TAIL_BYTES)
        self.assertNotIn("\ufffd", text)

    def test_the_cli_is_asked_when_the_socket_cannot_tell(self) -> None:
        for answer in ((500, b"{}"), (404, b"{}"), (200, b"plain text of a terminal"), (200, frame(1, "whole")[:-2])):
            with self.subTest(answer):
                self.srv.answers[self.ASK] = answer
                self.assertEqual(self.logs(), "from the CLI")

    def test_the_cli_writes_both_streams_into_one_pipe(self) -> None:
        self.sock = ""
        self.assertEqual(self.logs(), "from the CLI")
        self.assertIs(self.cli.call_args.kwargs["stderr"], subprocess.STDOUT)

    def test_a_hanging_engine_is_not_asked_twice(self) -> None:
        hang = threading.Event()
        self.addCleanup(hang.set)
        with mock.patch.object(_Api, "do_GET", lambda _self: hang.wait(5)), self.assertRaises(OSError):
            logs_over_socket(self.sock, "pc-app-web", 5, 0.1, 1000)

    def test_a_follower_sees_each_line_once(self) -> None:
        """With stderr behind stdout, every new line looked like a completely new log."""
        stream = ClusterLogStream(list_fn=lambda: [{"node_id": "n1", "name": "web"}],
                                  fetch_fn=lambda name, node_id, tail: self.sup.get_service_logs(name, tail)[1])
        seen: list[str] = []
        written = b""
        for idx in range(4):
            written += frame(1, f"out {idx}\n") + frame(2, f"err {idx}\n")
            self.srv.answers[self.ASK] = (200, written)
            seen += [e["message"] for e in stream.poll_once(tail=200)]
        self.assertEqual(seen, [f"{s} {i}" for i in range(4) for s in ("out", "err")])


class ActionTests(EngineCase):
    def test_stop_and_remove_without_the_cli(self) -> None:
        for code, action, expected in ((204, "stop", True), (304, "stop", True), (404, "stop", False),
                                       (204, "rm", True), (404, "rm", True)):
            with self.subTest(code=code, action=action):
                ask = {"stop": "POST /containers/pc-app-web/stop", "rm": "DELETE /containers/pc-app-web?force=1"}[action]
                self.srv.answers[ask] = (code, b"")
                self.assertIs(self.sup._docker_action("web", action), expected)
                self.assertEqual(self.srv.asked[-1], ask)
        self.cli.assert_not_called()

    def test_the_cli_reports_every_other_answer(self) -> None:
        self.srv.answers["DELETE /containers/pc-app-web?force=1"] = (409, json.dumps({"message": "in progress"}).encode())
        self.assertTrue(self.sup._docker_action("web", "rm"))
        self.assertEqual(self.cli.call_args.args[0], ["docker", "rm", "-f", "pc-app-web"])
        self.sock = str(self.dir / "gone.sock")
        self.assertTrue(self.sup._docker_action("web", "stop"))
        self.assertEqual(self.cli.call_args.args[0], ["docker", "stop", "pc-app-web"])

    def test_a_running_app_that_keeps_its_data_may_save_before_it_is_removed(self) -> None:
        for status, purge, wanted in (("running", False, ["stop", "rm"]), ("running", True, ["rm"]), ("stopped", False, ["rm"])):
            with self.subTest(status=status, purge=purge):
                self.sup._services["web"] = ManagedService(name="web", adapter="tier3_docker", manifest={"adapters": {}}, status=status)
                with mock.patch.object(self.sup, "_docker_action", return_value=True) as docker:
                    code, _ = self.sup.service_action("web", {"action": "remove", "purge_data": purge})
                self.assertEqual((code, [c.args[1] for c in docker.call_args_list]), (200, wanted))

    def test_start_replaces_a_running_app_only_after_it_has_stopped(self) -> None:
        self.sup._services["web"] = ManagedService(name="web", adapter="tier3_docker", manifest={"adapters": {}}, status="running")
        with mock.patch.object(self.sup, "_docker_action", return_value=True) as docker, \
                mock.patch.object(self.sup, "_start_service_internal", return_value=(True, "")):
            self.sup.service_action("web", {"action": "start"})
        self.assertEqual([c.args[1] for c in docker.call_args_list], ["stop"])

    def test_a_game_server_gets_time_to_save_its_world(self) -> None:
        for category, option, limit in (("gaming", ["--stop-timeout", "30"], 40.0), ("tools", [], 20.0)):
            with self.subTest(category=category):
                svc = ManagedService(name="web", adapter="tier3_docker", manifest={"category": category, "adapters": {}})
                self.sup._services["web"] = svc
                cmd = self.sup._container_options(svc, {"network_mode": "host"}, [], {}, [])
                at = cmd.index("--stop-timeout") if "--stop-timeout" in cmd else len(cmd)
                self.assertEqual(cmd[at:at + 2], option)
                with mock.patch.object(self.sup, "_ask_engine", return_value=204) as ask:
                    self.sup._docker_action("web", "stop")
                self.assertEqual(ask.call_args.args[3], limit)

    def test_a_hanging_engine_did_not_confirm(self) -> None:
        with mock.patch.object(self.sup, "_ask_engine", side_effect=TimeoutError()):
            self.assertFalse(self.sup._docker_action("web", "stop"))
        self.cli.assert_not_called()

    def test_image_lookup(self) -> None:
        image = "ghcr.io/some/app:1.2"
        self.assertFalse(self.sup._image_present(self.engine, image))
        self.srv.answers[f"GET /images/{image}/json"] = (200, b"{}")
        self.assertTrue(self.sup._image_present(self.engine, image))
        self.cli.assert_not_called()
        self.srv.answers[f"GET /images/{image}/json"] = (500, b"{}")
        self.assertTrue(self.sup._image_present(self.engine, image))
        self.assertEqual(self.cli.call_count, 1)


if __name__ == "__main__":
    unittest.main()
