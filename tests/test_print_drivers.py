"""Printer drivers of the PrintFarm Hub against small fake printers on this computer (nothing leaves it).

The fakes answer like the documented APIs do, and count connections and requests.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import re
import socket
import struct
import sys
import threading
import time
import tracemalloc
import unittest
import urllib.parse
import zipfile
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
MB = 1024 * 1024


def _load(path: Path = REPO / "scripts" / "apps" / "printfarm_hub.py") -> Any:
    spec = importlib.util.spec_from_file_location("drivers_printfarm_hub", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


hub_mod = _load()


def wait_until(condition: Callable[[], bool], timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.005)
    return True


class _Talk(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    server: Any

    def setup(self) -> None:
        super().setup()
        fake = self.server.fake
        with fake.lock:
            fake.connections += 1
            fake.open.add(self.connection)

    def finish(self) -> None:
        try:
            super().finish()
        except OSError:
            pass
        with self.server.fake.lock:
            self.server.fake.open.discard(self.connection)

    def log_message(self, *_args: Any) -> None:
        pass

    def _serve(self) -> None:
        fake = self.server.fake
        size = left = int(self.headers.get("Content-Length") or 0)
        digest = hashlib.sha256()
        kept = bytearray()
        while left:
            block = self.rfile.read(min(left, 65536))
            if not block:
                return
            left -= len(block)
            digest.update(block)
            if len(kept) < 65536:
                kept += block
            if fake.slow:
                fake.slow(size - left)
        with fake.lock:
            fake.requests.append((self.command, self.path))
            fake.body = bytes(kept)
            fake.body_size = size
            fake.body_sha = digest.hexdigest()
            fake.headers = dict(self.headers)
        answer = fake.answer(self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, bytes(kept))
        if answer is None:  # hang up without an answer
            self.close_connection = True
            return
        status, extra, body = answer
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response_only(status)
        for name, value in extra.items():
            self.send_header(name, value)
        if status != 204:
            self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if status != 204:
            self.wfile.write(raw)
            with fake.lock:
                fake.bytes_out += len(raw)
        if extra.get("Connection") == "close":
            self.close_connection = True

    do_GET = do_POST = do_PUT = do_DELETE = _serve


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *_args: Any) -> None:
        pass


class FakePrinter:
    """An HTTP printer on loopback. Subclasses give the answers."""

    driver = ""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.connections = 0
        self.bytes_out = 0
        self.requests: list[tuple[str, str]] = []
        self.open: set[socket.socket] = set()
        self.body = b""
        self.body_size = 0
        self.body_sha = ""
        self.headers: dict[str, str] = {}
        self.slow: Callable[[int], None] | None = None
        self._server = _Server(("127.0.0.1", 0), _Talk)
        self._server.fake = self  # type: ignore[attr-defined]
        self.port = int(self._server.server_address[1])
        threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def answer(self, method: str, path: str, headers: dict[str, str], body: bytes) -> Any:
        raise NotImplementedError

    def hang_up(self) -> None:
        """Close all open connections, as a printer does that was idle for too long or was restarted."""
        with self.lock:
            still = list(self.open)
        for conn in still:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        wait_until(lambda: not self.open)

    def paths(self) -> list[str]:
        return [path for _method, path in self.requests]

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self.hang_up()


class FakeMoonraker(FakePrinter):
    driver = "moonraker"

    def __init__(self) -> None:
        super().__init__()
        self.metadata: dict[str, Any] | None = {"estimated_time": 3600, "gcode_start_byte": 100_000, "gcode_end_byte": 1_100_000}
        self.objects: dict[str, dict[str, Any]] = {
            "print_stats": {"filename": "part.gcode", "total_duration": 700.0, "print_duration": 600.0, "filament_used": 1200.0,
                            "state": "printing", "message": "", "info": {"total_layer": 100, "current_layer": 10}},
            "heater_bed": {"temperature": 60.0, "target": 60.0, "power": 0.3},
            "extruder": {"temperature": 215.0, "target": 215.0, "power": 0.4, "can_extrude": True, "pressure_advance": 0.04,
                         "smooth_time": 0.04, "motion_queue": None},
            "display_status": {"progress": 0.2, "message": None},
            "virtual_sdcard": {"file_path": "/home/pi/printer_data/gcodes/part.gcode", "progress": 0.25, "is_active": True,
                               "file_position": 300_000, "file_size": 1_200_000},
            "webhooks": {"state": "ready", "state_message": "Printer is ready"},
        }

    def answer(self, method: str, path: str, headers: dict[str, str], body: bytes) -> Any:
        parts = urllib.parse.urlsplit(path)
        if parts.path == "/printer/objects/query":
            status: dict[str, Any] = {}
            for item in parts.query.split("&"):
                name, _, fields = urllib.parse.unquote(item).partition("=")
                known = self.objects.get(name, {})
                status[name] = {k: known.get(k) for k in fields.split(",")} if fields else known  # null for what is not there
            return 200, {}, {"result": {"eventtime": 1.5, "status": status}}
        if parts.path == "/server/files/metadata":
            if self.metadata is None:
                return 404, {}, {"error": {"code": 404, "message": "Metadata not available"}}
            return 200, {}, {"result": self.metadata}
        return 200, {}, {"result": "ok"}


class FakeOctoPrint(FakePrinter):
    driver = "octoprint"

    def __init__(self) -> None:
        super().__init__()
        self.state = "Printing"
        self.progress: dict[str, Any] = {"completion": 25.0, "printTime": 300, "printTimeLeft": 900}

    def answer(self, method: str, path: str, headers: dict[str, str], body: bytes) -> Any:
        if path.startswith("/api/printer") and method == "GET":
            return 200, {}, {"state": {"text": self.state}, "temperature": {
                "tool0": {"actual": 205.0, "target": 210.0}, "bed": {"actual": 60.0, "target": 60.0}}}
        if path == "/api/job" and method == "GET":
            return 200, {}, {"state": self.state, "progress": self.progress, "job": {"file": {"name": "part.gcode"}}}
        return 204, {}, b""


class FakePrusaLink(FakePrinter):
    """Asks for a digest login, as a printer with the "maker" user does. Checks nonce, count and answer."""

    driver = "prusalink"
    password = "maker-secret"

    def __init__(self) -> None:
        super().__init__()
        self.nonces: dict[str, int] = {}  # each with the last count it was used with
        self.logins = 0
        self.state = "PRINTING"
        self.job: dict[str, Any] | None = {"id": 7, "progress": 33.0, "time_remaining": 1200, "time_printing": 600}

    def _logged_in(self, method: str, path: str, header: str) -> bool:
        got = dict(re.findall(r'(\w+)="?([^",]+)"?', header))
        nonce, count = got.get("nonce", ""), int(got.get("nc", "0"), 16)
        if nonce not in self.nonces or count <= self.nonces[nonce] or got.get("uri") != path:
            return False

        def md5(text: str) -> str:
            return hashlib.md5(text.encode()).hexdigest()

        ha1 = md5(f"maker:Printer API:{self.password}")
        want = md5(f"{ha1}:{nonce}:{got['nc']}:{got['cnonce']}:auth:{md5(f'{method}:{path}')}")
        if got.get("response") != want:
            return False
        self.nonces[nonce] = count
        return True

    def answer(self, method: str, path: str, headers: dict[str, str], body: bytes) -> Any:
        if not self._logged_in(method, path, headers.get("authorization", "")):
            self.logins += 1
            self.nonces[f"nonce{self.logins}"] = 0
            return 401, {"WWW-Authenticate": f'Digest realm="Printer API", qop="auth", nonce="nonce{self.logins}"'}, b"Unauthorized"
        if path == "/api/v1/status":
            answer: dict[str, Any] = {"printer": {"state": self.state, "temp_nozzle": 210.0, "target_nozzle": 210.0,
                                                  "temp_bed": 60.0, "target_bed": 60.0}, "storage": {"path": "/usb/"}}
            if self.job is not None:
                answer["job"] = self.job
            return 200, {}, answer
        if path == "/api/v1/job":
            if self.job is None:
                return 204, {}, b""
            return 200, {}, {**self.job, "state": self.state, "file": {"name": "PART~1.BGC", "display_name": "part.bgcode"}}
        return 204, {}, b""


class FakeDuet(FakePrinter):
    """RepRapFirmware: the frequent answer has no file details, these are asked for one by one ("key")."""

    driver = "duet_rrf"

    def __init__(self) -> None:
        super().__init__()
        self.status = "processing"
        self.password = ""
        self.sessions: set[str] = set()
        self.file: dict[str, Any] = {"fileName": "0:/gcodes/part.gcode", "size": 1_000_000}
        self.job: dict[str, Any] = {"duration": 600, "filePosition": 250_000, "layer": 5, "timesLeft": {"filament": 1700, "file": 1800, "slicer": 1500}}
        self.seq = 3
        self.upload_err = 0

    def answer(self, method: str, path: str, headers: dict[str, str], body: bytes) -> Any:
        close = {"Connection": "close"}  # the firmware serves one request per connection
        parts = urllib.parse.urlsplit(path)
        query = dict(urllib.parse.parse_qsl(parts.query))
        if parts.path == "/rr_connect":
            if self.password and query.get("password") != self.password:
                return 200, close, {"err": 1}
            key = str(1000 + len(self.requests))
            self.sessions.add(key)
            return 200, close, {"err": 0, "sessionTimeout": 8000, "sessionKey": int(key)}
        if self.password and headers.get("x-session-key") not in self.sessions:
            return 401, close, b"Not authorized"
        if parts.path == "/rr_model":
            if query.get("key") == "job":
                return 200, close, {"key": "job", "flags": query.get("flags"), "result": {**self.job, "file": self.file}}
            return 200, close, {"key": "", "flags": query.get("flags"), "result": {
                "heat": {"heaters": [{"active": 60, "current": 60.1, "state": "active"}, {"active": 215, "current": 214.8, "state": "active"}]},
                "job": self.job, "seqs": {"heat": 1, "job": self.seq}, "state": {"status": self.status}}}
        if parts.path == "/rr_upload":
            return 200, close, {"err": self.upload_err}
        return 200, close, {"buff": 255}


class FakeSnapmaker(FakePrinter):
    driver = "snapmaker_v1"

    def __init__(self) -> None:
        super().__init__()
        self.status: dict[str, Any] = {"status": "RUNNING", "nozzleTemperature": 210, "nozzleTargetTemperature": 210, "heatedBedTemperature": 60,
                                       "heatedBedTargetTemperature": 60, "fileName": "part.gcode", "progress": 0.6, "elapsedTime": 600, "remainingTime": 400}

    def answer(self, method: str, path: str, headers: dict[str, str], body: bytes) -> Any:
        return 200, {}, self.status if "/status" in path else {"ok": True}


class FakeElegoo(FakePrinter):
    """SDCP: a WebSocket for state and commands, plain HTTP for uploads."""

    driver = "elegoo_sdcp"

    def __init__(self) -> None:
        super().__init__()
        self.commands: list[int] = []
        self.print_info: dict[str, Any] = {"Status": 13, "CurrentLayer": 10, "TotalLayer": 100, "CurrentTicks": 600, "TotalTicks": 3600,
                                           "Filename": "part.gcode", "Progress": 17}
        self.current = [1]
        self.temps: dict[str, Any] = {"TempOfNozzle": 215.0, "TempTargetNozzle": 215.0, "TempOfHotbed": 60.0, "TempTargetHotbed": 60.0, "TempOfBox": 30.0}

    def answer(self, method: str, path: str, headers: dict[str, str], body: bytes) -> Any:
        return 200, {}, {"code": "000000", "success": True}

    def talk(self, handler: _Talk) -> None:
        accept = hub_mod.base64.b64encode(hashlib.sha1((handler.headers["Sec-WebSocket-Key"] + hub_mod._WS_GUID).encode()).digest()).decode()
        handler.wfile.write(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode())
        buf = b""
        while True:
            frame, buf = hub_mod.ws_decode_frame(buf)
            if frame is None:
                chunk = handler.connection.recv(4096)
                if not chunk:
                    return
                buf += chunk
                continue
            if frame["opcode"] == 8:
                return
            command = int(json.loads(frame["payload"])["Data"]["Cmd"])
            self.commands.append(command)
            if command == 0:
                reply = {"Status": {"CurrentStatus": self.current, "PrintInfo": self.print_info, **self.temps}, "Topic": "sdcp/status/MB"}
            else:
                reply = {"Data": {"Cmd": command, "Data": {"Ack": 0}}, "Topic": "sdcp/response/MB"}
            raw = json.dumps(reply).encode()
            handler.wfile.write(b"\x81\x7e" + struct.pack("!H", len(raw)) + raw)


def _get_or_websocket(self: Any) -> None:
    if self.path == "/websocket":
        self.close_connection = True
        self.server.fake.talk(self)
    else:
        self._serve()


_Talk.do_GET = _get_or_websocket  # type: ignore[method-assign]


class FakeFlashForge:
    """The line protocol on port 8899."""

    driver = "flashforge"

    def __init__(self) -> None:
        self.connections = 0
        self.lines: list[str] = []
        self.status = "BUILDING_FROM_SD"
        self._server = socket.create_server(("127.0.0.1", 0))
        self.port = int(self._server.getsockname()[1])
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self._server.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._talk, args=(conn,), daemon=True).start()

    def _talk(self, conn: socket.socket) -> None:
        with conn, conn.makefile("rb") as stream:
            for raw in stream:
                line = raw.decode().strip()
                self.lines.append(line)
                reply = {
                    "~M105": "T0:210/210 B:60/60\r\n",
                    "~M27": "SD printing byte 40/100\r\nLayer: 8/20\r\n",
                    "~M119": f"Endstop: X-max:0 Y-max:0 Z-max:0\r\nMachineStatus: {self.status}\r\nMoveMode: MOVING\r\nCurrentFile: part.gcode\r\n",
                }.get(line, "")
                try:
                    conn.sendall(f"CMD {line[1:].split()[0]} Received.\r\n{reply}ok\r\n".encode())
                except OSError:
                    return

    def close(self) -> None:
        try:
            self._server.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._server.close()


def hub_with(fake: Any, module: Any = None, **printer: Any) -> Any:
    hub = (module or hub_mod).PrintFarmHub(allow_loopback_urls=True)
    hub.upsert_printer({"id": "p1", "driver": fake.driver, "host": "127.0.0.1", "port": fake.port, **printer})
    return hub


class DriverTest(unittest.TestCase):
    def start(self, kind: Any, **printer: Any) -> Any:
        self.fake = kind()
        self.addCleanup(self.fake.close)
        self.hub = hub_with(self.fake, **printer)
        self.addCleanup(self.hub.delete_printer, "p1")
        return self.fake

    def upload(self, filename: str, data: bytes, *, start_print: bool) -> dict[str, Any]:
        """Through the driver alone: the hub itself first asks a printer whether it is free."""
        printer = self.hub._get_printer_internal("p1")
        return self.hub.drivers[printer["driver"]].upload(printer, filename, data, start_print=start_print)

    def poll(self) -> dict[str, Any]:
        result = self.hub.poll_printer("p1")
        self.assertTrue(result["ok"], result)
        return dict(result["telemetry"])


class TestKeptConnections(DriverTest):
    def test_polls_share_one_connection(self) -> None:
        for kind, requests in ((FakeMoonraker, 5), (FakeOctoPrint, 10), (FakeSnapmaker, 5)):
            with self.subTest(driver=kind.driver):
                fake = self.start(kind)
                fake.metadata = None  # Moonraker is asked for it once
                for _ in range(5):
                    self.poll()
                paths = [path for path in fake.paths() if "metadata" not in path]
                self.assertEqual((fake.connections, len(paths)), (1, requests))

    def test_a_printer_that_closed_the_idle_connection_is_reached_in_the_same_poll(self) -> None:
        fake = self.start(FakeMoonraker)
        self.poll()
        fake.hang_up()
        self.assertEqual(self.poll()["state"], "printing")
        self.assertEqual(fake.connections, 2)

    def test_a_poll_is_repeated_once_at_most(self) -> None:
        fake = self.start(FakeSnapmaker)
        self.poll()
        fake.requests.clear()
        with mock.patch.object(fake, "answer", return_value=None):
            self.assertFalse(self.hub.poll_printer("p1")["ok"])
        self.assertEqual(len(fake.requests), 2)
        self.assertEqual(self.hub.get_printer("p1")["state"], "offline")

    def test_a_command_is_never_sent_twice(self) -> None:
        cases = ((FakeMoonraker, "cancel", "/printer/print/cancel"), (FakeOctoPrint, "pause", "/api/job"),
                 (FakeSnapmaker, "pause", "/api/v1/pause"), (FakeDuet, "pause", "/rr_gcode?gcode=M25"))
        for kind, action, path in cases:
            with self.subTest(driver=kind.driver):
                fake = self.start(kind)
                self.poll()  # leaves a connection open
                fake.requests.clear()
                with mock.patch.object(fake, "answer", return_value=None):
                    self.assertFalse(self.hub.command_printer("p1", action)["ok"])
                self.assertEqual(fake.paths(), [path])

    def test_an_upload_is_never_sent_twice(self) -> None:
        fake = self.start(FakeMoonraker)
        self.poll()
        fake.requests.clear()
        with mock.patch.object(fake, "answer", return_value=None):
            self.assertFalse(self.upload("a.gcode", b"G28\n", start_print=True)["ok"])
        self.assertEqual(len(fake.requests), 1)

    def test_closed_when_the_printer_is_removed_or_gets_another_address_or_driver(self) -> None:
        fake = self.start(FakeMoonraker)
        self.poll()
        self.assertEqual(len(fake.open), 1)
        other = FakeMoonraker()
        self.addCleanup(other.close)
        self.hub.upsert_printer({"id": "p1", "port": other.port})
        self.poll()
        self.assertTrue(wait_until(lambda: not fake.open))
        self.hub.upsert_printer({"id": "p1", "driver": "snapmaker_v1"})
        self.assertTrue(wait_until(lambda: not other.open))
        self.hub.upsert_printer({"id": "p1", "driver": "moonraker"})
        self.poll()
        self.assertEqual(len(other.open), 1)
        self.hub.delete_printer("p1")
        self.assertTrue(wait_until(lambda: not other.open))

    def test_closed_when_the_printer_is_removed_during_a_poll(self) -> None:
        fake = self.start(FakeSnapmaker)
        asked, go_on = threading.Event(), threading.Event()
        self.addCleanup(go_on.set)
        answer = fake.answer

        def slowly(*args: Any) -> Any:
            asked.set()
            go_on.wait(10)
            return answer(*args)

        with mock.patch.object(fake, "answer", slowly):
            poll = threading.Thread(target=self.hub.poll_printer, args=("p1",))
            poll.start()
            self.assertTrue(asked.wait(10))
            self.hub.delete_printer("p1")
            go_on.set()
            poll.join(10)
        self.assertTrue(wait_until(lambda: not fake.open))
        self.assertEqual(self.hub._kept_connections._idle, {})
        self.assertEqual(self.hub._kept_connections._users, {})

    def test_redirects_stay_blocked(self) -> None:
        fake = self.start(FakeSnapmaker)
        with mock.patch.object(fake, "answer", return_value=(302, {"Location": f"http://127.0.0.1:{fake.port}/secret"}, b"")):
            result = self.hub.poll_printer("p1")
        self.assertIn("redirect blocked", result["error"])
        self.assertEqual(len(fake.requests), 1)

    def test_each_new_connection_is_checked(self) -> None:
        fake = self.start(FakeSnapmaker)
        self.hub.allow_loopback_urls = False
        self.assertIn("SSRF blocked", self.hub.poll_printer("p1")["error"])
        self.assertEqual(fake.connections, 0)

        # A name that leads to the printer when it is checked, and to this computer a moment later.
        with self.hub._lock:
            self.hub.printers["p1"]["host"] = "printer.lan"
        good, bad = (("192.168.1.50", fake.port),), (("127.0.0.1", fake.port),)
        answers = [[(socket.AF_INET, socket.SOCK_STREAM, 6, "", addr) for addr in addrs] for addrs in (good, bad)]
        with mock.patch.object(hub_mod.socket, "getaddrinfo", side_effect=lambda *_a, **_k: answers.pop(0)):
            result = self.hub.poll_printer("p1")
        self.assertIn("SSRF blocked loopback", result["error"])
        self.assertEqual(fake.requests, [])

    def test_a_huge_answer_is_cut_and_its_connection_not_used_again(self) -> None:
        fake = self.start(FakeSnapmaker)
        with mock.patch.object(fake, "answer", return_value=(200, {}, b" " * (2 * MB))):
            ok, _code, text = self.hub._http_call(f"http://127.0.0.1:{fake.port}/x", keep="p1")
        self.assertEqual((ok, len(text)), (True, hub_mod.MAX_RESP_BYTES))
        self.assertTrue(wait_until(lambda: not fake.open))


class TestPrusaLinkLogin(DriverTest):
    def test_one_login_and_one_request_per_poll(self) -> None:
        fake = self.start(FakePrusaLink, api_key=FakePrusaLink.password)
        for _ in range(5):
            telemetry = self.poll()
        self.assertEqual((telemetry["filename"], telemetry["progress_pct"], telemetry["remaining_sec"]), ("part.bgcode", 33.0, 1200))
        self.assertEqual(fake.logins, 1)
        self.assertEqual(fake.paths(), ["/api/v1/status"] * 2 + ["/api/v1/job"] + ["/api/v1/status"] * 4)

    def test_a_login_that_is_no_longer_known_is_renewed(self) -> None:
        fake = self.start(FakePrusaLink, api_key=FakePrusaLink.password)
        self.poll()
        fake.nonces.clear()
        self.poll()
        self.assertEqual(fake.logins, 2)

    def test_the_next_job_gets_its_own_name(self) -> None:
        fake = self.start(FakePrusaLink, api_key=FakePrusaLink.password)
        self.poll()
        fake.job = {**fake.job, "id": 8}
        fake.requests.clear()
        self.poll()
        self.assertIn("/api/v1/job", fake.paths())

    def test_a_wrong_password_is_not_shown(self) -> None:
        fake = self.start(FakePrusaLink, api_key="wrong-password")
        result = self.hub.poll_printer("p1")
        self.assertFalse(result["ok"])
        self.assertNotIn("wrong-password", json.dumps(result))
        self.assertEqual(len(fake.requests), 2)


class TestDuet(DriverTest):
    def test_the_file_is_asked_for_once_per_print(self) -> None:
        fake = self.start(FakeDuet)
        for _ in range(3):
            telemetry = self.poll()
        self.assertEqual((telemetry["filename"], telemetry["progress_pct"], telemetry["remaining_sec"], telemetry["elapsed_sec"]),
                         ("0:/gcodes/part.gcode", 25.0, 1500, 600))
        self.assertEqual(len(fake.requests), 4)
        fake.seq, fake.file = 4, {"fileName": "0:/gcodes/next.gcode", "size": 500_000}
        self.assertEqual((self.poll()["filename"], self.poll()["progress_pct"]), ("0:/gcodes/next.gcode", 50.0))

    def test_a_session_that_ended_is_not_tried_first(self) -> None:
        fake = self.start(FakeDuet, api_key="duet-secret")
        fake.password = "duet-secret"
        fake.status = "idle"
        self.poll()
        self.poll()
        self.assertEqual(len(fake.requests), 3, "one login for both polls")
        clock = time.monotonic()
        with mock.patch.object(hub_mod.time, "monotonic", side_effect=lambda: clock + 8.0):
            self.poll()
        self.assertEqual([path.split("?")[0] for path in fake.paths()[3:]], ["/rr_connect", "/rr_model"])

    def test_an_upload_the_printer_could_not_store_is_not_started(self) -> None:
        fake = self.start(FakeDuet)
        fake.upload_err = 1
        result = self.upload("a.gcode", b"G28\n", start_print=True)
        self.assertEqual((result["ok"], result["print_started"]), (False, False))
        self.assertEqual(len(fake.requests), 1)


class TestStates(DriverTest):
    """What each printer says, and what the hub makes of it: (state, the printer's own word)."""

    def check(self, set_state: Callable[[Any], None], expected: tuple[str, str]) -> dict[str, Any]:
        set_state(self.fake)
        telemetry = self.poll()
        self.assertEqual((telemetry["state"], telemetry["raw_state"]), expected)
        if expected[0] not in {"printing", "paused", "complete"}:
            self.assertIsNone(telemetry["remaining_sec"])
        return telemetry

    def test_moonraker(self) -> None:
        self.start(FakeMoonraker)
        for word, state in (("printing", "printing"), ("paused", "paused"), ("complete", "complete"), ("cancelled", "idle"),
                            ("error", "failed"), ("standby", "idle")):
            self.check(lambda f: f.objects["print_stats"].update(state=word), (state, word))
        self.check(lambda f: f.objects["webhooks"].update(state="shutdown"), ("failed", "shutdown"))

    def test_octoprint(self) -> None:
        self.start(FakeOctoPrint)
        for word, state in (("Printing", "printing"), ("Starting", "printing"), ("Resuming", "printing"), ("Finishing", "printing"),
                            ("Cancelling", "printing"), ("Pausing", "paused"), ("Paused", "paused"), ("Error: heater", "failed"),
                            ("Offline (Error: no line)", "failed")):
            self.check(lambda f: setattr(f, "state", word), (state, word.lower()))
        self.fake.state = "Operational"
        self.check(lambda f: setattr(f, "progress", {"completion": 100.0, "printTime": 1200, "printTimeLeft": 0}), ("complete", "operational"))
        self.check(lambda f: setattr(f, "progress", {"completion": None, "printTime": None, "printTimeLeft": None}), ("idle", "operational"))

    def test_prusalink(self) -> None:
        self.start(FakePrusaLink, api_key=FakePrusaLink.password)
        for word, state in (("PRINTING", "printing"), ("BUSY", "printing"), ("PAUSED", "paused"), ("ATTENTION", "paused")):
            self.check(lambda f: setattr(f, "state", word), (state, word.lower()))
        self.fake.job = None
        done = self.check(lambda f: setattr(f, "state", "FINISHED"), ("complete", "finished"))
        self.assertEqual((done["filename"], done["progress_pct"]), ("part.bgcode", 100.0))
        for word, state in (("STOPPED", "idle"), ("BUSY", "idle"), ("READY", "idle"), ("ERROR", "failed")):
            telemetry = self.check(lambda f: setattr(f, "state", word), (state, word.lower()))
            self.assertEqual(telemetry["filename"], "part.bgcode" if word == "STOPPED" else "")

    def test_duet(self) -> None:
        self.start(FakeDuet)
        for word, state in (("processing", "printing"), ("changingTool", "printing"), ("busy", "printing"), ("resuming", "printing"),
                            ("pausing", "paused"), ("paused", "paused"), ("halted", "failed")):
            self.check(lambda f: setattr(f, "status", word), (state, word.lower()))
        self.fake.job = {"duration": None, "filePosition": None}
        for word in ("busy", "changingTool", "idle"):
            self.check(lambda f: setattr(f, "status", word), ("idle", word.lower()))

    def test_elegoo(self) -> None:
        self.start(FakeElegoo)
        for number, expected in ((13, ("printing", "printing")), (16, ("printing", "preheating")), (15, ("printing", "leveling")),
                                 (10, ("printing", "file checking")), (6, ("paused", "paused")), (14, ("failed", "error")),
                                 (9, ("complete", "complete")), (8, ("idle", "stopped"))):
            self.check(lambda f: f.print_info.update(Status=number), expected)
        self.fake.current = [0]
        self.check(lambda f: f.print_info.update(Status=0), ("idle", "idle"))

    def test_elegoo_counts_seconds_for_filament_and_milliseconds_for_resin(self) -> None:
        fake = self.start(FakeElegoo)
        self.assertEqual((self.poll()["elapsed_sec"], self.poll()["remaining_sec"]), (600, 3000))
        fake.temps = {}
        fake.print_info.update(CurrentTicks=600_000, TotalTicks=3_600_000)
        self.assertEqual((self.poll()["elapsed_sec"], self.poll()["remaining_sec"]), (600, 3000))

    def test_flashforge(self) -> None:
        self.start(FakeFlashForge)
        for word, state in (("BUILDING_FROM_SD", "printing"), ("PAUSED", "paused"), ("BUILDING_COMPLETED", "complete"), ("READY", "idle")):
            telemetry = self.check(lambda f: setattr(f, "status", word), (state, word.lower()))
        self.assertEqual((telemetry["layer"], telemetry["total_layers"]), (8, 20))

    def test_snapmaker(self) -> None:
        self.start(FakeSnapmaker)
        for word, state in (("RUNNING", "printing"), ("PAUSED", "paused"), ("IDLE", "idle")):
            telemetry = self.check(lambda f: f.status.update(status=word), (state, word.lower()))
            self.assertEqual((telemetry["elapsed_sec"], telemetry["progress_pct"]), (600, 60.0))

    def test_bambu(self) -> None:
        for word, state in (("RUNNING", "printing"), ("PREPARE", "printing"), ("PAUSE", "paused"), ("FINISH", "complete"), ("FAILED", "failed")):
            telemetry = hub_mod.bambu_parse_report({"print": {"gcode_state": word, "mc_remaining_time": 5, "print_error": 0}})
            self.assertEqual((telemetry["state"], telemetry["raw_state"]), (state, word.lower()))
            self.assertEqual(telemetry["remaining_sec"], {"printing": 300, "paused": 300, "complete": 0}.get(state))

    def test_a_stopped_bambu_print_is_not_a_failed_one(self) -> None:
        session = hub_mod._BambuSession(("h", 1, "S", "c", True), 60)

        def news(**values: Any) -> tuple[str, str]:
            session._take({"type": "PUBLISH", "topic": "device/S/report", "payload": json.dumps({"print": values}).encode()})
            telemetry = hub_mod.bambu_parse_report({"print": session._state}, cancelled=session._cancelled)
            return telemetry["state"], telemetry["raw_state"]

        news(gcode_state="RUNNING", print_error=0)
        news(print_error=hub_mod.BAMBU_CANCELLED)
        self.assertEqual(news(print_error=0), ("printing", "running"))
        self.assertEqual(news(gcode_state="FAILED"), ("idle", "cancelled"))
        self.assertEqual(news(mc_percent=3), ("idle", "cancelled"))
        news(gcode_state="PREPARE")
        self.assertEqual(news(gcode_state="FAILED", print_error=117473286), ("failed", "failed"))


class TestMoonrakerTime(DriverTest):
    def at(self, elapsed: float, shown: float, position: int) -> tuple[float, int | None]:
        size = self.fake.objects["virtual_sdcard"]["file_size"]
        share = position / size
        self.fake.objects["print_stats"]["print_duration"] = elapsed
        self.fake.objects["virtual_sdcard"].update(progress=share, file_position=position)
        self.fake.objects["display_status"]["progress"] = share if shown < 0 else shown
        telemetry = self.poll()
        return telemetry["progress_pct"], telemetry["remaining_sec"]

    def test_the_file_is_asked_about_once(self) -> None:
        fake = self.start(FakeMoonraker)
        for _ in range(3):
            self.poll()
        self.assertEqual(sum("metadata" in path for path in fake.paths()), 1)
        fake.objects["print_stats"]["filename"] = "sub dir/b&c.gcode"
        self.poll()
        self.assertEqual(fake.paths()[-1], "/server/files/metadata?filename=sub%20dir/b%26c.gcode")

    def test_the_slicers_own_progress_counts_time(self) -> None:
        self.start(FakeMoonraker)
        self.assertEqual(self.at(1800, 0.5, 900_000), (50.0, 1800))
        self.assertEqual(self.at(3600, 0.5, 900_000), (50.0, 2700), "half as fast as planned: planned 1800, at this pace 3600")
        self.assertEqual(self.at(0, 0.0, 120_000), (0.0, 3600), "heating")

    def test_file_bytes_are_weighed_against_the_slicers_estimate(self) -> None:
        self.start(FakeMoonraker)
        self.assertEqual(self.at(0, -1, 110_000), (0.0, 3600))
        progress, left = self.at(1800, -1, 800_000)  # 70 % of the bytes after half of the planned time
        self.assertTrue(50 < progress < 70, progress)
        self.assertTrue(771 < left < 1800, left)
        self.assertEqual(self.at(3500, -1, 1_100_000), (100.0, 0))

    def test_without_an_estimate_nothing_is_guessed_at_the_start(self) -> None:
        fake = self.start(FakeMoonraker)
        fake.metadata = None
        self.assertEqual(self.at(600, -1, 48_000), (4.0, None))
        self.assertEqual(self.at(600, -1, 300_000), (25.0, 1800))

    def test_only_tools_that_exist_are_listed(self) -> None:
        self.start(FakeMoonraker)
        self.assertEqual([tool["id"] for tool in self.poll()["toolheads"]], ["T0"])


class TestPresets(unittest.TestCase):
    def test_prusa_printers_are_not_asked_for_pictures_they_do_not_have(self) -> None:
        for name in ("prusa-core-one", "prusa-mk4s", "prusa-xl", "prusa-mini", "prusa-mk35"):
            self.assertEqual(hub_mod.PRINTER_PRESETS[name]["camera_template"], "")
        self.assertIn("cameras/snap", hub_mod.PRINTER_PRESETS["generic-prusalink"]["camera_template"])


class TestUploads(DriverTest):
    DATA = bytes(range(256)) * (8 * MB // 256) + b"end"

    def test_the_file_arrives_whole_and_is_not_copied(self) -> None:
        form = hub_mod.build_multipart_form_data
        cases: tuple[tuple[Any, dict[str, Any], Any], ...] = (
            (FakeDuet, {}, None),
            (FakePrusaLink, {"api_key": FakePrusaLink.password}, None),
            (FakeMoonraker, {}, ({"print": "false"}, "file")),
            (FakeOctoPrint, {}, ({"select": "true", "print": "false"}, "file")),
            (FakeSnapmaker, {}, ({}, "file")),
        )
        for kind, printer, fields in cases:
            with self.subTest(driver=kind.driver), mock.patch.object(hub_mod.secrets, "token_hex", return_value="b" * 24):
                fake = self.start(kind, **printer)
                record = self.hub._get_printer_internal("p1")
                tracemalloc.start()
                try:
                    result = self.hub.drivers[kind.driver].upload(record, "a.gcode", self.DATA)
                    peak = tracemalloc.get_traced_memory()[1]
                finally:
                    tracemalloc.stop()
                self.assertTrue(result["ok"], result)
                sent = self.DATA if fields is None else form(fields[0], [(fields[1], "a.gcode", self.DATA, "application/octet-stream")])[1]
                self.assertEqual((fake.body_size, fake.body_sha), (len(sent), hashlib.sha256(sent).hexdigest()))
                self.assertLess(peak, 2 * MB)

    def test_elegoo_gets_all_pieces_in_order(self) -> None:
        fake = self.start(FakeElegoo)
        got = bytearray()

        def answer(_method: str, _path: str, headers: dict[str, str], _body: bytes) -> Any:
            got.extend(self.pieces.pop(0))
            return 200, {}, {"code": "000000", "success": True}

        self.pieces: list[bytes] = []
        real = hub_mod._multipart_body

        def noted(fields: dict[str, str], files: list[Any]) -> Any:
            self.assertEqual(int(fields["Offset"]), sum(len(piece) for piece in self.pieces) + len(got))
            self.pieces.append(bytes(files[0][2]))
            return real(fields, files)

        with mock.patch.object(fake, "answer", answer), mock.patch.object(hub_mod, "_multipart_body", noted):
            result = self.hub.drivers["elegoo_sdcp"].upload(self.hub._get_printer_internal("p1"), "a.gcode", self.DATA)
        self.assertEqual((result["ok"], result["chunks"], bytes(got) == self.DATA), (True, 9, True))

    def test_the_form_can_be_read_back(self) -> None:
        ctype, body = hub_mod.build_multipart_form_data({"print": "true"}, [("file", "a b.gcode", self.DATA, "application/octet-stream")])
        fields, files = hub_mod.parse_multipart_form_data(ctype, body)
        self.assertEqual((fields, files["file"]["filename"], files["file"]["data"] == self.DATA), ({"print": "true"}, "a b.gcode", True))

    def test_a_file_is_not_sent_just_to_be_refused(self) -> None:
        fake = self.start(FakePrusaLink, api_key=FakePrusaLink.password)
        self.assertTrue(self.upload("a.gcode", b"G28\n" * 1000, start_print=True)["print_started"])
        self.assertEqual([method for method, _path in fake.requests], ["GET", "GET", "PUT"])

    def test_a_slow_printer_has_as_long_as_it_needs(self) -> None:
        fake = self.start(FakeDuet)
        fake.slow = lambda _received: time.sleep(0.012)  # 128 blocks: longer than the time limit in all, never at once
        ok, code, text = self.hub._http_call(
            f"http://127.0.0.1:{fake.port}/rr_upload?name=a", method="POST", body=hub_mod._UploadBody([self.DATA]), timeout=1.0
        )
        self.assertEqual((ok, code), (True, 200), text)


MOVES = b"G1 X10.123 Y20.456 E0.01234\n" * 40_000  # over 1 MB


def png(width: int = 300, height: int = 300, size: int = 400) -> bytes:
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I4sII", 13, b"IHDR", width, height) + b"\x08\x06\x00\x00\x00" + bytes(size)


JPG = b"\xff\xd8\xff\xe0" + bytes(200)


def thumbnail_block(picture: bytes, size: str = "300x300", kind: str = "") -> bytes:
    text = hub_mod.base64.b64encode(picture).decode()
    lines = "".join(f"; {text[i:i + 78]}\n" for i in range(0, len(text), 78))
    return f";\n; thumbnail{kind} begin {size} {len(text)}\n{lines}; thumbnail{kind} end\n;\n".encode()


def three_mf(**members: Any) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in members.items():
            zf.writestr("Metadata/" + name.replace("__", "."), content)
    return buf.getvalue()


def bgcode(*blocks: tuple[int, int, bytes, bytes]) -> bytes:
    """(type, compression, parameters, content) each, with checksums."""
    out = bytearray(struct.pack("<4sIH", b"GCDE", 1, 1))
    for kind, compression, params, content in blocks:
        raw = zlib.compress(content) if compression else content
        block = struct.pack("<HHI", kind, compression, len(content)) + (struct.pack("<I", len(raw)) if compression else b"") + params + raw
        out += block + struct.pack("<I", zlib.crc32(block))
    return bytes(out)


class TestSlicedFiles(unittest.TestCase):
    def check(self, name: str, data: bytes, **expected: Any) -> None:
        meta = hub_mod.parse_gcode_metadata(name, data)
        self.assertEqual({key: meta[key] for key in expected}, expected)

    def test_orcaslicer_with_an_unused_filament_and_a_long_configuration(self) -> None:
        start_code = "; machine_start_gcode = " + "G4 P1\\n" * 12_000 + "\n"  # pushes the totals far from the end of the file
        data = (
            b"; HEADER_BLOCK_START\n; generated by OrcaSlicer 2.3.0 on 2025-01-01 at 10:00:00\n; total layer number: 120\n; HEADER_BLOCK_END\n"
            + thumbnail_block(png(size=90_000)) + b"M104 S150\n" + MOVES
            + b"; filament used [mm] = 0.00, 4128.33\n; filament used [g] = 0.00, 12.31\n; total filament used [g] = 12.31\n"
            b"; estimated printing time (normal mode) = 1d 2h 3m 4s\n; estimated first layer printing time (normal mode) = 1m 2s\n"
            b"; CONFIG_BLOCK_START\n; cool_plate_temp = 35,0\n; curr_bed_type = Textured PEI Plate\n; filament_type = PLA;PETG\n"
            b"; hot_plate_temp = 60,75\n; layer_height = 0.24\n" + start_code.encode()
            + b"; nozzle_diameter = 0.6\n; nozzle_temperature = 215,240\n; nozzle_temperature_initial_layer = 220,245\n"
            b"; printer_model = Voron 2.4 350\n; printer_settings_id = My Voron\n; textured_plate_temp = 60,80\n; CONFIG_BLOCK_END\n"
        )
        self.check("a.gcode", data, slicer="OrcaSlicer 2.3.0 on 2025-01-01 at 10:00:00", filament_type="PETG", filament_grams=12.31,
                   estimated_time_sec=93784, nozzle_temp=240.0, bed_temp=80.0, layer_height=0.24, nozzle_diameter=0.6,
                   printer_model="Voron 2.4 350")

    def test_prusaslicer(self) -> None:
        data = (
            b"; generated by PrusaSlicer 2.7.1+linux-x64 on 2024-01-01 at 10:00:00 UTC\n" + MOVES
            + b"; filament used [g] = 10.05, 2.10\n; total filament used [g] = 12.15\n; total filament used for wipe tower [g] = 1.00\n"
            b"; estimated printing time (normal mode) = 2h 30m 5s\n; estimated printing time (silent mode) = 3h 0m 0s\n"
            b"; bed_temperature = 60,60\n; filament_type = PLA;PVA\n; first_layer_temperature = 220,215\n; layer_height = 0.2\n"
            b"; nozzle_diameter = 0.4,0.4\n; printer_model = MK3SMMU2S\n; temperature = 210,215\n"
        )
        self.check("a.gcode", data, filament_type="PLA", filament_grams=12.15, estimated_time_sec=9005, nozzle_temp=210.0, bed_temp=60.0,
                   layer_height=0.2, nozzle_diameter=0.4, printer_model="MK3SMMU2S")

    def test_prusaslicer_binary(self) -> None:
        ini = b"\x00\x00"
        data = bgcode(
            (0, 0, ini, b"Producer=PrusaSlicer 2.7.0\n"),
            (3, 0, ini, b"printer_model=MK4\nfilament_type=PETG\nnozzle_diameter=0.4\nbed_temperature=85\nlayer_height=0.2\ntemperature=240\n"),
            (5, 0, struct.pack("<HHH", 2, 800, 600), b"qoif" + bytes(300_000)),
            (5, 0, struct.pack("<HHH", 0, 313, 173), png(313, 173)),
            (4, 0, ini, b"filament used [g]=22.64\nestimated printing time (normal mode)=1h 1m 1s\n"),
            (2, 1, ini, b"printer_settings_id=x\n"),
            (1, 0, b"\x00\x00", MOVES),
        )
        self.check("a.bgcode", data, slicer="PrusaSlicer 2.7.0", filament_type="PETG", filament_grams=22.64, estimated_time_sec=3661,
                   nozzle_temp=240.0, bed_temp=85.0, layer_height=0.2, nozzle_diameter=0.4, printer_model="MK4")
        self.assertEqual(hub_mod.extract_thumbnail("a.bgcode", data), (png(313, 173), "image/png"))

    def test_cura(self) -> None:
        data = (b";FLAVOR:Marlin\n;TIME:6666\n;Filament used: 2.34m\n;Layer height: 0.16\n;TARGET_MACHINE.NAME:Creality Ender-3\n"
                b";Generated with Cura_SteamEngine 5.4.0\nM140 S60\nM104 S200\n" + MOVES + b";TIME_ELAPSED:6600.1\n")
        self.check("a.gcode", data, slicer="Cura_SteamEngine 5.4.0", estimated_time_sec=6666, layer_height=0.16, nozzle_temp=200.0,
                   bed_temp=60.0, printer_model="Creality Ender-3", filament_grams=None)

    def test_bambu_studio(self) -> None:
        gcode = (b"; HEADER_BLOCK_START\n; BambuStudio 01.09.05.51\n; model printing time: 22m 17s; total estimated time: 28m 55s\n"
                 b"; total filament weight [g] : 10.31\n; HEADER_BLOCK_END\n; CONFIG_BLOCK_START\n; filament_type = PLA\n"
                 b"; printer_model = Bambu Lab P1S\n; CONFIG_BLOCK_END\n" + MOVES)
        self.check("a.gcode", gcode, slicer="BambuStudio 01.09.05.51", estimated_time_sec=1735, filament_grams=10.31, filament_type="PLA",
                   printer_model="Bambu Lab P1S")

        info = """<config><plate><metadata key="index" value="1"/><metadata key="printer_model_id" value="C12"/>
            <metadata key="prediction" value="3723"/><metadata key="weight" value="30.50"/>
            <filament id="2" type="PLA" color="#FFFFFF" used_m="1.0" used_g="3.00"/>
            <filament id="4" type="PETG" color="#000000" used_m="9.0" used_g="27.50"/></plate>
            <plate><metadata key="index" value="2"/><metadata key="prediction" value="99"/></plate></config>"""
        settings = json.dumps({"layer_height": "0.2", "nozzle_diameter": ["0.4"], "nozzle_temperature": ["200", "210", "220", "250"],
                               "curr_bed_type": "High Temp Plate", "hot_plate_temp": ["55", "56", "57", "70"]})
        project = three_mf(slice_info__config=info, project_settings__config=settings, plate_1__gcode=gcode, plate_1__png=png())
        self.check("a.gcode.3mf", project, slicer="BambuStudio 01.09.05.51", estimated_time_sec=3723, filament_grams=30.5,
                   filament_type="PETG", nozzle_temp=250.0, bed_temp=70.0, layer_height=0.2, nozzle_diameter=0.4)
        without_gcode_notes = three_mf(slice_info__config=info, plate_1__gcode=b"G28\n")
        self.check("a.gcode.3mf", without_gcode_notes, printer_model="Bambu Lab P1S", filament_grams=30.5)

    def test_the_end_of_a_packed_file_is_read_if_the_rest_does_not_say_it(self) -> None:
        end = b"; filament used [g] = 7.5\n; estimated printing time (normal mode) = 10m 0s\n; filament_type = ABS\n"
        self.check("a.gcode.3mf", three_mf(plate_1__gcode=MOVES * 20 + end), filament_grams=7.5, estimated_time_sec=600, filament_type="ABS")

    def test_nonsense_gives_empty_fields(self) -> None:
        empty = {"slicer": "", "filament_type": "", "filament_grams": None, "estimated_time_sec": None, "printer_model": ""}
        odd_time = b"; estimated printing time (normal mode) = " + b"9" * 5000 + b"h\n;TIME:\xc2\xb2\n"
        for name, data in (("a.gcode", b""), ("a.gcode", b"\x00\xff" * 5000), ("a.gcode", odd_time), ("a.3mf", b"PK\x03\x04 broken"),
                           ("a.bgcode", b"GCDE"), ("a.bgcode", b"GCDE" + b"\xff" * 400), ("a.bgcode", bgcode((3, 0, b"\0\0", b"=\n"))[:-9])):
            with self.subTest(name=name, data=data[:12]):
                self.check(name, data, **empty)
                self.assertIsNone(hub_mod.extract_thumbnail(name, data))

    def test_big_files_take_little_memory(self) -> None:
        archive = three_mf(plate_1__gcode=MOVES * 20)
        for name, data in (("a.gcode", MOVES * 20), ("a.gcode.3mf", archive)):
            with self.subTest(name=name):
                tracemalloc.start()
                try:
                    hub_mod.parse_gcode_metadata(name, data)
                    hub_mod.extract_thumbnail(name, data)
                    peak = tracemalloc.get_traced_memory()[1]
                finally:
                    tracemalloc.stop()
                self.assertLess(peak, 4 * MB)


class TestThumbnails(unittest.TestCase):
    def test_the_largest_usable_picture_of_a_gcode_file(self) -> None:
        big, small = png(600, 600, 100_000), png(48, 48)
        head = b"; generated by OrcaSlicer 2.3.0\n"
        blocks = thumbnail_block(small, "48x48") + thumbnail_block(b"qoif" + bytes(90), "900x900", "_QOI") + thumbnail_block(big, "600x600")
        self.assertEqual(hub_mod.extract_thumbnail("a.gcode", head + blocks + MOVES), (big, "image/png"))
        self.assertEqual(hub_mod.extract_thumbnail("a.gcode", head + thumbnail_block(JPG, "220x124", "_JPG") + MOVES), (JPG, "image/jpeg"))
        self.assertIsNone(hub_mod.extract_thumbnail("a.gcode", head + MOVES))

    def test_what_is_no_picture_or_too_large_is_left_out(self) -> None:
        ok = png(48, 48)
        limit = hub_mod.MAX_THUMBNAIL_BYTES
        for bad in (b"<svg onload=alert(1)>" + bytes(50), png(size=limit), png(60_000, 60_000), png(0, 5), b"\xff\xd8"):
            with self.subTest(bad=bad[:24]):
                self.assertIsNone(hub_mod.extract_thumbnail("a.gcode", thumbnail_block(bad)))
                self.assertIsNone(hub_mod.extract_thumbnail("a.3mf", three_mf(plate_1__png=bad)))
                self.assertIsNone(hub_mod.extract_thumbnail("a.bgcode", bgcode((5, 0, struct.pack("<HHH", 0, 9, 9), bad))))
                self.assertEqual(hub_mod.extract_thumbnail("a.gcode", thumbnail_block(bad) + thumbnail_block(ok, "48x48")), (ok, "image/png"))
        self.assertIsNone(hub_mod.extract_thumbnail("a.gcode", b"; thumbnail begin 300x300 400\n; not*base64\n; thumbnail end\n"))

    def test_the_picture_of_the_plate_that_is_printed(self) -> None:
        self.assertEqual(hub_mod.extract_thumbnail("a.gcode.3mf", three_mf(plate_1__png=png())), (png(), "image/png"))
        second = three_mf(plate_1__png=png(1, 1), plate_2__png=png(2, 2), plate_2__gcode=b"G28\n")
        self.assertEqual(hub_mod.extract_thumbnail("a.gcode.3mf", second), (png(2, 2), "image/png"))

    def test_an_archive_made_to_fill_the_memory(self) -> None:
        bomb = three_mf(plate_1__png=bytes(64 * MB), slice_info__config=bytes(64 * MB))
        crowd = io.BytesIO()
        with zipfile.ZipFile(crowd, "w") as zf:
            for number in range(20_000):
                zf.writestr(f"Metadata/{number:050d}", b"")
        for data in (bomb, crowd.getvalue()):
            tracemalloc.start()
            try:
                self.assertIsNone(hub_mod.extract_thumbnail("a.3mf", data))
                hub_mod.parse_gcode_metadata("a.3mf", data)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
            self.assertLess(peak, 4 * MB)


if __name__ == "__main__":
    unittest.main()
