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
                status[name] = {k: v for k, v in known.items() if not fields or k in fields.split(",")}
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
