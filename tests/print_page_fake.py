"""A pretend PrintFarm Hub for looking at and testing its page: loopback only, no printers, nothing written.

Run by hand with: PYTHONPATH=tests python3 tests/print_page_fake.py [printers] [port], then open the address it prints.
"""

from __future__ import annotations

import copy
import gzip
import importlib.util
import json
import math
import struct
import sys
import threading
import time
import urllib.parse
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

HUB_FILE = Path(__file__).resolve().parent.parent / "scripts" / "apps" / "printfarm_hub.py"
TOKEN = "page-test-token"


def load_hub() -> Any:
    spec = importlib.util.spec_from_file_location("printfarm_hub_page", HUB_FILE)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["printfarm_hub_page"] = mod
    spec.loader.exec_module(mod)
    return mod


def png(width: int, height: int, pixel: Any, *, alpha: bool = False) -> bytes:
    """A picture from pixel(x, y) -> (r, g, b) or (r, g, b, a)."""
    rows = b"".join(b"\0" + b"".join(bytes(pixel(x, y)) for x in range(width)) for y in range(height))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    head = struct.pack(">IIBBBBB", width, height, 8, 6 if alpha else 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", head) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def camera_picture(tint: int) -> bytes:
    """Something like a view into a printer: a lit chamber, a bed and a print."""
    def pixel(x: int, y: int) -> tuple[int, int, int]:
        light = 70 - abs(x - 160) // 5 + (180 - y) // 6
        if y > 140 - (x % 160) // 40:
            return (120 + light // 4, 96 + light // 4, 40)
        if 110 < x < 200 and 60 < y:
            k = 60 + (30 if (y // 3) % 2 else 0) - abs(x - 150) // 2
            return (max(0, k + tint % 97), max(0, k + tint % 61), max(0, k + tint % 131))
        return (light // 2 + 12, light // 2 + 16, light // 2 + 20)
    return png(320, 180, pixel)


def thumbnail_picture(rgb: tuple[int, int, int]) -> bytes:
    """A small shaded pot on nothing, like the preview pictures slicers put into their files."""
    def pixel(x: int, y: int) -> tuple[int, int, int, int]:
        v = (y - 10) / 76.0
        half = 24 + 11 * math.sin(v * 3.3 + 0.4)
        if not 0 <= v <= 1 or abs(x - 48) > half:
            return (0, 0, 0, 0)
        shade = 0.55 + 0.45 * math.cos((x - 40) / half * 1.35) + (0.05 if (x + y) % 12 < 4 else 0)
        return (*[min(255, int(c * shade)) for c in rgb], 255)
    return png(96, 96, pixel, alpha=True)


# preset, name, state, progress, minutes left, material, colours, file, has a next job, bed clear
_FLEET: list[tuple[Any, ...]] = [
    ("snapmaker-u1", "Snapmaker U1", "printing", 63.4, 72, "PLA", ["F2C230", "E4572E", "2E86AB", "F4F4F0"], "dragon_articulated_4col.gcode"),
    ("prusa-core-one", "Prusa CORE One", "complete", 100.0, 0, "PETG", ["2F9E6E"], "cable-chain-links_PETG.bgcode"),
    ("bambu-a1", "Bambu A1", "printing", 18.0, 214, "PLA", ["1B1B1E", "E05FA0", "F6F6F6", "39A0ED"], "plant_pot_spiral.gcode.3mf"),
    ("voron-klipper", "Voron 2.4", "paused", 41.0, 95, "ABS", ["B4232A"], "skirt_front_a.gcode"),
    ("sovol-sv08", "Sovol SV08", "idle", 0.0, None, "PLA", [], ""),
    ("elegoo-neptune-4", "Neptune 4", "failed", 27.0, None, "TPU", [], "phone_case_flex.gcode"),
    ("prusa-mini", "Prusa MINI", "offline", 0.0, None, "PLA", [], ""),
]


class FakeHub:
    """The answers of the hub. `new=False` leaves out every field that older hubs do not have."""

    def __init__(self, printers: int = 7, *, new: bool = True, token: str = TOKEN) -> None:
        self.mod = load_hub()
        self.new, self.token = new, token
        self.calls: list[tuple[str, str, Any]] = []
        self.asked: list[str] = []
        self.fail_with = 0
        self.hang_pictures = threading.Event()
        self.lock = threading.Lock()
        now = int(time.time())
        self.printers = [self._printer(i, now) for i in range(printers)]
        first = [p["id"] for p in self.printers] or ["none"]

        def pid(i: int) -> str:
            return first[i % len(first)]

        self.queue: list[dict[str, Any]] = [
            self._job("job-now1", pid(0), _FLEET[0][7], "printing", 11880, 86.0, "PLA", now - 9000),
            self._job("job-a", pid(1), "hinge_set_v3.gcode", "queued", 5400, 31.5, "PETG", now - 4000),
            self._job("job-b", "any" if new else pid(4), "desk_hook_x6.gcode", "queued", 7860, 54.0, "PLA", now - 3000),
            self._job("job-c", pid(0), "lamp_shade_vase_mode.gcode", "queued", 25200, 142.0, "PLA", now - 2000),
            self._job("job-old", pid(1), _FLEET[1][7], "finished", 8200, 48.0, "PETG", now - 20000),
            self._job("job-bad", pid(5), _FLEET[5][7], "failed", 6200, 38.0, "TPU", now - 30000),
        ]
        if new:
            self.queue[2]["needs"] = {"material": "PLA", "model": ""}
            for p in self.printers[:1]:
                p["current_print"] = {"id": "print-now", "job_id": "job-now1", "filename": _FLEET[0][7], "source": "hub-upload", "started_at": now - 7300}
        self.settings = {"currency": "€", "price_per_kg": {"PLA": 21.9, "PETG": 24.5}, "price_per_kwh": 0.18}
        results = ["finished"] * 5 + ["failed", "finished", "cancelled"]
        self.history = [{
            "id": f"h{i}", "printer_id": pid(i), "printer_name": self.printers[i % len(first)]["name"] if self.printers else "",
            "filename": ["bracket_left.gcode", "vase_twisted.gcode", "gridfinity_4x2.gcode", "fan_duct_v7.gcode"][i % 4],
            "started_at": now - 86400 * i // 2 - 9000, "ended_at": now - 86400 * i // 2 - 1800, "duration_sec": 7200 + i * 371,
            "result": results[i % 8], "material": ["PLA", "PETG", "TPU"][i % 3], "filament_grams": 20.5 + i * 3,
            "cost": round(0.45 + i * 0.13, 2), "source": "hub", "has_thumbnail": i % 2 == 0} for i in range(64)]
        self.alerts = [
            {"ts": now - 340, "kind": "print_failed", "message": "Neptune 4: phone_case_flex.gcode failed at 27 %"},
            {"ts": now - 1900, "kind": "print_finished", "message": "Prusa CORE One: cable-chain-links_PETG.bgcode finished"},
        ]
        self.workers = [{"id": "aiw-1", "kind": "printfarm-ai-node", "url": "http://10.77.2.2:8181", "name": "pixel-vision", "healthy": True,
                         "last_backend": "stdlib-vision-cv", "last_latency_ms": 212.4, "requests": 812, "failures": 3, "last_error": ""}]

    def _printer(self, i: int, now: int) -> dict[str, Any]:
        preset_id, name, state, pct, left, material, colours, filename = _FLEET[i % len(_FLEET)]
        preset = self.mod.PRINTER_PRESETS[preset_id]
        more = f" {i // len(_FLEET) + 1}" if i >= len(_FLEET) else ""
        live = state in ("printing", "paused")
        heads = preset["toolheads"]
        telemetry: dict[str, Any] = {
            "online": state != "offline", "state": state, "nozzle_temp": 214.8 if live else 24.0, "nozzle_target": 215.0 if live else 0.0,
            "bed_temp": 60.1 if live else 23.0, "bed_target": 60.0 if live else 0.0, "chamber_temp": 38.0 if preset_id == "voron-klipper" else None,
            "toolheads": [{"id": f"T{n}", "temp": (214.8 if n == 0 else 150.0) if live else 24.0, "target": (215.0 if n == 0 else 150.0) if live else 0.0}
                          for n in range(heads)],
            "progress_pct": pct, "filename": filename, "layer": int(pct * 2.4) if live else None, "total_layers": 240 if live else None,
            "updated_at": now, "error": "Connection refused" if state == "offline" else "",
        }
        if colours and heads == 1 and len(colours) > 1:
            telemetry["ams_slots"] = [{"slot": f"AMS0-{n}", "material": material, "color": c + "FF", "remain_pct": 80 - n * 20} for n, c in enumerate(colours)]
        elif colours:
            for head, colour in zip(telemetry["toolheads"], colours):
                head["color"] = colour
        printer = {
            "id": preset_id + more.replace(" ", "-"), "name": name + more, "preset_id": preset_id, "brand": preset["brand"], "model": preset["model"],
            "driver": preset["driver"], "host": f"192.168.1.{50 + i}", "port": preset["default_port"], "url": "", "camera_url": "", "material": material,
            "toolheads_count": heads, "ams_supported": preset["ams_supported"], "auto_pause": False, "state": state, "telemetry": telemetry,
            "api_key": "***REDACTED***", "spool_id": 0, "serial": "", "mainboard_id": "",
            "ai": {"score": 0.04, "is_failure": state == "failed", "label": "spaghetti" if state == "failed" else "ok", "worker_url": "http://10.77.2.2:8181",
                   "backend": "stdlib-vision-cv", "latency_ms": 212.4, "failure_streak": 0, "last_check_ts": now},
            "snapshot_path": f"/api/printers/{preset_id}/snapshot", "created_at": now, "updated_at": now,
        }
        if self.new:
            telemetry["remaining_sec"] = left * 60 if left else None
            telemetry["elapsed_sec"] = 7300 if live else None
            printer.update(auto_next=i % 7 in (1, 4), bed_clear=live or i % 7 not in (1, 4), last_print_id=f"print-{i}", current_print=None, stats={"prints": 41 + i, "hours": 312.5, "hours_since_service": 212.0 if i % 7 == 3 else 80.0},
                           service_every_hours=200 if i % 7 in (0, 3) else 0, watts=120)
        elif live:
            telemetry["print_duration_sec"] = 7300
        return printer

    def _job(self, jid: str, pid: str, name: str, status: str, seconds: int, grams: float, material: str, created: int) -> dict[str, Any]:
        job: dict[str, Any] = {
            "id": jid, "printer_id": pid, "filename": name, "size_bytes": 4_200_000, "status": status, "created_at": created, "source": "hub-upload",
            "metadata": {"slicer": "OrcaSlicer 2.3", "filament_type": material, "filament_grams": grams, "estimated_time_sec": seconds, "nozzle_temp": 215.0},
        }
        if self.new:
            job["has_thumbnail"] = jid in ("job-now1", "job-b", "job-c")
        return job

    def status(self) -> dict[str, Any]:
        states = [p["telemetry"]["state"] for p in self.printers]
        return {
            "service": "printfarm-hub", "auto_pause": False, "printers": self.printers, "queue": self.queue, "ai_workers": self.workers, "alerts": self.alerts,
            "fleet": {"printing_count": states.count("printing"), "online_count": len(states) - states.count("offline"),
                      "paused_or_failed": states.count("paused") + states.count("failed")},
            "integrations": {}, "material_grams": {"PLA": 2310.0}, "last_ai_briefing": None,
        }

    def tick(self) -> None:
        """What a poll of the printers changes: times, temperatures and progress."""
        with self.lock:
            for p in self.printers:
                t = p["telemetry"]
                t["updated_at"] += 5
                p["updated_at"] += 5
                if t["state"] == "printing":
                    t["progress_pct"] = min(99.9, round(t["progress_pct"] + 0.1, 1))
                    t["nozzle_temp"] = 214.0 + (t["updated_at"] % 3) / 2

    # Changes, as the hub makes them ---------------------------------------------------------------------------
    def post(self, path: str, body: Any) -> tuple[int, Any]:
        part = path.strip("/").split("/")
        printer = next((p for p in self.printers if len(part) > 2 and part[1] == "printers" and p["id"] == part[2]), None)
        job = next((j for j in self.queue if len(part) > 2 and part[1] == "queue" and j["id"] == part[2]), None)
        last = part[-1]
        if last == "upload":
            self.queue.append(self._job(f"job-u{len(self.queue)}", part[2], "uploaded.gcode", "queued", 3600, 20.0, "PLA", int(time.time())))
            return 201, {"ok": True, "queued": True, "filename": "uploaded.gcode", "printer_id": part[2]}
        if printer and last == "command":
            to = {"pause": "paused", "resume": "printing", "cancel": "idle", "estop": "failed"}.get(body["action"])
            if to:
                printer["telemetry"]["state"] = to
            return 200, {"ok": True, "detail": ""}
        if printer and self.new and last == "bed-clear":
            if body.get("print_id") and body["print_id"] != printer["last_print_id"]:
                return 400, {"error": "Another print has ended since then: please look at the bed again"}
            printer["bed_clear"] = True
            queued = next((j for j in self.queue if j["status"] == "queued" and j["printer_id"] in (printer["id"], "any")), None)
            if queued is None or not printer["auto_next"]:
                return 200, {"ok": True, "started": False, "reason": "no job in the queue fits this printer", "job_id": "", "bed_clear": True}
            queued["status"] = "printing"
            return 200, {"ok": True, "started": True, "reason": "", "job_id": queued["id"], "bed_clear": True}
        if printer and self.new and last == "serviced":
            printer["stats"]["hours_since_service"] = 0.0
            return 200, {"ok": True}
        if printer and last == "poll":
            return 200, {"ok": True}
        if printer and last == "ai-check":
            return 200, {"score": 0.07, "label": "ok", "worker_url": "http://10.77.2.2:8181"}
        if job and last == "start":
            job["status"] = "printing"
            return 200, {"ok": True, "status": "printing"}
        if job and self.new and last == "move":
            self.queue.remove(job)
            self.queue.insert(int(body["to"]), job)
            return 200, {"ok": True}
        if job and self.new and last == "again":
            self.queue.append({**copy.deepcopy(job), "id": f"job-again{len(self.queue)}", "status": "queued"})
            return 201, {"ok": True}
        if path == "/api/settings" and self.new:
            self.settings.update(body)
            return 200, {"ok": True, **self.settings}
        if path == "/api/printers":
            return 200, {"ok": True, "printer": {"id": body["id"]}}
        if path == "/api/ai/workers":
            return 200, {"ok": True, "worker": {"url": body["url"]}}
        if path == "/api/ai/briefing":
            return 200, {"briefing": "Two printers are busy, one waits for you."}
        return 404, {"error": "not found"}


def make_server(hub: FakeHub, port: int = 0) -> ThreadingHTTPServer:
    page = hub.mod._WEB_UI_HTML.encode("utf-8")
    pictures: dict[str, bytes] = {}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def answer(self, code: int, kind: str, raw: bytes, **headers: str) -> None:
            if "gzip" in str(self.headers.get("Accept-Encoding")) and not kind.startswith("image/"):
                raw = gzip.compress(raw, 6)
                headers["Content-Encoding"] = "gzip"
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(raw)))
            for name, value in headers.items():
                self.send_header(name.replace("_", "-"), value)
            self.end_headers()
            self.wfile.write(raw)

        def json(self, code: int, obj: Any) -> None:
            with hub.lock:
                raw = json.dumps(obj).encode("utf-8")
            self.answer(code, "application/json", raw)

        def do_GET(self) -> None:  # noqa: N802
            path, _, query = self.path.partition("?")
            hub.asked.append(self.path)
            if path == "/":
                self.answer(200, "text/html; charset=utf-8", page, Content_Security_Policy=(
                    "default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'"))
            elif path.endswith(("/snapshot", "/thumbnail")):
                name = path.split("/")[-2]
                while path.endswith("snapshot") and hub.hang_pictures.is_set():
                    time.sleep(0.05)
                if name == "sovol-sv08":
                    self.json(502, {"error": "no camera"})
                    return
                if path not in pictures:
                    colour = [(240, 190, 50), (70, 160, 220), (230, 90, 60)][zlib.crc32(name.encode()) % 3]
                    pictures[path] = camera_picture(zlib.crc32(name.encode())) if path.endswith("snapshot") else thumbnail_picture(colour)
                self.answer(200, "image/png", pictures[path], Cache_Control="no-store" if path.endswith("snapshot") else "max-age=3600")
            elif hub.fail_with:
                self.json(hub.fail_with, {"error": "broken for the test"})
            elif path == "/api/status":
                self.json(200, hub.status())
            elif path == "/api/presets":
                self.json(200, {"presets": list(hub.mod.PRINTER_PRESETS.values())})
            elif path == "/api/settings" and hub.new:
                self.json(200, hub.settings)
            elif path == "/api/history" and hub.new:
                asked = urllib.parse.parse_qs(query)
                items = [h for h in hub.history if asked.get("printer_id", [""])[0] in ("", h["printer_id"])]
                results = [h["result"] for h in items]
                self.json(200, {"items": items[:int(asked.get("limit", ["50"])[0])], "totals": {
                    "prints": len(items), **{k: results.count(k) for k in ("finished", "failed", "cancelled")},
                    "hours": round(sum(h["duration_sec"] for h in items) / 3600, 1), "filament_grams": sum(h["filament_grams"] for h in items),
                    "cost": round(sum(h["cost"] for h in items), 2)}})
            else:
                self.json(404, {"error": "not found"})

        def change(self) -> None:
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            path = self.path.partition("?")[0]
            body: Any = None
            if raw and "json" in str(self.headers.get("Content-Type")):
                body = json.loads(raw)
            hub.calls.append((self.command, self.path, body if body is not None else len(raw)))
            if hub.token and self.headers.get("Authorization") != "Bearer " + hub.token:
                self.json(401, {"error": "unauthorized: send Authorization: Bearer <APP_API_TOKEN>"})
                return
            with hub.lock:
                if self.command == "POST":
                    code, obj = hub.post(path, body)
                else:
                    name = path.rsplit("/", 1)[-1]
                    code, obj = 200, {"ok": True}
                    if self.command == "DELETE":
                        hub.queue = [j for j in hub.queue if j["id"] != name]
                        hub.printers = [p for p in hub.printers if p["id"] != name]
                        hub.workers = [w for w in hub.workers if w["id"] != name]
                    else:
                        for p in hub.printers:
                            if p["id"] == name:
                                p.update(body)
            self.json(code, obj)

        do_POST = do_PUT = do_DELETE = change

    class Server(ThreadingHTTPServer):
        daemon_threads = True

        def handle_error(self, request: Any, client_address: Any) -> None:
            return  # a browser that closes in the middle of a picture

    return Server(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    fake = FakeHub(int(sys.argv[1]) if len(sys.argv) > 1 else 7)
    server = make_server(fake, int(sys.argv[2]) if len(sys.argv) > 2 else 0)
    print(f"http://127.0.0.1:{server.server_address[1]}/  token: {TOKEN}", flush=True)
    server.serve_forever()
