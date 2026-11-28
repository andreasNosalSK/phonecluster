#!/usr/bin/env python3
"""PhoneCluster Automotive / Industrial CAN-Bus Telemetry Analyzer (`:8186`).

Pure-Python stdlib edge monitor for FRI UNIZA Embedded & Automotive labs:
- Accepts CAN frames via `POST /api/ingest` (`{id_hex, data_hex, bus, ts}` or raw
  `candump` lines like `(1700000000.000) vcan0 123#DEADBEEF`).
- Supports dynamic signal rules (`POST /api/signals`: `{id_hex, name, start_bit, bit_len, scale, offset, unit}`).
- Maintains bounded ring buffer (last 1000 frames), per-ID Hz frame rate, bus-load estimate,
  and decoded engineering values.
- Serves an offline live monitor UI at `GET /` and JSON telemetry at `GET /api/frames`.
"""

from __future__ import annotations

import collections
import html
import json
import math
import os
import re
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

MAX_BODY_BYTES = 512 * 1024
MAX_RING_FRAMES = 1000
_CANDUMP_RE = re.compile(
    r"^(?:\(\s*([0-9]+(?:\.[0-9]+)?)\s*\)\s+)?([A-Za-z0-9_.:-]+)\s+([0-9A-Fa-f]{1,8})#([0-9A-Fa-f]{0,16})$"
)
_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")


def parse_candump_line(line: str) -> dict[str, Any]:
    """Parse a standard SocketCAN `candump` line into a normalized CAN frame dict."""
    m = _CANDUMP_RE.fullmatch(str(line or "").strip())
    if not m:
        raise ValueError(f"Invalid candump frame syntax: {line!r}")
    ts = float(m.group(1)) if m.group(1) else time.time()
    bus = m.group(2)[:32]
    id_hex = f"{int(m.group(3), 16):03X}"
    data_hex = m.group(4).upper()
    if len(data_hex) % 2 != 0:
        raise ValueError(f"Odd-length CAN data hex: {data_hex!r}")
    return {"ts": ts, "bus": bus, "id_hex": id_hex, "data_hex": data_hex, "dlc": len(data_hex) // 2}


def decode_bitfield_signal(
    data_hex: str,
    *,
    start_bit: int,
    bit_len: int,
    scale: float = 1.0,
    offset: float = 0.0,
    signed: bool = False,
) -> float:
    """Decode a little-endian Intel CAN signal bitfield and apply `raw * scale + offset`."""
    raw_bytes = bytes.fromhex(data_hex) if data_hex else b""
    total_bits = len(raw_bytes) * 8
    if start_bit < 0 or bit_len < 1 or bit_len > 64 or (start_bit + bit_len) > total_bits:
        raise ValueError(f"Bitfield [{start_bit}:{start_bit + bit_len}] out of frame bounds ({total_bits} bits)")
    val_int = int.from_bytes(raw_bytes, byteorder="little", signed=False)
    raw_u = (val_int >> start_bit) & ((1 << bit_len) - 1)
    if signed and (raw_u & (1 << (bit_len - 1))):
        raw_val: int = raw_u - (1 << bit_len)
    else:
        raw_val = raw_u
    return round(raw_val * float(scale) + float(offset), 4)


class CanBusAnalyzer:
    """Bounded CAN-bus frame ring buffer, signal decoder, and rate/bus-load tracker."""

    def __init__(self, *, max_frames: int = MAX_RING_FRAMES, bitrate_bps: int = 500000) -> None:
        self.max_frames = max(10, int(max_frames))
        self.bitrate_bps = max(10000, int(bitrate_bps))
        self._lock = threading.Lock()
        self.frames: collections.deque[dict[str, Any]] = collections.deque(maxlen=self.max_frames)
        self.signals: dict[str, list[dict[str, Any]]] = {}
        self.decoded_latest: dict[str, dict[str, Any]] = {}
        self._id_timestamps: dict[str, collections.deque[float]] = {}

    def register_signal(self, rule: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(rule, dict):
            raise ValueError("Signal rule must be a JSON object")
        raw_id = str(rule.get("id_hex") or "").strip().upper().removeprefix("0X")
        if not raw_id or len(raw_id) > 8 or not _HEX_RE.fullmatch(raw_id):
            raise ValueError(f"Invalid id_hex: {rule.get('id_hex')!r}")
        id_hex = f"{int(raw_id, 16):03X}"
        name = str(rule.get("name") or "").strip()[:64]
        if not name:
            raise ValueError("Signal rule requires non-empty 'name'")
        start_bit = int(rule.get("start_bit", 0))
        bit_len = int(rule.get("bit_len", 8))
        scale = float(rule.get("scale", 1.0))
        offset = float(rule.get("offset", 0.0))
        unit = str(rule.get("unit") or "")[:16]
        signed = bool(rule.get("signed", False))
        if start_bit < 0 or bit_len < 1 or bit_len > 64 or (start_bit + bit_len) > 64:
            raise ValueError("Signal bitfield must lie within 0..64 bits")
        if not (math.isfinite(scale) and math.isfinite(offset)):
            raise ValueError("scale and offset must be finite numbers")
        clean = {
            "id_hex": id_hex,
            "name": name,
            "start_bit": start_bit,
            "bit_len": bit_len,
            "scale": scale,
            "offset": offset,
            "unit": unit,
            "signed": signed,
        }
        with self._lock:
            rules = self.signals.setdefault(id_hex, [])
            rules[:] = [r for r in rules if r["name"] != name]
            rules.append(clean)
        return clean

    def _normalize_frame(self, item: Any) -> dict[str, Any]:
        if isinstance(item, str):
            return parse_candump_line(item)
        if not isinstance(item, dict):
            raise ValueError("Frame entry must be a JSON object or candump line string")
        if "line" in item and isinstance(item["line"], str):
            return parse_candump_line(item["line"])
        raw_id = str(item.get("id_hex") or "").strip().upper().removeprefix("0X")
        if not raw_id or len(raw_id) > 8 or not _HEX_RE.fullmatch(raw_id):
            raise ValueError(f"Invalid id_hex: {item.get('id_hex')!r}")
        id_hex = f"{int(raw_id, 16):03X}"
        data_hex = str(item.get("data_hex") or "").strip().upper().replace(" ", "")
        if len(data_hex) > 16 or len(data_hex) % 2 != 0 or (data_hex and not _HEX_RE.fullmatch(data_hex)):
            raise ValueError(f"Invalid data_hex: {item.get('data_hex')!r}")
        ts = float(item.get("ts") if item.get("ts") is not None else time.time())
        bus = str(item.get("bus") or "can0")[:32]
        return {"ts": ts, "bus": bus, "id_hex": id_hex, "data_hex": data_hex, "dlc": len(data_hex) // 2}

    def ingest(self, payload: Any) -> dict[str, Any]:
        items: list[Any]
        if isinstance(payload, dict) and isinstance(payload.get("lines"), list):
            items = payload["lines"]
        elif isinstance(payload, dict) and isinstance(payload.get("frames"), list):
            items = payload["frames"]
        elif isinstance(payload, list):
            items = payload
        else:
            items = [payload]
        if len(items) > 1000:
            raise ValueError("Batch exceeds 1000 frames per request")

        ingested = 0
        decoded_now: dict[str, float] = {}
        with self._lock:
            for raw in items:
                frame = self._normalize_frame(raw)
                decoded: dict[str, Any] = {}
                for rule in self.signals.get(frame["id_hex"], []):
                    try:
                        val = decode_bitfield_signal(
                            frame["data_hex"],
                            start_bit=rule["start_bit"],
                            bit_len=rule["bit_len"],
                            scale=rule["scale"],
                            offset=rule["offset"],
                            signed=rule["signed"],
                        )
                        decoded[rule["name"]] = val
                        decoded_now[rule["name"]] = val
                        self.decoded_latest[rule["name"]] = {
                            "value": val,
                            "unit": rule["unit"],
                            "id_hex": frame["id_hex"],
                            "ts": frame["ts"],
                        }
                    except ValueError:
                        pass
                frame["decoded"] = decoded
                self.frames.append(frame)
                dq = self._id_timestamps.setdefault(frame["id_hex"], collections.deque(maxlen=64))
                dq.append(frame["ts"])
                ingested += 1
        return {"ingested": ingested, "buffered_frames": len(self.frames), "decoded": decoded_now}

    def snapshot(self, limit: int = 100) -> dict[str, Any]:
        with self._lock:
            frames_list = list(self.frames)
            rates: dict[str, float] = {}
            total_fps = 0.0
            for cid, dq in self._id_timestamps.items():
                if len(dq) >= 2:
                    dt = dq[-1] - dq[0]
                    hz = (len(dq) - 1) / dt if dt > 1e-6 else float(len(dq))
                elif len(dq) == 1:
                    hz = 1.0
                else:
                    hz = 0.0
                rates[cid] = round(hz, 2)
                total_fps += hz
            bus_load_pct = min(100.0, round((total_fps * 111.0 / self.bitrate_bps) * 100.0, 2))
            return {
                "service": "canbus-automotive-lab",
                "buffered_frames": len(frames_list),
                "max_frames": self.max_frames,
                "total_frame_rate_hz": round(total_fps, 2),
                "bus_load_pct": bus_load_pct,
                "id_rates_hz": rates,
                "decoded_signals": dict(self.decoded_latest),
                "signal_rules": [r for rules in self.signals.values() for r in rules],
                "frames": list(reversed(frames_list[-max(1, min(limit, self.max_frames)) :])),
            }

    def render_html(self) -> str:
        snap = self.snapshot(limit=40)
        sig_rows = "".join(
            f"<tr><td><strong>{html.escape(name)}</strong></td><td>0x{html.escape(info['id_hex'])}</td>"
            f"<td>{html.escape(str(info['value']))} {html.escape(info.get('unit', ''))}</td></tr>"
            for name, info in sorted(snap["decoded_signals"].items())
        )
        frame_rows = "".join(
            f"<tr><td>{html.escape('{:.3f}'.format(f['ts']))}</td><td>{html.escape(f['bus'])}</td>"
            f"<td>0x{html.escape(f['id_hex'])}</td><td><code>{html.escape(f['data_hex'])}</code></td>"
            f"<td>{html.escape(json.dumps(f.get('decoded') or {}))}</td></tr>"
            for f in snap["frames"][:30]
        )
        empty_sig = "<tr><td colspan='3'>Register signal rules via POST /api/signals</td></tr>"
        empty_frm = "<tr><td colspan='5'>No CAN frames ingested yet.</td></tr>"
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>PhoneCluster CAN-Bus Automotive Telemetry Lab</title>"
            "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;padding:20px;}"
            "table{border-collapse:collapse;width:100%;margin-top:8px;}th,td{border:1px solid #30363d;padding:6px 10px;text-align:left;}</style></head><body>"
            "<h1>CAN-Bus Automotive &amp; ECU Telemetry Monitor</h1>"
            f"<p>Buffered Frames: <strong>{snap['buffered_frames']}/{snap['max_frames']}</strong> · "
            f"Total Rate: <strong>{snap['total_frame_rate_hz']} Hz</strong> · "
            f"Est. Bus Load (500 kbps): <strong>{snap['bus_load_pct']}%</strong></p>"
            "<h2>Decoded ECU Signals</h2>"
            "<table><thead><tr><th>Signal</th><th>CAN ID</th><th>Value</th></tr></thead>"
            f"<tbody>{sig_rows or empty_sig}</tbody></table>"
            "<h2>Recent CAN Frames</h2>"
            "<table><thead><tr><th>Timestamp</th><th>Bus</th><th>ID</th><th>Payload</th><th>Decoded</th></tr></thead>"
            f"<tbody>{frame_rows or empty_frm}</tbody></table>"
            "</body></html>"
        )


def make_handler(analyzer: CanBusAnalyzer) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, ctype: str, raw: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", analyzer.render_html().encode("utf-8"))
            elif path == "/api/frames":
                self._send(HTTPStatus.OK, "application/json", json.dumps(analyzer.snapshot()).encode("utf-8"))
            elif path == "/api/signals":
                snap = analyzer.snapshot(limit=1)
                self._send(HTTPStatus.OK, "application/json", json.dumps({"signals": snap["signal_rules"]}).encode("utf-8"))
            else:
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path not in {"/api/ingest", "/api/signals"}:
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')
                return
            try:
                clen = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"invalid Content-Length"}')
                return
            if clen <= 0 or clen > MAX_BODY_BYTES:
                self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "application/json", b'{"error":"payload exceeds 512 KB"}')
                return
            raw_txt = self.rfile.read(clen).decode("utf-8", errors="replace")
            try:
                if path == "/api/signals":
                    obj = json.loads(raw_txt)
                    res = analyzer.register_signal(obj)
                else:
                    ct = (self.headers.get("Content-Type") or "").lower()
                    if "text/plain" in ct:
                        lines = [ln for ln in raw_txt.splitlines() if ln.strip()]
                        res = analyzer.ingest({"lines": lines})
                    else:
                        res = analyzer.ingest(json.loads(raw_txt))
            except (ValueError, json.JSONDecodeError) as exc:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                return
            self._send(HTTPStatus.OK, "application/json", json.dumps(res).encode("utf-8"))

    return Handler


def main() -> None:
    port = int(os.environ.get("PORT", "8186"))
    analyzer = CanBusAnalyzer()
    srv = ThreadingHTTPServer(("0.0.0.0", port), make_handler(analyzer))
    print(f"canbus_analyzer listening on 0.0.0.0:{port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
