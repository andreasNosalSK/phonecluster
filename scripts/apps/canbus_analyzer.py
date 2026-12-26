#!/usr/bin/env python3
"""PhoneCluster Automotive / Industrial CAN-Bus Telemetry Analyzer (`:8186`).

Pure-Python stdlib edge monitor for FRI UNIZA Embedded & Automotive labs:
- Accepts CAN frames via `POST /api/ingest` (`{id_hex, data_hex, bus, ts}` or raw
  `candump` lines like `(1700000000.000) vcan0 123#DEADBEEF`).
- Supports dynamic signal rules (`POST /api/signals`: `{id_hex, name, start_bit, bit_len, scale, offset, unit}`),
  kept in `signal_rules.json` next to this program, so that they are still there after a restart.
- Maintains bounded ring buffer (last 1000 frames), per-ID Hz frame rate, bus-load estimate,
  and decoded engineering values.
- Serves an offline live monitor UI at `GET /` and JSON telemetry at `GET /api/frames`.

Auth: `POST` requests require `Authorization: Bearer $APP_API_TOKEN` (generated per cluster by the
PhoneCluster Master; `pc apps credentials canbus-automotive-lab`). Without a token the write API is disabled.
"""

from __future__ import annotations

import collections
import hmac
import html
import json
import math
import os
import re
import signal
import sys
import tempfile
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

MAX_BODY_BYTES = 512 * 1024
MAX_RING_FRAMES = 1000
MAX_TRACKED_IDS = 1024
MAX_SIGNAL_RULES = 512
_RATE_WINDOW_SEC = 10.0
_CANDUMP_RE = re.compile(
    r"^(?:\(\s*([0-9]+(?:\.[0-9]+)?)\s*\)\s+)?([A-Za-z0-9_.:-]+)\s+([0-9A-Fa-f]{1,8})#([0-9A-Fa-f]{0,16})$"
)
_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")


def _as_finite_float(val: Any, name: str) -> float:
    if isinstance(val, bool):
        raise ValueError(f"{name} must be a number, not bool")
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"{name} must be a finite number")
    return f


def _as_int(val: Any, name: str) -> int:
    if isinstance(val, bool):
        raise ValueError(f"{name} must be an integer, not bool")
    if isinstance(val, float) and (not math.isfinite(val) or not val.is_integer()):
        raise ValueError(f"{name} must be an integer")
    return int(val)


def parse_candump_line(line: str) -> dict[str, Any]:
    """Parse a standard SocketCAN `candump` line into a normalized CAN frame dict."""
    m = _CANDUMP_RE.fullmatch(str(line or "").strip())
    if not m:
        raise ValueError(f"Invalid candump frame syntax: {line!r}")
    ts = _as_finite_float(m.group(1), "ts") if m.group(1) else time.time()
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
    sc = _as_finite_float(scale, "scale")
    off = _as_finite_float(offset, "offset")
    val_int = int.from_bytes(raw_bytes, byteorder="little", signed=False)
    raw_u = (val_int >> start_bit) & ((1 << bit_len) - 1)
    if signed and (raw_u & (1 << (bit_len - 1))):
        raw_val: int = raw_u - (1 << bit_len)
    else:
        raw_val = raw_u
    out = raw_val * sc + off
    if not math.isfinite(out):
        raise ValueError("Decoded signal overflowed finite range")
    return round(out, 4)


class CanBusAnalyzer:
    """Bounded CAN-bus frame ring buffer, signal decoder, and rate/bus-load tracker."""

    def __init__(self, *, max_frames: int = MAX_RING_FRAMES, bitrate_bps: int = 500000,
                 rules_file: Path | None = None) -> None:
        self.max_frames = max(10, _as_int(max_frames, "max_frames"))
        self.bitrate_bps = max(10000, _as_int(bitrate_bps, "bitrate_bps"))
        self._lock = threading.Lock()
        self.frames: collections.deque[dict[str, Any]] = collections.deque(maxlen=self.max_frames)
        self.signals: dict[str, list[dict[str, Any]]] = {}
        self.decoded_latest: dict[str, dict[str, Any]] = {}
        self._id_timestamps: collections.OrderedDict[str, collections.deque[float]] = collections.OrderedDict()
        self._rules_file: Path | None = None  # set after loading, or each rule would be written again
        if rules_file is not None:
            self._load_rules(rules_file)
            self._rules_file = rules_file

    def _load_rules(self, path: Path) -> None:
        try:
            saved = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return
        except (OSError, ValueError) as exc:
            print(f"WARN: cannot read the signal rules in {path}: {exc}", flush=True)
            return
        for rule in saved if isinstance(saved, list) else []:
            try:
                self.register_signal(rule)
            except (ValueError, TypeError) as exc:
                print(f"WARN: skipped a signal rule in {path}: {exc}", flush=True)

    def _save_rules_locked(self) -> None:
        if self._rules_file is None:
            return
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(prefix=".signal_rules.", dir=self._rules_file.parent)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump([r for rules in self.signals.values() for r in rules], fh)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._rules_file)
        except OSError as exc:
            print(f"WARN: cannot save the signal rules, they are lost at the next restart: {exc}", flush=True)
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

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
        start_bit = _as_int(rule.get("start_bit", 0), "start_bit")
        bit_len = _as_int(rule.get("bit_len", 8), "bit_len")
        scale = _as_finite_float(rule.get("scale", 1.0), "scale")
        offset = _as_finite_float(rule.get("offset", 0.0), "offset")
        unit = str(rule.get("unit") or "")[:16]
        signed = bool(rule.get("signed", False))
        if start_bit < 0 or bit_len < 1 or bit_len > 64 or (start_bit + bit_len) > 64:
            raise ValueError("Signal bitfield must lie within 0..64 bits")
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
            total_rules = sum(len(v) for v in self.signals.values())
            existing_for_id = self.signals.get(id_hex, [])
            replacing = any(r["name"] == name for r in existing_for_id)
            if not replacing and total_rules >= MAX_SIGNAL_RULES:
                raise ValueError(f"Maximum signal rules ({MAX_SIGNAL_RULES}) reached")
            rules = self.signals.setdefault(id_hex, [])
            if clean in rules:
                return clean  # sent again, for example by a script at every start
            rules[:] = [r for r in rules if r["name"] != name]
            rules.append(clean)
            self._save_rules_locked()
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
        ts = _as_finite_float(item["ts"], "ts") if item.get("ts") is not None else time.time()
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
                        if rule["name"] not in self.decoded_latest and len(self.decoded_latest) >= MAX_SIGNAL_RULES:
                            self.decoded_latest.pop(next(iter(self.decoded_latest)))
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
                cid = frame["id_hex"]
                dq = self._id_timestamps.get(cid)
                if dq is None:
                    while len(self._id_timestamps) >= MAX_TRACKED_IDS:
                        self._id_timestamps.popitem(last=False)
                    dq = collections.deque(maxlen=64)
                    self._id_timestamps[cid] = dq
                else:
                    self._id_timestamps.move_to_end(cid)
                dq.append(frame["ts"])
                ingested += 1
        return {"ingested": ingested, "buffered_frames": len(self.frames), "decoded": decoded_now}

    def snapshot(self, limit: int = 100) -> dict[str, Any]:
        with self._lock:
            frames_list = list(self.frames)
            ref_ts = max((f["ts"] for f in frames_list), default=time.time())
            cutoff = ref_ts - _RATE_WINDOW_SEC
            rates: dict[str, float] = {}
            total_fps = 0.0
            stale_ids: list[str] = []
            for cid, dq in self._id_timestamps.items():
                recent = [t for t in dq if t >= cutoff]
                if not recent:
                    if dq and (ref_ts - max(dq)) > 60.0:
                        stale_ids.append(cid)
                    continue
                if len(recent) >= 2:
                    dt = max(recent) - min(recent)
                    hz = (len(recent) - 1) / dt if dt > 1e-6 else float(len(recent))
                else:
                    hz = 1.0 / _RATE_WINDOW_SEC
                rates[cid] = round(hz, 2)
                total_fps += hz
            for cid in stale_ids:
                self._id_timestamps.pop(cid, None)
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
                "frames": list(reversed(frames_list[-max(1, min(int(limit), self.max_frames)) :])),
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
        kbps = self.bitrate_bps // 1000
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>PhoneCluster CAN-Bus Automotive Telemetry Lab</title>"
            "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;padding:20px;}"
            "table{border-collapse:collapse;width:100%;margin-top:8px;}th,td{border:1px solid #30363d;padding:6px 10px;text-align:left;}</style></head><body>"
            "<h1>CAN-Bus Automotive &amp; ECU Telemetry Monitor</h1>"
            f"<p>Buffered Frames: <strong>{snap['buffered_frames']}/{snap['max_frames']}</strong> · "
            f"Total Rate: <strong>{snap['total_frame_rate_hz']} Hz</strong> · "
            f"Est. Bus Load ({kbps} kbps): <strong>{snap['bus_load_pct']}%</strong></p>"
            "<h2>Decoded ECU Signals</h2>"
            "<table><thead><tr><th>Signal</th><th>CAN ID</th><th>Value</th></tr></thead>"
            f"<tbody>{sig_rows or empty_sig}</tbody></table>"
            "<h2>Recent CAN Frames</h2>"
            "<table><thead><tr><th>Timestamp</th><th>Bus</th><th>ID</th><th>Payload</th><th>Decoded</th></tr></thead>"
            f"<tbody>{frame_rows or empty_frm}</tbody></table>"
            "</body></html>"
        )


def resolve_api_token(explicit: str | None = None) -> str:
    """Token guarding this service's write API: `explicit`, else `$APP_API_TOKEN` ("" disables writes)."""
    raw = os.environ.get("APP_API_TOKEN", "") if explicit is None else explicit
    token = str(raw or "").strip()
    return "" if token.startswith("{{") else token


def bearer_matches(header_value: str | None, expected: str) -> bool:
    """Constant-time `Authorization: Bearer <token>` check; an unset expected token never matches."""
    scheme, _, supplied = str(header_value or "").strip().partition(" ")
    if not expected or scheme.lower() != "bearer":
        return False
    return hmac.compare_digest(supplied.strip().encode("utf-8"), expected.encode("utf-8"))


class _HardenedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32


def make_handler(analyzer: CanBusAnalyzer, api_token: str | None = None) -> type[BaseHTTPRequestHandler]:
    write_token = resolve_api_token(api_token)

    class Handler(BaseHTTPRequestHandler):
        def setup(self) -> None:
            super().setup()
            try:
                self.request.settimeout(10.0)
            except OSError:
                pass

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, ctype: str, raw: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def _send_json(self, code: int, data: Any) -> None:
            self._send(code, "application/json", json.dumps(data, allow_nan=False).encode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", analyzer.render_html().encode("utf-8"))
            elif path == "/api/frames":
                self._send_json(HTTPStatus.OK, analyzer.snapshot())
            elif path == "/api/signals":
                snap = analyzer.snapshot(limit=1)
                self._send_json(HTTPStatus.OK, {"signals": snap["signal_rules"]})
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path not in {"/api/ingest", "/api/signals"}:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
            if not write_token:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "write API disabled: set APP_API_TOKEN (PhoneCluster generates it at deploy time)"},
                )
                return
            if not bearer_matches(self.headers.get("Authorization"), write_token):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized: send Authorization: Bearer <APP_API_TOKEN>"})
                return
            try:
                clen = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid Content-Length"})
                return
            if clen <= 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "empty request body"})
                return
            if clen > MAX_BODY_BYTES:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "payload exceeds 512 KB"})
                return
            raw_bytes = self.rfile.read(clen)
            if len(raw_bytes) != clen:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "truncated request body"})
                return
            try:
                raw_txt = raw_bytes.decode("utf-8")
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
            except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, res)

    return Handler


def main() -> None:
    # In a container this is process 1, which ignores SIGTERM without a handler: stopping took 10 seconds.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    port = int(os.environ.get("PORT", "8186"))
    analyzer = CanBusAnalyzer(rules_file=Path(__file__).resolve().with_name("signal_rules.json"))
    if not resolve_api_token():
        print("WARN: APP_API_TOKEN is not set; the write API is disabled.", flush=True)
    srv = _HardenedHTTPServer(("0.0.0.0", port), make_handler(analyzer))
    print(f"canbus_analyzer listening on 0.0.0.0:{port}", flush=True)
    try:
        srv.serve_forever(poll_interval=3600)  # requests wake it; the default wakes the phone twice a second
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
