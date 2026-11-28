#!/usr/bin/env python3
"""PhoneCluster Print Farm AI Failure Watcher (`:8180`).

Stdlib-first edge service for 3D printer failure / spaghetti detection:
- Pulls snapshots from `CAMERA_URL` (SSRF-validated) or accepts direct `POST /api/analyze`.
- Uses ONNX Runtime if `MODEL_PATH` + `onnxruntime` are installed, else pure-Python
  byte-entropy / edge-density / frame-diff spaghetti heuristic analyzer.
- Safe by default (`AUTO_PAUSE=FALSE`): only calls Moonraker `/printer/print/pause`
  or OctoPrint `/api/job` when `AUTO_PAUSE=TRUE` and consecutive failure streak
  reaches `FAILURE_STREAK_THRESHOLD` (default 3).
"""

from __future__ import annotations

import base64
import collections
import html
import ipaddress
import json
import math
import os
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024


def is_url_safe(raw_url: str, *, allow_public: bool = True) -> tuple[bool, str]:
    """Validate http/https URL and block link-local/cloud metadata/multicast/unspecified SSRF."""
    url = str(raw_url or "").strip()
    if not url or any(c.isspace() or ord(c) < 32 for c in url):
        return False, "empty or malformed URL"
    try:
        parsed = urllib.parse.urlsplit(url)
        _ = parsed.port
    except ValueError:
        return False, "invalid URL syntax"
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return False, "URL must use http:// or https:// with a hostname"
    host = parsed.hostname.strip().rstrip(".")
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError:
        try:
            ip = ipaddress.ip_address(host)
            infos = [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (str(ip), 0))]
        except ValueError:
            return False, f"unresolvable host '{host}'"
    for _fam, _ty, _pr, _cn, sockaddr in infos:
        ip_s = str(sockaddr[0]).split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(ip_s)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
        except ValueError:
            return False, "invalid resolved IP"
        if addr.is_link_local or addr.is_multicast or addr.is_unspecified:
            return False, f"SSRF blocked disallowed target IP {addr}"
        if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.IPv4Network("169.254.0.0/16"):
            return False, f"SSRF blocked metadata IP {addr}"
        if not allow_public and not (addr.is_private or addr.is_loopback):
            return False, f"SSRF blocked non-LAN target IP {addr}"
    return True, ""


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = float(len(data))
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def _edge_variation(data: bytes) -> float:
    if len(data) < 2:
        return 0.0
    step = max(1, len(data) // 8192)
    sample = data[::step]
    if len(sample) < 2:
        return 0.0
    diffs = sum(abs(sample[i] - sample[i - 1]) for i in range(1, len(sample)))
    return diffs / ((len(sample) - 1) * 255.0)


def _frame_diff_ratio(cur: bytes, prev: bytes | None) -> float:
    if not prev or not cur:
        return 0.0
    n = min(len(cur), len(prev), 8192)
    if n <= 0:
        return 0.0
    s_cur = cur[:n]
    s_prev = prev[:n]
    diff = sum(abs(s_cur[i] - s_prev[i]) for i in range(n))
    return diff / (n * 255.0)


def analyze_frame_bytes(
    raw_bytes: bytes,
    prev_bytes: bytes | None = None,
    *,
    model_path: str = "",
    threshold: float = 0.65,
) -> dict[str, Any]:
    """Score a snapshot frame for 3D print failure (`0.0` calm -> `1.0` chaotic spaghetti).

    Uses ONNX Runtime when `model_path` exists and `onnxruntime` + `numpy` are available,
    otherwise falls back to a deterministic pure-Python entropy + edge-variation heuristic.
    """
    if not raw_bytes:
        return {
            "score": 0.0,
            "is_failure": False,
            "backend": "empty",
            "entropy_bits": 0.0,
            "edge_variation": 0.0,
            "frame_diff": 0.0,
            "bytes": 0,
        }

    # Optional ONNX inference path when user provides a compiled classifier model
    if model_path and Path(model_path).is_file():
        try:
            import numpy as np  # type: ignore[import-not-found]
            import onnxruntime as ort  # type: ignore[import-not-found]

            sess = ort.InferenceSession(model_path, providers=["CPUExecutionProvider"])
            inp = sess.get_inputs()[0]
            shape = [d if isinstance(d, int) and d > 0 else 1 for d in inp.shape]
            arr = np.frombuffer(raw_bytes[: int(np.prod(shape))], dtype=np.uint8).astype(np.float32) / 255.0
            if arr.size < int(np.prod(shape)):
                arr = np.pad(arr, (0, int(np.prod(shape)) - arr.size))
            out = sess.run(None, {inp.name: arr.reshape(shape)})
            raw_score = float(np.ravel(out[0])[0])
            score = max(0.0, min(1.0, raw_score))
            return {
                "score": round(score, 4),
                "is_failure": score >= threshold,
                "backend": "onnxruntime",
                "entropy_bits": round(_shannon_entropy(raw_bytes[:16384]), 3),
                "edge_variation": round(_edge_variation(raw_bytes), 4),
                "frame_diff": round(_frame_diff_ratio(raw_bytes, prev_bytes), 4),
                "bytes": len(raw_bytes),
            }
        except Exception:
            pass

    # Pure-Python stdlib fallback: combines Shannon byte entropy, local gradient variation, and frame diff
    ent = _shannon_entropy(raw_bytes[:16384])  # 0..8 bits
    edge = _edge_variation(raw_bytes)  # 0..1
    fdiff = _frame_diff_ratio(raw_bytes, prev_bytes)  # 0..1
    ent_norm = min(1.0, max(0.0, (ent - 3.5) / 4.2))
    edge_norm = min(1.0, max(0.0, edge * 3.0))
    diff_norm = min(1.0, max(0.0, fdiff * 2.5))
    score = round(min(1.0, max(0.0, 0.50 * ent_norm + 0.35 * edge_norm + 0.15 * diff_norm)), 4)
    return {
        "score": score,
        "is_failure": score >= threshold,
        "backend": "stdlib-heuristic",
        "entropy_bits": round(ent, 3),
        "edge_variation": round(edge, 4),
        "frame_diff": round(fdiff, 4),
        "bytes": len(raw_bytes),
    }


class PrintFarmWatcher:
    """Thread-safe stateful print failure monitor with streak tracking & gated auto-pause."""

    def __init__(
        self,
        *,
        camera_url: str = "",
        moonraker_url: str = "",
        octoprint_url: str = "",
        octoprint_api_key: str = "",
        mqtt_host: str = "",
        model_path: str = "",
        auto_pause: bool = False,
        streak_threshold: int = 3,
        score_threshold: float = 0.65,
        check_interval_sec: float = 5.0,
        allow_public_urls: bool = False,
    ) -> None:
        self.camera_url = camera_url.strip()
        self.moonraker_url = moonraker_url.strip().rstrip("/")
        self.octoprint_url = octoprint_url.strip().rstrip("/")
        self.octoprint_api_key = octoprint_api_key.strip()
        self.mqtt_host = mqtt_host.strip()
        self.model_path = model_path.strip()
        self.auto_pause = bool(auto_pause)
        self.streak_threshold = max(1, int(streak_threshold))
        self.score_threshold = max(0.1, min(0.99, float(score_threshold)))
        self.check_interval_sec = max(1.0, float(check_interval_sec))
        self.allow_public_urls = bool(allow_public_urls)

        self._lock = threading.Lock()
        self._prev_bytes: bytes | None = None
        self.failure_streak = 0
        self.pause_triggered_count = 0
        self.last_pause_result = ""
        self.last_error = ""
        self.history: collections.deque[dict[str, Any]] = collections.deque(maxlen=200)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _trigger_printer_pause(self, reason: str) -> str:
        """Pause Moonraker or OctoPrint ONLY when `auto_pause` is explicitly enabled."""
        if not self.auto_pause:
            return "alert-only (AUTO_PAUSE=FALSE)"
        results: list[str] = []
        if self.moonraker_url:
            ok_u, err_u = is_url_safe(self.moonraker_url, allow_public=self.allow_public_urls)
            if ok_u:
                try:
                    req = urllib.request.Request(
                        f"{self.moonraker_url}/printer/print/pause",
                        data=b"{}",
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        results.append(f"moonraker:HTTP {resp.status}")
                except (urllib.error.URLError, OSError) as exc:
                    results.append(f"moonraker:err({exc})")
            else:
                results.append(f"moonraker:blocked({err_u})")
        if self.octoprint_url:
            ok_u, err_u = is_url_safe(self.octoprint_url, allow_public=self.allow_public_urls)
            if ok_u:
                try:
                    hdrs = {"Content-Type": "application/json"}
                    if self.octoprint_api_key:
                        hdrs["X-Api-Key"] = self.octoprint_api_key
                    req = urllib.request.Request(
                        f"{self.octoprint_url}/api/job",
                        data=json.dumps({"command": "pause", "action": "pause"}).encode("utf-8"),
                        headers=hdrs,
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=5.0) as resp:
                        results.append(f"octoprint:HTTP {resp.status}")
                except (urllib.error.URLError, OSError) as exc:
                    results.append(f"octoprint:err({exc})")
            else:
                results.append(f"octoprint:blocked({err_u})")
        if self.mqtt_host and shutil.which("mosquitto_pub"):
            try:
                subprocess.run(
                    [
                        "mosquitto_pub",
                        "-h",
                        self.mqtt_host,
                        "-t",
                        "printfarm/ai/alert",
                        "-m",
                        json.dumps({"event": "print_failure_pause", "reason": reason, "ts": int(time.time())}),
                    ],
                    capture_output=True,
                    timeout=4.0,
                )
            except (OSError, subprocess.SubprocessError):
                pass
        return "; ".join(results) if results else "no printer URL configured"

    def evaluate_frame(self, raw_bytes: bytes, *, source: str = "upload") -> dict[str, Any]:
        with self._lock:
            prev = self._prev_bytes
            self._prev_bytes = raw_bytes[:65536]
        res = analyze_frame_bytes(
            raw_bytes,
            prev,
            model_path=self.model_path,
            threshold=self.score_threshold,
        )
        pause_called = False
        pause_detail = ""
        with self._lock:
            if res["is_failure"]:
                self.failure_streak += 1
            else:
                self.failure_streak = 0
            streak = self.failure_streak
            should_pause = streak >= self.streak_threshold

        if should_pause:
            pause_detail = self._trigger_printer_pause(
                f"failure streak {streak}/{self.streak_threshold} (score={res['score']})"
            )
            if self.auto_pause:
                pause_called = True
                with self._lock:
                    self.pause_triggered_count += 1
            with self._lock:
                self.last_pause_result = pause_detail

        record = {
            "ts": int(time.time()),
            "source": source,
            **res,
            "failure_streak": streak,
            "streak_threshold": self.streak_threshold,
            "auto_pause_enabled": self.auto_pause,
            "pause_triggered": pause_called,
            "pause_detail": pause_detail,
        }
        with self._lock:
            self.history.appendleft(record)
        return record

    def fetch_and_analyze_url(self, url: str) -> dict[str, Any]:
        ok_u, err_u = is_url_safe(url, allow_public=self.allow_public_urls)
        if not ok_u:
            raise ValueError(f"Camera URL rejected by SSRF guard: {err_u}")
        req = urllib.request.Request(url, headers={"User-Agent": "PhoneCluster-PrintWatcher/1.0"})
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            raw = resp.read(MAX_SNAPSHOT_BYTES + 1)
            if len(raw) > MAX_SNAPSHOT_BYTES:
                raise ValueError("Snapshot exceeds 4 MB limit")
        return self.evaluate_frame(raw, source=url)

    def start_background_poll(self) -> None:
        if not self.camera_url:
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._poll_loop, name="printfarm-watcher", daemon=True)
        self._thread.start()

    def stop_background_poll(self) -> None:
        self._stop.set()

    def _poll_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.fetch_and_analyze_url(self.camera_url)
                with self._lock:
                    self.last_error = ""
            except Exception as exc:
                with self._lock:
                    self.last_error = str(exc)[:200]
            self._stop.wait(self.check_interval_sec)

    def status(self) -> dict[str, Any]:
        with self._lock:
            hist = list(self.history)
            return {
                "service": "printfarm-ai-watcher",
                "camera_url_configured": bool(self.camera_url),
                "moonraker_configured": bool(self.moonraker_url),
                "octoprint_configured": bool(self.octoprint_url),
                "auto_pause": self.auto_pause,
                "streak_threshold": self.streak_threshold,
                "score_threshold": self.score_threshold,
                "failure_streak": self.failure_streak,
                "pause_triggered_count": self.pause_triggered_count,
                "last_pause_result": self.last_pause_result,
                "last_error": self.last_error,
                "latest": hist[0] if hist else None,
                "history": hist[:50],
            }

    def render_html(self) -> str:
        st = self.status()
        latest = st["latest"] or {}
        badge = "ALERT" if latest.get("is_failure") else "OK"
        rows = "".join(
            f"<tr><td>{html.escape(time.strftime('%H:%M:%S', time.localtime(h['ts'])))}</td>"
            f"<td>{html.escape(str(h['score']))}</td>"
            f"<td>{'FAILURE' if h['is_failure'] else 'OK'}</td>"
            f"<td>{int(h['failure_streak'])}/{int(h['streak_threshold'])}</td>"
            f"<td>{html.escape(str(h.get('backend', '')))}</td>"
            f"<td>{html.escape(str(h.get('pause_detail', '') or '-'))}</td></tr>"
            for h in st["history"][:25]
        )
        err_html = (
            f"<p style='color:#f85149;'>Last error: {html.escape(st['last_error'])}</p>"
            if st["last_error"]
            else ""
        )
        empty_row = "<tr><td colspan='6'>No frames analyzed yet.</td></tr>"
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>PhoneCluster Print Farm AI Watcher</title>"
            "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;padding:20px;}"
            "table{border-collapse:collapse;width:100%;margin-top:12px;}th,td{border:1px solid #30363d;padding:6px 10px;text-align:left;}"
            ".pill{display:inline-block;padding:3px 10px;border-radius:999px;background:#1f6feb;font-weight:700;}</style></head><body>"
            f"<h1>Print Farm AI Failure Watcher <span class='pill'>{html.escape(badge)}</span></h1>"
            f"<p>Auto-Pause: <strong>{'ENABLED' if st['auto_pause'] else 'DISABLED (Alert-Only Safe Default)'}</strong> · "
            f"Streak: <strong>{int(st['failure_streak'])}/{int(st['streak_threshold'])}</strong> · "
            f"Pauses Triggered: <strong>{int(st['pause_triggered_count'])}</strong></p>"
            f"{err_html}"
            "<p>API: <code>GET /api/status</code> · <code>POST /api/analyze</code> (JSON <code>{image_b64}</code> or raw bytes)</p>"
            "<table><thead><tr><th>Time</th><th>Score</th><th>State</th><th>Streak</th><th>Backend</th><th>Action</th></tr></thead>"
            f"<tbody>{rows or empty_row}</tbody></table>"
            "</body></html>"
        )


def make_handler(watcher: PrintFarmWatcher) -> type[BaseHTTPRequestHandler]:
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
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", watcher.render_html().encode("utf-8"))
            elif path == "/api/status":
                self._send(HTTPStatus.OK, "application/json", json.dumps(watcher.status()).encode("utf-8"))
            else:
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path != "/api/analyze":
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')
                return
            try:
                clen = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"invalid Content-Length"}')
                return
            if clen <= 0 or clen > MAX_BODY_BYTES:
                self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "application/json", b'{"error":"payload size invalid or > 4 MB"}')
                return
            raw = self.rfile.read(clen)
            ct = (self.headers.get("Content-Type") or "").lower()
            try:
                if "application/json" in ct:
                    obj = json.loads(raw.decode("utf-8"))
                    if not isinstance(obj, dict):
                        raise ValueError("JSON body must be an object")
                    if obj.get("image_b64"):
                        img_bytes = base64.b64decode(str(obj["image_b64"]), validate=True)
                        res = watcher.evaluate_frame(img_bytes, source=str(obj.get("source") or "api-b64"))
                    elif obj.get("url"):
                        res = watcher.fetch_and_analyze_url(str(obj["url"]))
                    else:
                        raise ValueError("Provide 'image_b64' or 'url'")
                else:
                    res = watcher.evaluate_frame(raw, source="api-raw")
            except (ValueError, urllib.error.URLError, OSError) as exc:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                return
            self._send(HTTPStatus.OK, "application/json", json.dumps(res).encode("utf-8"))

    return Handler


def main() -> None:
    port = int(os.environ.get("PORT", "8180"))
    watcher = PrintFarmWatcher(
        camera_url=os.environ.get("CAMERA_URL", ""),
        moonraker_url=os.environ.get("MOONRAKER_URL", ""),
        octoprint_url=os.environ.get("OCTOPRINT_URL", ""),
        octoprint_api_key=os.environ.get("OCTOPRINT_API_KEY", ""),
        mqtt_host=os.environ.get("MQTT_HOST") or os.environ.get("PHONECLUSTER_MQTT_HOST", ""),
        model_path=os.environ.get("MODEL_PATH", ""),
        auto_pause=os.environ.get("AUTO_PAUSE", "FALSE").strip().upper() in {"1", "TRUE", "YES"},
        streak_threshold=int(os.environ.get("FAILURE_STREAK_THRESHOLD", "3")),
        score_threshold=float(os.environ.get("SCORE_THRESHOLD", "0.65")),
        check_interval_sec=float(os.environ.get("CHECK_INTERVAL_SEC", "5")),
        allow_public_urls=os.environ.get("ALLOW_PUBLIC_URLS", "FALSE").strip().upper() in {"1", "TRUE", "YES"},
    )
    watcher.start_background_poll()
    srv = ThreadingHTTPServer(("0.0.0.0", port), make_handler(watcher))
    print(f"printfarm_ai_watcher listening on 0.0.0.0:{port} (AUTO_PAUSE={watcher.auto_pause})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        watcher.stop_background_poll()
        srv.server_close()


if __name__ == "__main__":
    main()
