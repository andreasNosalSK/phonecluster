#!/usr/bin/env python3
"""PhoneCluster USB Nova Fitness SDS011 PM2.5/PM10 Bridge (`:8194`).

Generic laser particulate sensor bridge with **auto-sleep laser protection**:
- Default cycle: wakes SDS011 laser for `WARMUP_SEC` (30 s) every `POLL_INTERVAL_SEC` (300 s),
  collects checksum-verified PM2.5/PM10 frames, takes the median reading, and immediately puts
  the laser diode back to sleep (extends diode life from ~1 yr to 5+ yrs).
- Supports direct USB serial (`SDS011_PORT=/dev/ttyUSB0` via `pyserial` on Tier 2 Debian)
  OR LAN TCP serial bridge (`SDS011_TCP_HOST`/`SDS011_TCP_PORT` e.g. `ser2net` on Tier 3 Docker).
- Publishes readings to `AIR_QUALITY_HUB_URL` (`POST /api/ingest`, SSRF-validated) and/or
  MQTT (`MQTT_HOST`) with optional Home Assistant MQTT Auto-Discovery.
"""

from __future__ import annotations

import html
import ipaddress
import json
import os
import shutil
import socket
import statistics
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


def build_sds011_sleep_cmd(*, sleep: bool) -> bytes:
    """Build a valid 19-byte Nova Fitness SDS011 sleep (`sleep=True`) or work (`sleep=False`) frame."""
    mode = 0x00 if sleep else 0x01
    data = bytes([0x06, 0x01, mode] + [0x00] * 10 + [0xFF, 0xFF])
    checksum = sum(data) & 0xFF
    return bytes([0xAA, 0xB4]) + data + bytes([checksum, 0xAB])


def parse_sds011_frame(frame: bytes) -> tuple[float, float]:
    """Parse and checksum-verify a 10-byte SDS011 measurement packet -> `(pm2_5, pm10_0)` µg/m³."""
    if len(frame) != 10 or frame[0] != 0xAA or frame[1] != 0xC0 or frame[9] != 0xAB:
        raise ValueError("Invalid SDS011 frame header/trailer")
    expected_cksum = sum(frame[2:8]) & 0xFF
    if frame[8] != expected_cksum:
        raise ValueError(f"SDS011 checksum mismatch (got {frame[8]:#x}, expected {expected_cksum:#x})")
    pm25 = round((frame[2] + frame[3] * 256) / 10.0, 1)
    pm10 = round((frame[4] + frame[5] * 256) / 10.0, 1)
    return pm25, pm10


def is_lan_url_safe(raw_url: str, *, allow_public: bool = False) -> tuple[bool, str]:
    url = str(raw_url or "").strip()
    if not url or any(c.isspace() or ord(c) < 32 for c in url):
        return False, "empty or malformed URL"
    try:
        parsed = urllib.parse.urlsplit(url)
        _ = parsed.port
    except ValueError:
        return False, "invalid URL syntax"
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return False, "URL must use http:// or https://"
    host = parsed.hostname.strip().rstrip(".")
    try:
        infos = socket.getaddrinfo(host, parsed.port or 80, type=socket.SOCK_STREAM)
    except OSError:
        try:
            ip = ipaddress.ip_address(host)
            infos = [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (str(ip), 0))]
        except ValueError:
            return False, f"unresolvable host '{host}'"
    for _f, _t, _p, _c, sockaddr in infos:
        ip_s = str(sockaddr[0]).split("%", 1)[0]
        addr = ipaddress.ip_address(ip_s)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if addr.is_link_local or addr.is_multicast or addr.is_unspecified:
            return False, f"SSRF blocked {addr}"
        if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.IPv4Network("169.254.0.0/16"):
            return False, f"SSRF blocked metadata {addr}"
        if not allow_public and not (addr.is_private or addr.is_loopback):
            return False, f"SSRF blocked non-LAN {addr}"
    return True, ""


def build_sds011_ha_discovery(zone: str) -> list[tuple[str, dict[str, Any]]]:
    safe_zone = "".join(c if (c.isalnum() or c in "_-") else "_" for c in (zone or "sds011"))[:32] or "sds011"
    state_topic = f"printfarm/air/{safe_zone}"
    device = {
        "identifiers": [f"phonecluster_sds011_{safe_zone}"],
        "name": f"PhoneCluster SDS011 ({safe_zone})",
        "manufacturer": "Nova Fitness",
        "model": "SDS011 Laser PM Sensor",
    }
    return [
        (
            f"homeassistant/sensor/phonecluster_sds011_{safe_zone}/pm25/config",
            {
                "name": f"SDS011 {safe_zone} PM2.5",
                "unique_id": f"phonecluster_sds011_{safe_zone}_pm25",
                "state_topic": state_topic,
                "value_template": "{{ value_json.pm2_5 }}",
                "unit_of_measurement": "µg/m³",
                "device_class": "pm25",
                "state_class": "measurement",
                "device": device,
            },
        ),
        (
            f"homeassistant/sensor/phonecluster_sds011_{safe_zone}/pm10/config",
            {
                "name": f"SDS011 {safe_zone} PM10",
                "unique_id": f"phonecluster_sds011_{safe_zone}_pm10",
                "state_topic": state_topic,
                "value_template": "{{ value_json.pm10_0 }}",
                "unit_of_measurement": "µg/m³",
                "device_class": "pm10",
                "state_class": "measurement",
                "device": device,
            },
        ),
    ]


class Sds011Bridge:
    """Laser-protected Nova Fitness SDS011 reader and telemetry forwarder."""

    def __init__(
        self,
        *,
        serial_port: str = "/dev/ttyUSB0",
        tcp_host: str = "",
        tcp_port: int = 0,
        zone: str = "sds011",
        warmup_sec: float = 30.0,
        poll_interval_sec: float = 300.0,
        air_hub_url: str = "",
        mqtt_host: str = "",
        ha_discovery: bool = True,
    ) -> None:
        self.serial_port = serial_port.strip()
        self.tcp_host = tcp_host.strip()
        self.tcp_port = int(tcp_port)
        self.zone = zone.strip() or "sds011"
        self.warmup_sec = max(5.0, float(warmup_sec))
        self.poll_interval_sec = max(self.warmup_sec + 10.0, float(poll_interval_sec))
        self.air_hub_url = air_hub_url.strip().rstrip("/")
        self.mqtt_host = mqtt_host.strip()
        self.ha_discovery = bool(ha_discovery)

        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.last_reading: dict[str, Any] | None = None
        self.laser_state: str = "sleeping"
        self.last_error: str = ""
        self.sample_count: int = 0

    def _publish_mqtt(self, topic: str, payload: str, *, retain: bool = False) -> None:
        if not self.mqtt_host or not shutil.which("mosquitto_pub"):
            return
        cmd = ["mosquitto_pub", "-h", self.mqtt_host, "-t", topic, "-m", payload]
        if retain:
            cmd.append("-r")
        try:
            subprocess.run(cmd, capture_output=True, timeout=4.0)
        except (OSError, subprocess.SubprocessError):
            pass

    def publish_reading(self, pm2_5: float, pm10_0: float) -> dict[str, Any]:
        payload = {
            "ts": round(time.time(), 2),
            "zone": self.zone,
            "source": self.zone,
            "pm2_5": round(float(pm2_5), 1),
            "pm10_0": round(float(pm10_0), 1),
        }
        if self.air_hub_url:
            ok_u, err_u = is_lan_url_safe(self.air_hub_url)
            if ok_u:
                try:
                    req = urllib.request.Request(
                        f"{self.air_hub_url}/api/ingest",
                        data=json.dumps(payload).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=5.0):
                        pass
                except (urllib.error.URLError, OSError) as exc:
                    with self._lock:
                        self.last_error = f"hub push error: {exc}"[:160]
            else:
                with self._lock:
                    self.last_error = f"hub URL blocked: {err_u}"
        if self.mqtt_host:
            self._publish_mqtt(f"printfarm/air/{self.zone}", json.dumps(payload))
        with self._lock:
            self.last_reading = payload
            self.sample_count += 1
        return payload

    def _read_frames_stream(self, read_fn, write_fn) -> tuple[float, float]:
        with self._lock:
            self.laser_state = "warming_up"
        write_fn(build_sds011_sleep_cmd(sleep=False))
        try:
            # Wait warmup_sec for fan/laser stabilization
            if self._stop.wait(self.warmup_sec):
                raise RuntimeError("stopped during warmup")
            with self._lock:
                self.laser_state = "sampling"
            pm25_vals: list[float] = []
            pm10_vals: list[float] = []
            buf = b""
            deadline = time.monotonic() + 10.0
            while len(pm25_vals) < 5 and time.monotonic() < deadline and not self._stop.is_set():
                chunk = read_fn(32)
                if not chunk:
                    continue
                buf += chunk
                while len(buf) >= 10:
                    idx = buf.find(b"\xaa\xc0")
                    if idx < 0:
                        buf = buf[-1:]
                        break
                    if len(buf) - idx < 10:
                        buf = buf[idx:]
                        break
                    pkt = buf[idx : idx + 10]
                    buf = buf[idx + 10 :]
                    try:
                        p25, p10 = parse_sds011_frame(pkt)
                        pm25_vals.append(p25)
                        pm10_vals.append(p10)
                    except ValueError:
                        continue
            if not pm25_vals:
                raise RuntimeError("No valid SDS011 frames received after warmup")
            return round(statistics.median(pm25_vals), 1), round(statistics.median(pm10_vals), 1)
        finally:
            try:
                write_fn(build_sds011_sleep_cmd(sleep=True))
            except Exception:
                pass
            with self._lock:
                self.laser_state = "sleeping"

    def poll_once(self) -> dict[str, Any]:
        if self.tcp_host and self.tcp_port > 0:
            ok_u, err_u = is_lan_url_safe(f"http://{self.tcp_host}:{self.tcp_port}")
            if not ok_u:
                raise ValueError(f"SDS011 TCP bridge rejected by SSRF guard: {err_u}")
            with socket.create_connection((self.tcp_host, self.tcp_port), timeout=5.0) as s:
                s.settimeout(2.0)
                pm25, pm10 = self._read_frames_stream(s.recv, s.sendall)
            return self.publish_reading(pm25, pm10)

        try:
            import serial  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError("pyserial not installed (or configure SDS011_TCP_HOST/SDS011_TCP_PORT)") from exc

        with serial.Serial(self.serial_port, baudrate=9600, timeout=2.0) as ser:
            pm25, pm10 = self._read_frames_stream(ser.read, ser.write)
        return self.publish_reading(pm25, pm10)

    def start_background_loop(self) -> None:
        if self.ha_discovery and self.mqtt_host:
            for topic, cfg in build_sds011_ha_discovery(self.zone):
                self._publish_mqtt(topic, json.dumps(cfg), retain=True)

        def _loop() -> None:
            while not self._stop.is_set():
                try:
                    self.poll_once()
                    with self._lock:
                        self.last_error = ""
                except Exception as exc:
                    with self._lock:
                        self.last_error = str(exc)[:200]
                        self.laser_state = "sleeping"
                sleep_sec = max(10.0, self.poll_interval_sec - self.warmup_sec)
                self._stop.wait(sleep_sec)

        threading.Thread(target=_loop, name="sds011-loop", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "service": "usb-pm-sds011-bridge",
                "zone": self.zone,
                "serial_port": self.serial_port,
                "tcp_bridge": f"{self.tcp_host}:{self.tcp_port}" if self.tcp_host and self.tcp_port else "",
                "warmup_sec": self.warmup_sec,
                "poll_interval_sec": self.poll_interval_sec,
                "laser_state": self.laser_state,
                "sample_count": self.sample_count,
                "last_reading": self.last_reading,
                "last_error": self.last_error,
            }

    def render_html(self) -> str:
        st = self.status()
        lr = st["last_reading"] or {}
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>PhoneCluster USB SDS011 PM Bridge</title>"
            "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;padding:20px;}</style></head><body>"
            "<h1>USB SDS011 Laser PM2.5 / PM10 Bridge</h1>"
            f"<p>Zone: <strong>{html.escape(st['zone'])}</strong> · Laser State: <strong>{html.escape(st['laser_state'])}</strong> · "
            f"Cycle: {st['warmup_sec']:.0f}s warmup / {st['poll_interval_sec']:.0f}s interval</p>"
            f"<p>PM2.5: <strong>{html.escape(str(lr.get('pm2_5', '-')))}</strong> µg/m³ · "
            f"PM10: <strong>{html.escape(str(lr.get('pm10_0', '-')))}</strong> µg/m³ · "
            f"Samples: <strong>{st['sample_count']}</strong></p>"
            + (f"<p style='color:#f85149;'>Last error: {html.escape(st['last_error'])}</p>" if st["last_error"] else "")
            + "</body></html>"
        )


def make_handler(bridge: Sds011Bridge) -> type[BaseHTTPRequestHandler]:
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
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", bridge.render_html().encode("utf-8"))
            elif path == "/api/status":
                self._send(HTTPStatus.OK, "application/json", json.dumps(bridge.status()).encode("utf-8"))
            else:
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')

    return Handler


def main() -> None:
    port = int(os.environ.get("PORT", "8194"))
    bridge = Sds011Bridge(
        serial_port=os.environ.get("SDS011_PORT", "/dev/ttyUSB0"),
        tcp_host=os.environ.get("SDS011_TCP_HOST", ""),
        tcp_port=int(os.environ.get("SDS011_TCP_PORT", "0")),
        zone=os.environ.get("SENSOR_ZONE", "sds011"),
        warmup_sec=float(os.environ.get("WARMUP_SEC", "30")),
        poll_interval_sec=float(os.environ.get("POLL_INTERVAL_SEC", "300")),
        air_hub_url=os.environ.get("AIR_QUALITY_HUB_URL", ""),
        mqtt_host=os.environ.get("MQTT_HOST") or os.environ.get("PHONECLUSTER_MQTT_HOST", ""),
        ha_discovery=os.environ.get("HA_MQTT_DISCOVERY", "TRUE").strip().upper() in {"1", "TRUE", "YES"},
    )
    bridge.start_background_loop()
    srv = ThreadingHTTPServer(("0.0.0.0", port), make_handler(bridge))
    print(f"usb_pm_sds011_bridge listening on 0.0.0.0:{port} (port={bridge.serial_port}, warmup={bridge.warmup_sec}s)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        bridge.stop()
        srv.server_close()


if __name__ == "__main__":
    main()
