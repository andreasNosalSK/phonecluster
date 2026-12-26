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
import http.client
import ipaddress
import json
import math
import os
import re
import signal
import socket
import statistics
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

_MQTT_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
_BLOCKED_V4_NETS = (
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
_BLOCKED_V6_NETS = (
    ipaddress.IPv6Network("fd00:ec2::254/128"),
)
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")


def mqtt_publish_direct(host: str, port: int, username: str, password: str, topic: str, payload: bytes, *, retain: bool = False) -> None:
    """One MQTT 3.1.1 message at QoS 0. Not through `mosquitto_pub`: its command line would show the password to every process."""

    def text(value: str) -> bytes:
        raw = value.encode("utf-8")
        return len(raw).to_bytes(2, "big") + raw

    def packet(kind: int, body: bytes) -> bytes:
        size, head = len(body), bytearray([kind])
        while True:
            size, digit = divmod(size, 128)
            head.append(digit | (0x80 if size else 0))
            if not size:
                return bytes(head) + body

    login = bool(username and password)
    hello = text("MQTT") + bytes([4, 0xC2 if login else 0x02]) + (30).to_bytes(2, "big") + text(f"pc-{os.getpid()}-{time.time_ns() % 10**9}")
    if login:
        hello += text(username) + text(password)
    with socket.create_connection((host, port), timeout=4.0) as sock:
        sock.sendall(packet(0x10, hello))
        reply = b""
        while len(reply) < 4:
            chunk = sock.recv(4 - len(reply))
            if not chunk:
                raise OSError("the MQTT broker closed the connection")
            reply += chunk
        if reply[0] != 0x20 or reply[3] != 0:
            raise OSError(f"the MQTT broker refused the login (code {reply[3]})")
        sock.sendall(packet(0x31 if retain else 0x30, text(topic) + payload) + b"\xe0\x00")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        raise urllib.error.URLError(f"HTTP redirects blocked by SSRF guard ({code})")


_DIRECT_HTTP_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())


def _sanitize_zone(zone: str) -> str:
    return "".join(c if (c.isalnum() or c in "_-") else "_" for c in (zone or "sds011"))[:32] or "sds011"


def _is_ip_lan_safe(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_public: bool = False) -> tuple[bool, str]:
    embedded: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            embedded.append(addr.ipv4_mapped)
        if addr.sixtofour is not None:
            embedded.append(addr.sixtofour)
        if addr.teredo is not None:
            embedded.extend(addr.teredo)
        if addr in _NAT64_WELL_KNOWN or addr in _NAT64_LOCAL:
            embedded.append(ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF))
    targets = embedded if embedded else [addr]
    for tgt in targets:
        if tgt.is_link_local or tgt.is_multicast or tgt.is_unspecified or tgt.is_reserved:
            return False, f"SSRF blocked {tgt}"
        if isinstance(tgt, ipaddress.IPv4Address):
            for net in _BLOCKED_V4_NETS:
                if tgt in net:
                    return False, f"SSRF blocked special-use {tgt}"
        else:
            for net in _BLOCKED_V6_NETS:
                if tgt in net:
                    return False, f"SSRF blocked special-use {tgt}"
        if not allow_public and not (tgt.is_private or tgt.is_loopback):
            return False, f"SSRF blocked non-LAN {tgt}"
    return True, ""


def is_lan_host_safe(raw_host: str, port: int = 80, *, allow_public: bool = False) -> tuple[bool, str]:
    host = str(raw_host or "").strip().rstrip(".")
    if not host or host.startswith("-") or any(c.isspace() or ord(c) < 32 or c in "/@?#\\[]" for c in host):
        return False, f"invalid host '{raw_host}'"
    if not (1 <= int(port) <= 65535):
        return False, f"invalid port {port}"
    try:
        infos = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
    except OSError:
        try:
            ip = ipaddress.ip_address(host)
            infos = [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (str(ip), 0))]
        except ValueError:
            return False, f"unresolvable host '{host}'"
    if not infos:
        return False, f"unresolvable host '{host}'"
    for _f, _t, _p, _c, sockaddr in infos:
        ip_s = str(sockaddr[0]).split("%", 1)[0]
        addr = ipaddress.ip_address(ip_s)
        ok, err = _is_ip_lan_safe(addr, allow_public=allow_public)
        if not ok:
            return False, err
    return True, ""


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
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError:
        return False, "invalid URL syntax"
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return False, "URL must use http:// or https://"
    return is_lan_host_safe(parsed.hostname, port, allow_public=allow_public)


SYS_TTY = Path("/sys/class/tty")
MISSING_RETRY_SEC = 30.0  # an unplugged sensor is looked for this often


def usb_socket(port: str) -> tuple[str, str]:
    """The USB socket that a serial port sits in, and its chip ("1a86:7523"); empty where the system does not tell.

    Names such as /dev/ttyUSB0 go to whoever is plugged in first, the socket stays the same.
    """
    device = SYS_TTY / Path(os.path.realpath(port)).name / "device"
    if not device.exists():
        return "", ""
    place = Path(os.path.realpath(device))
    if place.name.startswith("tty"):
        place = place.parent  # .../1-1.2/1-1.2:1.0/ttyUSB0
    try:
        chip = ":".join((place.parent / f"id{part}").read_text(encoding="ascii").strip() for part in ("Vendor", "Product"))
    except (OSError, ValueError):
        return "", ""
    return str(place), chip


def build_sds011_ha_discovery(zone: str, *, expire_after: int = 0) -> list[tuple[str, dict[str, Any]]]:
    safe_zone = _sanitize_zone(zone)
    state_topic = f"printfarm/air/{safe_zone}"
    device = {
        "identifiers": [f"phonecluster_sds011_{safe_zone}"],
        "name": f"PhoneCluster SDS011 ({safe_zone})",
        "manufacturer": "Nova Fitness",
        "model": "SDS011 Laser PM Sensor",
    }
    common: dict[str, Any] = {"device": device, "origin": {"name": "PhoneCluster SDS011 bridge"}}
    if expire_after > 0:
        common["expire_after"] = expire_after  # then Home Assistant shows "unavailable" instead of an old value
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
                **common,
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
                **common,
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
        mqtt_port: int = 1883,
        ha_discovery: bool = True,
        mqtt_username: str = "",
        mqtt_password: str = "",
        air_hub_token: str = "",
    ) -> None:
        self.mqtt_username = str(mqtt_username or "").strip()
        self.mqtt_password = str(mqtt_password or "")
        hub_tok = str(air_hub_token or "").strip()
        self.air_hub_token = "" if hub_tok.startswith("{{") else hub_tok
        self.serial_port = serial_port.strip()
        self.tcp_host = tcp_host.strip()
        self.tcp_port = int(tcp_port)
        self.zone = _sanitize_zone(zone.strip())
        wu = float(warmup_sec)
        pi = float(poll_interval_sec)
        if not math.isfinite(wu) or wu < 0.0:
            wu = 30.0
        if not math.isfinite(pi) or pi <= 0.0:
            pi = 300.0
        self.warmup_sec = max(5.0, min(120.0, wu))
        self.poll_interval_sec = max(self.warmup_sec + 10.0, min(86400.0, pi))
        self.air_hub_url = air_hub_url.strip().rstrip("/")
        mh = mqtt_host.strip()
        self.mqtt_host = mh if (mh and not mh.startswith("-") and _MQTT_HOST_RE.fullmatch(mh)) else ""
        try:
            mp = int(mqtt_port)
            self.mqtt_port = mp if 1 <= mp <= 65535 else 1883
        except (TypeError, ValueError):
            self.mqtt_port = 1883
        self.ha_discovery = bool(ha_discovery)

        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_reading: dict[str, Any] | None = None
        self.laser_state: str = "sleeping"
        self.last_error: str = ""
        self.last_publish_error: str = ""
        self.sample_count: int = 0
        self._ha_announced = False
        self._socket: tuple[str, str] = ("", "")  # where the sensor was when it last delivered a reading

    def _publish_mqtt(self, topic: str, payload: str, *, retain: bool = False) -> str:
        """Send one message; returns what went wrong."""
        if not self.mqtt_host:
            return ""
        try:
            mqtt_publish_direct(self.mqtt_host, self.mqtt_port, self.mqtt_username, self.mqtt_password,
                                topic, payload.encode("utf-8"), retain=retain)
        except (OSError, ValueError) as exc:
            return f"MQTT error: {exc}"[:160]
        return ""

    def publish_reading(self, pm2_5: float, pm10_0: float) -> dict[str, Any]:
        payload = {
            "ts": round(time.time(), 2),
            "zone": self.zone,
            "source": self.zone,
            "pm2_5": round(float(pm2_5), 1),
            "pm10_0": round(float(pm10_0), 1),
            "interval_sec": self.poll_interval_sec,  # so that the hub knows when this sensor is late
        }
        pub_err = ""
        if self.air_hub_url:
            ok_u, err_u = is_lan_url_safe(self.air_hub_url)
            if ok_u:
                try:
                    hub_headers = {"Content-Type": "application/json"}
                    if self.air_hub_token:
                        hub_headers["Authorization"] = f"Bearer {self.air_hub_token}"
                    req = urllib.request.Request(
                        f"{self.air_hub_url}/api/ingest",
                        data=json.dumps(payload, allow_nan=False).encode("utf-8"),
                        headers=hub_headers,
                        method="POST",
                    )
                    with _DIRECT_HTTP_OPENER.open(req, timeout=5.0):
                        pass
                except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
                    pub_err = f"hub push error: {exc}"[:160]
            else:
                pub_err = f"hub URL blocked: {err_u}"[:160]
        if self.mqtt_host:
            # Announced here and not once at the start: after a power cut this program is often up before the broker
            mqtt_err = "" if self._ha_announced or not self.ha_discovery else self._announce()
            mqtt_err = mqtt_err or self._publish_mqtt(f"printfarm/air/{self.zone}", json.dumps(payload, allow_nan=False))
            pub_err = "; ".join(e for e in (pub_err, mqtt_err) if e)
        with self._lock:
            self.last_reading = payload
            self.last_publish_error = pub_err
            self.sample_count += 1
        return payload

    def _announce(self) -> str:
        for topic, cfg in build_sds011_ha_discovery(self.zone, expire_after=int(2.5 * self.poll_interval_sec)):
            problem = self._publish_mqtt(topic, json.dumps(cfg, allow_nan=False), retain=True)
            if problem:
                return problem
        self._ha_announced = True
        return ""

    def find_port(self) -> str:
        """The serial port to open. After the first reading it follows the sensor's USB socket, not the name.

        Only that socket: 3D printers use the same chips, and opening the port of a printer restarts it in mid-print.
        """
        place, chip = self._socket
        if not place:
            if not os.path.exists(self.serial_port):
                raise FileNotFoundError(f"{self.serial_port} is not there. Is the sensor plugged in?")
            return self.serial_port
        if usb_socket(self.serial_port) == (place, chip):
            return self.serial_port
        for tty in sorted(SYS_TTY.iterdir()) if SYS_TTY.is_dir() else ():
            if usb_socket(tty.name) == (place, chip):
                return f"/dev/{tty.name}"
        raise FileNotFoundError(
            "The sensor is gone from its USB socket. Plug it into the same one, or set SDS011_PORT and restart (other devices are left alone)."
        )

    def _read_frames_stream(
        self,
        read_fn: Callable[[int], bytes],
        write_fn: Callable[[bytes], Any],
        *,
        flush_fn: Callable[[], None] | None = None,
        is_tcp: bool = False,
        warmup_sec: float | None = None,
    ) -> tuple[float, float]:
        with self._lock:
            self.laser_state = "warming_up"
        write_fn(build_sds011_sleep_cmd(sleep=False))
        try:
            # Wait warmup_sec for fan/laser stabilization
            wait_s = self.warmup_sec if warmup_sec is None else max(0.0, float(warmup_sec))
            if wait_s > 0.0 and self._stop.wait(wait_s):
                raise RuntimeError("stopped during warmup")
            # Discard cold t=0..warmup_sec frames buffered during fan spin-up
            if flush_fn is not None:
                try:
                    flush_fn()
                except Exception:
                    pass
            with self._lock:
                self.laser_state = "sampling"
            pm25_vals: list[float] = []
            pm10_vals: list[float] = []
            buf = b""
            deadline = time.monotonic() + 10.0
            while len(pm25_vals) < 5 and time.monotonic() < deadline and not self._stop.is_set():
                try:
                    chunk = read_fn(32)
                except (socket.timeout, TimeoutError):
                    continue
                if not chunk:
                    if is_tcp:
                        break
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
                    try:
                        p25, p10 = parse_sds011_frame(pkt)
                        pm25_vals.append(p25)
                        pm10_vals.append(p10)
                        buf = buf[idx + 10 :]
                    except ValueError:
                        # Advance by 1 byte to resync if 0xAA 0xC0 appeared inside payload bytes
                        buf = buf[idx + 1 :]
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

    @staticmethod
    def _drain_tcp_socket(sock: socket.socket, *, max_bytes: int = 65536) -> None:
        orig_timeout = sock.gettimeout()
        drained = 0
        try:
            sock.settimeout(0.05)
            while drained < max_bytes:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                drained += len(chunk)
        except (socket.timeout, TimeoutError, OSError):
            pass
        finally:
            try:
                sock.settimeout(orig_timeout)
            except OSError:
                pass

    def poll_once(self) -> dict[str, Any]:
        if self.tcp_host and self.tcp_port > 0:
            ok_u, err_u = is_lan_host_safe(self.tcp_host, self.tcp_port)
            if not ok_u:
                raise ValueError(f"SDS011 TCP bridge rejected by SSRF guard: {err_u}")
            with socket.create_connection((self.tcp_host, self.tcp_port), timeout=5.0) as s:
                s.settimeout(2.0)
                pm25, pm10 = self._read_frames_stream(
                    s.recv,
                    s.sendall,
                    flush_fn=lambda: self._drain_tcp_socket(s),
                    is_tcp=True,
                )
            return self.publish_reading(pm25, pm10)

        try:
            import serial  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError("pyserial not installed (or configure SDS011_TCP_HOST/SDS011_TCP_PORT)") from exc

        port = self.find_port()
        with serial.Serial(port, baudrate=9600, timeout=2.0, exclusive=True) as ser:
            pm25, pm10 = self._read_frames_stream(
                ser.read,
                ser.write,
                flush_fn=ser.reset_input_buffer,
                is_tcp=False,
            )
        self._socket = usb_socket(port)
        return self.publish_reading(pm25, pm10)

    def start_background_loop(self) -> None:
        def _loop() -> None:
            while not self._stop.is_set():
                started = time.monotonic()
                pause = self.poll_interval_sec
                try:
                    self.poll_once()
                    with self._lock:
                        self.last_error = ""
                except Exception as exc:
                    with self._lock:
                        self.last_error = str(exc)[:200]
                        self.laser_state = "sleeping"
                    if isinstance(exc, FileNotFoundError):
                        pause = MISSING_RETRY_SEC
                # A measurement takes half a minute of its own: without counting it, the readings came later and later
                self._stop.wait(max(10.0, pause - (time.monotonic() - started)))

        self._thread = threading.Thread(target=_loop, name="sds011-loop", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)  # a measurement under way still switches the laser off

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
                "last_publish_error": self.last_publish_error,
            }

    def render_html(self) -> str:
        st = self.status()
        lr = st["last_reading"] or {}
        err_bits = []
        if st["last_error"]:
            err_bits.append(f"<p style='color:#f85149;'>Sensor error: {html.escape(st['last_error'])}</p>")
        if st["last_publish_error"]:
            err_bits.append(f"<p style='color:#d29922;'>Publish error: {html.escape(st['last_publish_error'])}</p>")
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>PhoneCluster USB SDS011 PM Bridge</title>"
            "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;padding:20px;}</style></head><body>"
            "<h1>USB SDS011 Laser PM2.5 / PM10 Bridge</h1>"
            f"<p>Zone: <strong>{html.escape(st['zone'])}</strong> · Laser State: <strong>{html.escape(st['laser_state'])}</strong> · "
            f"Cycle: {st['warmup_sec']:.0f}s warmup / {st['poll_interval_sec']:.0f}s interval</p>"
            f"<p>PM2.5: <strong>{html.escape(str(lr.get('pm2_5', '-')))}</strong> µg/m³ · "
            f"PM10: <strong>{html.escape(str(lr.get('pm10_0', '-')))}</strong> µg/m³ · "
            f"Samples: <strong>{st['sample_count']}</strong></p>"
            + "".join(err_bits)
            + "</body></html>"
        )


class _HardenedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32


def make_handler(bridge: Sds011Bridge) -> type[BaseHTTPRequestHandler]:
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

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", bridge.render_html().encode("utf-8"))
            elif path == "/api/status":
                self._send(HTTPStatus.OK, "application/json", json.dumps(bridge.status(), allow_nan=False).encode("utf-8"))
            else:
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')

    return Handler


def main() -> None:
    # In a container this is process 1, which ignores SIGTERM without a handler: stopping took 10 seconds.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    port = int(os.environ.get("PORT", "8194"))
    bridge = Sds011Bridge(
        serial_port=os.environ.get("SDS011_PORT", "/dev/ttyUSB0"),
        tcp_host=os.environ.get("SDS011_TCP_HOST", ""),
        tcp_port=int(os.environ.get("SDS011_TCP_PORT", "0")),
        zone=os.environ.get("SENSOR_ZONE", "sds011"),
        warmup_sec=float(os.environ.get("WARMUP_SEC", "30")),
        poll_interval_sec=float(os.environ.get("POLL_INTERVAL_SEC", "300")),
        air_hub_url=os.environ.get("AIR_QUALITY_HUB_URL", ""),
        air_hub_token=os.environ.get("AIR_QUALITY_HUB_TOKEN", ""),
        mqtt_host=os.environ.get("MQTT_HOST") or os.environ.get("PHONECLUSTER_MQTT_HOST", ""),
        mqtt_port=int(os.environ.get("MQTT_PORT") or os.environ.get("PHONECLUSTER_MQTT_PORT") or "1883"),
        ha_discovery=os.environ.get("HA_MQTT_DISCOVERY", "TRUE").strip().upper() in {"1", "TRUE", "YES"},
        mqtt_username=os.environ.get("MQTT_USERNAME") or os.environ.get("PHONECLUSTER_MQTT_USERNAME", ""),
        mqtt_password=os.environ.get("MQTT_PASSWORD") or os.environ.get("PHONECLUSTER_MQTT_PASSWORD", ""),
    )
    bridge.start_background_loop()
    srv = _HardenedHTTPServer(("0.0.0.0", port), make_handler(bridge))
    print(f"usb_pm_sds011_bridge listening on 0.0.0.0:{port} (port={bridge.serial_port}, warmup={bridge.warmup_sec}s)", flush=True)
    try:
        srv.serve_forever(poll_interval=3600)  # requests wake it; the default wakes the phone twice a second
    except KeyboardInterrupt:
        pass
    finally:
        bridge.stop()
        srv.server_close()


if __name__ == "__main__":
    main()
