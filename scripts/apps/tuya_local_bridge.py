#!/usr/bin/env python3
"""PhoneCluster Tuya Local LAN Device Bridge (`:8196`).

Lightweight LAN-only bridge for Tuya Wi-Fi smart plugs, air purifiers, fans, and
air-quality monitors using optional `tinytuya` (stdlib HTTP/REST API, zero core deps):
- `GET /`                    — Offline XSS-safe status overview
- `GET /devices`             — List configured Tuya devices (`local_key` always redacted)
- `POST /devices`            — Register/update a LAN Tuya device (`data/tuya_devices.json`, 0600)
- `DELETE /devices/<id>`     — Remove a device
- `GET /device/<id>/status`  — Query live DPS status over local LAN
- `POST /device/<id>/dps`    — Set one or more Tuya DPS values (`{"dps": {"1": true}}`)

Security:
- `POST`/`DELETE` and live status reads require `Authorization: Bearer $TUYA_BRIDGE_TOKEN`
  (generated per cluster by the PhoneCluster Master at deploy time and shared with
  `air_quality_hub`). Without a token the control API stays disabled.
- Strictly enforces LAN-only private/loopback IP addresses (blocks public, link-local,
  cloud metadata `169.254.0.0/16`, multicast, and unspecified IPs).
- Redacts `local_key` / `token` / `password` in every GET response.
"""

from __future__ import annotations

import collections
import hmac
import html
import ipaddress
import json
import math
import os
import re
import signal
import socket
import sys
import tempfile
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

MAX_BODY_BYTES = 64 * 1024
MAX_DEVICES = 128
REDACTED_VALUE = "***REDACTED***"
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
_DPS_KEY_RE = re.compile(r"^[1-9][0-9]{0,2}$")
_MQTT_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
_VALID_VERSIONS = {"3.1", "3.2", "3.3", "3.4", "3.5"}

_BLOCKED_V4_NETS = (
    ipaddress.IPv4Network("169.254.0.0/16"),  # link-local / cloud metadata
    ipaddress.IPv4Network("100.64.0.0/10"),   # CGNAT / shared address space
    ipaddress.IPv4Network("192.0.0.0/24"),    # IETF protocol assignments
    ipaddress.IPv4Network("198.18.0.0/15"),   # benchmark testing
    ipaddress.IPv4Network("240.0.0.0/4"),     # reserved / limited broadcast 255.255.255.255
)
_BLOCKED_V6_NETS = (
    ipaddress.IPv6Network("fd00:ec2::254/128"),  # AWS IMDSv2 IPv6
)
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")


def _extract_embedded_addrs(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Return address plus any embedded IPv4 addresses (IPv4-mapped, 6to4, Teredo, NAT64)."""
    out: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [addr]
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            out.append(addr.ipv4_mapped)
        if addr.sixtofour is not None:
            out.append(addr.sixtofour)
        if addr.teredo is not None:
            out.extend(addr.teredo)
        if addr in _NAT64_WELL_KNOWN or addr in _NAT64_LOCAL:
            out.append(ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF))
    return out


def validate_lan_ip(raw_ip: str) -> str:
    """Validate that a Tuya target IP is a strict private/loopback LAN IP address."""
    clean = str(raw_ip or "").strip()
    if "%" in clean:
        raise ValueError(f"IPv6 zone identifiers are not allowed: {clean!r}")
    try:
        root_addr = ipaddress.ip_address(clean)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {clean!r}") from exc

    addrs = _extract_embedded_addrs(root_addr)
    # If IPv6 wraps an IPv4 address (e.g. ::ffff:192.168.1.10), check the embedded IPv4(s);
    # for native IPv6 or Teredo, every checked address must be strictly LAN-safe.
    targets = addrs[1:] if len(addrs) > 1 else addrs
    for addr in targets:
        if addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
            raise ValueError(f"Disallowed non-LAN IP address: {addr}")
        if isinstance(addr, ipaddress.IPv4Address):
            for net in _BLOCKED_V4_NETS:
                if addr in net:
                    raise ValueError(f"Blocked special-use IPv4 address: {addr}")
        else:
            for net in _BLOCKED_V6_NETS:
                if addr in net:
                    raise ValueError(f"Blocked special-use IPv6 address: {addr}")
        if not (addr.is_private or addr.is_loopback):
            raise ValueError(f"Public IP address blocked (LAN-only bridge): {addr}")
    if isinstance(root_addr, ipaddress.IPv6Address) and root_addr.ipv4_mapped is not None:
        return str(root_addr.ipv4_mapped)
    return str(root_addr)


def _validate_mqtt_host(host: str) -> str:
    h = str(host or "").strip()
    if not h:
        return ""
    if h.startswith("-") or not _MQTT_HOST_RE.fullmatch(h):
        raise ValueError(f"Invalid MQTT host: {h!r}")
    return h


def _validate_dps_value(val: Any) -> bool | int | float | str:
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        if abs(val) > 10**12:
            raise ValueError("DPS integer value out of bounds")
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("DPS float value must be finite")
        return val
    if isinstance(val, str):
        if len(val) > 256:
            raise ValueError("DPS string value exceeds 256 characters")
        return val
    raise ValueError(f"Unsupported DPS value type: {type(val).__name__}")


def _clean_text(raw: Any, default: str, max_len: int) -> str:
    txt = str(raw if raw is not None else default).strip()
    txt = "".join(ch for ch in txt if ord(ch) >= 32 and ch != "\x7f")
    return (txt or default)[:max_len]


def _redact_device(dev: dict[str, Any]) -> dict[str, Any]:
    out = dict(dev)
    if out.get("local_key"):
        out["local_key"] = REDACTED_VALUE
        out["has_local_key"] = True
    else:
        out["has_local_key"] = False
    return out


def _keep_damaged(path: Path, why: object) -> None:
    """Put a file that cannot be read aside: the next save would overwrite what may still be rescued from it."""
    kept = path.with_name(f"{path.name}.damaged")
    try:
        os.replace(path, kept)
        print(f"WARN: {path.name} is damaged ({why}); kept as {kept.name}, starting without it", flush=True)
    except OSError as exc:
        print(f"WARN: {path.name} is damaged ({why}) and could not be kept: {exc}", flush=True)


def _atomic_write_json(path: Path, data: Any, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())  # a power cut must never leave an empty file behind the rename
        os.replace(str(tmp_path), str(path))
        os.chmod(str(path), mode)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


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


class TuyaLocalBridge:
    """LAN-only Tuya device registry and DPS dispatcher."""

    def __init__(
        self,
        data_dir: Path,
        *,
        mqtt_host: str = "",
        mqtt_port: int = 1883,
        driver_fn: Callable[[dict[str, Any], str, dict[str, Any] | None], dict[str, Any]] | None = None,
        mqtt_username: str = "",
        mqtt_password: str = "",
        api_token: str = "",
    ) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.devices_path = self.data_dir / "tuya_devices.json"
        self.mqtt_username = str(mqtt_username or "").strip()
        self.mqtt_password = str(mqtt_password or "")
        raw_tok = str(api_token or "").strip()
        self.api_token = "" if raw_tok.startswith("{{") else raw_tok
        try:
            self.mqtt_host = _validate_mqtt_host(mqtt_host)
        except ValueError:
            self.mqtt_host = ""
        try:
            mp = int(mqtt_port)
            self.mqtt_port = mp if 1 <= mp <= 65535 else 1883
        except (TypeError, ValueError):
            self.mqtt_port = 1883
        self._driver_override = driver_fn
        self._lock = threading.RLock()
        self.devices: dict[str, dict[str, Any]] = {}
        self._last_dps: dict[str, dict[str, Any]] = {}
        self._device_locks: dict[str, threading.Lock] = {}  # a Tuya device talks to one client at a time
        self._outbox: collections.deque[tuple[str, dict[str, Any]]] = collections.deque(maxlen=64)
        self._sending = False
        self._load_devices()

    def _load_devices(self) -> None:
        if not self.devices_path.is_file():
            return
        try:
            raw = json.loads(self.devices_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for k, v in raw.items():
                    if len(self.devices) >= MAX_DEVICES:
                        break
                    if isinstance(v, dict) and _ID_RE.fullmatch(str(k)):
                        try:
                            ip = validate_lan_ip(str(v.get("ip") or ""))
                        except ValueError:
                            continue
                        ver = str(v.get("version") or "3.3").strip()
                        if ver not in _VALID_VERSIONS:
                            ver = "3.3"
                        key = str(v.get("local_key") or "").strip()
                        if not key:
                            continue
                        did = str(k)
                        self.devices[did] = {
                            "id": did,
                            "tuya_id": _clean_text(v.get("tuya_id"), did, 64),
                            "name": _clean_text(v.get("name"), did, 64),
                            "ip": ip,
                            "local_key": key,
                            "version": ver,
                            "category": _clean_text(v.get("category"), "generic", 32),
                        }
        except (OSError, ValueError) as exc:
            _keep_damaged(self.devices_path, exc)

    def _save_devices_locked(self) -> None:
        _atomic_write_json(self.devices_path, self.devices, mode=0o600)

    def _publish_mqtt(self, dev_id: str, payload: dict[str, Any]) -> None:
        if not self.mqtt_host or not _ID_RE.fullmatch(dev_id):
            return
        try:
            raw = json.dumps(payload, allow_nan=False).encode("utf-8")
            mqtt_publish_direct(self.mqtt_host, self.mqtt_port, self.mqtt_username, self.mqtt_password,
                                f"phonecluster/tuya/{dev_id}/state", raw)
        except (OSError, ValueError):
            pass

    def _publish_later(self, dev_id: str, payload: dict[str, Any]) -> None:
        """A broker that does not answer takes 4 seconds; the caller would think that the device was not switched."""
        if not self.mqtt_host:
            return
        with self._lock:
            self._outbox.append((dev_id, payload))
            if self._sending:
                return
            self._sending = True
        try:
            threading.Thread(target=self._send_outbox, name="tuya-mqtt", daemon=True).start()
        except RuntimeError:  # no room for a thread: the next message tries again
            with self._lock:
                self._sending = False

    def _send_outbox(self) -> None:
        while True:
            with self._lock:
                if not self._outbox:
                    self._sending = False
                    return
                dev_id, payload = self._outbox.popleft()
            try:
                self._publish_mqtt(dev_id, payload)
            except Exception as exc:
                print(f"WARN: MQTT: {type(exc).__name__}", flush=True)

    def _device_lock(self, dev_id: str) -> threading.Lock:
        with self._lock:
            return self._device_locks.setdefault(dev_id, threading.Lock())

    def register_device(self, raw: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise ValueError("Device config must be a JSON object")
        dev_id = str(raw.get("id") or "").strip()
        if not _ID_RE.fullmatch(dev_id):
            raise ValueError("Device 'id' must match ^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
        ip = validate_lan_ip(str(raw.get("ip") or ""))
        version = str(raw.get("version") or "3.3").strip()
        if version not in _VALID_VERSIONS:
            raise ValueError(f"Unsupported Tuya protocol version '{version}' (allowed: {sorted(_VALID_VERSIONS)})")

        with self._lock:
            if dev_id not in self.devices and len(self.devices) >= MAX_DEVICES:
                raise ValueError(f"Maximum configured Tuya devices ({MAX_DEVICES}) reached")
            existing = self.devices.get(dev_id) or {}
            raw_key = str(raw.get("local_key") or "").strip()
            if raw_key == REDACTED_VALUE and existing.get("local_key"):
                local_key = str(existing["local_key"])
            else:
                local_key = raw_key
            if not local_key or len(local_key) > 128:
                raise ValueError("Tuya device requires non-empty 'local_key' (<= 128 chars)")
            rec = {
                "id": dev_id,
                "tuya_id": _clean_text(raw.get("tuya_id"), dev_id, 64),
                "name": _clean_text(raw.get("name"), dev_id, 64),
                "ip": ip,
                "local_key": local_key,
                "version": version,
                "category": _clean_text(raw.get("category"), "generic", 32),
            }
            self.devices[dev_id] = rec
            self._save_devices_locked()
            return _redact_device(rec)

    def remove_device(self, dev_id: str) -> bool:
        with self._lock:
            if dev_id not in self.devices:
                return False
            del self.devices[dev_id]
            self._last_dps.pop(dev_id, None)
            self._device_locks.pop(dev_id, None)
            self._save_devices_locked()
            return True

    def list_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            return [_redact_device(self.devices[k]) for k in sorted(self.devices.keys())]

    def _exec_driver(self, dev: dict[str, Any], action: str, dps: dict[str, Any] | None = None) -> dict[str, Any]:
        if self._driver_override is not None:
            try:
                res = self._driver_override(dict(dev), action, dps)
            except (OSError, ValueError, TypeError) as exc:
                raise RuntimeError(f"Tuya driver error: {exc}") from exc
            if isinstance(res, dict) and res.get("Error"):
                raise RuntimeError(f"Tuya device error: {res.get('Error')}")
            return res if isinstance(res, dict) else {"result": res}
        try:
            import tinytuya  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError("tinytuya is not installed in this environment (install via Tier 2 venv or Docker image)") from exc

        try:
            d = tinytuya.Device(dev["tuya_id"], dev["ip"], dev["local_key"], version=float(dev["version"]))
            d.set_socketTimeout(4.0)
            d.set_socketRetryLimit(2)
            if action == "status":
                res = d.status()
            elif action == "set_dps" and dps:
                res = d.set_multiple_values(dps)
            else:
                raise ValueError(f"Unsupported driver action: {action}")
        except ValueError:
            raise
        except Exception as exc:
            raise RuntimeError(f"Tuya LAN communication error: {exc}") from exc
        if isinstance(res, dict) and res.get("Error"):
            raise RuntimeError(f"Tuya device error: {res.get('Error')}")
        return res if isinstance(res, dict) else {"result": res}

    def get_status(self, dev_id: str) -> dict[str, Any]:
        with self._lock:
            dev = self.devices.get(dev_id)
            if not dev:
                raise KeyError(f"Tuya device '{dev_id}' not found")
            dev_copy = dict(dev)
        with self._device_lock(dev_id):
            res = self._exec_driver(dev_copy, "status", None)
        with self._lock:
            self._last_dps[dev_id] = res
        self._publish_later(dev_id, {"device_id": dev_id, "ts": int(time.time()), "data": res})
        return {"device_id": dev_id, "ok": True, "data": res}

    def set_dps(self, dev_id: str, dps: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(dps, dict) or not dps or len(dps) > 32:
            raise ValueError("'dps' must be a non-empty JSON object with <= 32 entries")
        clean_dps: dict[str, Any] = {}
        for k, v in dps.items():
            sk = str(k).strip()
            if not _DPS_KEY_RE.fullmatch(sk):
                raise ValueError(f"DPS key must be an ASCII integer string 1..999 (got {k!r})")
            clean_dps[sk] = _validate_dps_value(v)
        with self._lock:
            dev = self.devices.get(dev_id)
            if not dev:
                raise KeyError(f"Tuya device '{dev_id}' not found")
            dev_copy = dict(dev)
        with self._device_lock(dev_id):
            res = self._exec_driver(dev_copy, "set_dps", clean_dps)
        with self._lock:
            self._last_dps[dev_id] = {"dps": clean_dps, "response": res}
        self._publish_later(dev_id, {"device_id": dev_id, "ts": int(time.time()), "dps": clean_dps})
        return {"device_id": dev_id, "ok": True, "dps": clean_dps, "response": res}

    def render_html(self) -> str:
        devs = self.list_devices()
        rows = "".join(
            f"<tr><td>{html.escape(str(d.get('id', '')))}</td><td>{html.escape(str(d.get('name', '')))}</td>"
            f"<td>{html.escape(str(d.get('ip', '')))}</td><td>{html.escape(str(d.get('version', '')))}</td>"
            f"<td>{html.escape(str(d.get('local_key', '')))}</td></tr>"
            for d in devs
        )
        empty = "<tr><td colspan='5'>No Tuya devices registered yet.</td></tr>"
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>PhoneCluster Tuya Local LAN Bridge</title>"
            "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;padding:20px;}"
            "table{border-collapse:collapse;width:100%;max-width:760px;}th,td{border:1px solid #30363d;padding:6px 10px;text-align:left;}</style></head><body>"
            "<h1>Tuya Local LAN Bridge</h1>"
            "<p>API: <code>GET /devices</code> · <code>POST /devices</code> · "
            "<code>GET /device/&lt;id&gt;/status</code> · <code>POST /device/&lt;id&gt;/dps</code> "
            "(control calls need <code>Authorization: Bearer $TUYA_BRIDGE_TOKEN</code>)</p>"
            "<table><thead><tr><th>ID</th><th>Name</th><th>LAN IP</th><th>Version</th><th>Local Key</th></tr></thead>"
            f"<tbody>{rows or empty}</tbody></table></body></html>"
        )


class _HardenedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32


def make_handler(bridge: TuyaLocalBridge) -> type[BaseHTTPRequestHandler]:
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

        def _check_control_auth(self) -> bool:
            """Registering devices and setting DPS switches real mains devices: require the bridge token."""
            if not bridge.api_token:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "control API disabled: set TUYA_BRIDGE_TOKEN (PhoneCluster generates it at deploy time)"},
                )
                return False
            scheme, _, supplied = (self.headers.get("Authorization") or "").strip().partition(" ")
            if scheme.lower() != "bearer" or not hmac.compare_digest(
                supplied.strip().encode("utf-8"), bridge.api_token.encode("utf-8")
            ):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized: send Authorization: Bearer <TUYA_BRIDGE_TOKEN>"})
                return False
            return True

        def _read_json(self) -> dict[str, Any] | None:
            try:
                clen = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid Content-Length"})
                return None
            if clen <= 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "empty request body"})
                return None
            if clen > MAX_BODY_BYTES:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "payload exceeds 64 KB"})
                return None
            raw = self.rfile.read(clen)
            if len(raw) != clen:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "truncated request body"})
                return None
            try:
                obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return None
            if not isinstance(obj, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON body must be an object"})
                return None
            return obj

        def do_GET(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            if path == "/":
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", bridge.render_html().encode("utf-8"))
            elif path == "/devices":
                self._send_json(HTTPStatus.OK, {"devices": bridge.list_devices()})
            elif path.startswith("/device/") and path.endswith("/status"):
                if not self._check_control_auth():
                    return
                dev_id = urllib.parse.unquote(path[len("/device/") : -len("/status")].strip("/"))
                if not _ID_RE.fullmatch(dev_id):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid device id"})
                    return
                try:
                    res = bridge.get_status(dev_id)
                except KeyError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                except RuntimeError as exc:
                    self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, res)
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            is_devices = path == "/devices"
            is_dps = path.startswith("/device/") and path.endswith("/dps")
            if not (is_devices or is_dps):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
            if not self._check_control_auth():
                return
            dev_id = ""
            if is_dps:
                dev_id = urllib.parse.unquote(path[len("/device/") : -len("/dps")].strip("/"))
                if not _ID_RE.fullmatch(dev_id):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid device id"})
                    return
            obj = self._read_json()
            if obj is None:
                return
            try:
                if is_devices:
                    res = {"device": bridge.register_device(obj)}
                else:
                    dps = obj.get("dps") if "dps" in obj else obj
                    res = bridge.set_dps(dev_id, dps)
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            except RuntimeError as exc:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
                return
            except (ValueError, TypeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, res)

        def do_DELETE(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            if path.startswith("/devices/"):
                if not self._check_control_auth():
                    return
                dev_id = urllib.parse.unquote(path[len("/devices/") :].strip("/"))
                if not _ID_RE.fullmatch(dev_id):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid device id"})
                    return
                if bridge.remove_device(dev_id):
                    self._send_json(HTTPStatus.OK, {"deleted": dev_id})
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "device not found"})
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    return Handler


def main() -> None:
    # In a container this is process 1, which ignores SIGTERM without a handler: stopping took 10 seconds.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    port = int(os.environ.get("PORT", "8196"))
    data_dir = Path(os.environ.get("DATA_DIR", "./data"))
    mqtt_host = os.environ.get("MQTT_HOST") or os.environ.get("PHONECLUSTER_MQTT_HOST", "")
    mqtt_port = int(os.environ.get("MQTT_PORT") or os.environ.get("PHONECLUSTER_MQTT_PORT") or "1883")
    bridge = TuyaLocalBridge(
        data_dir,
        mqtt_host=mqtt_host,
        mqtt_port=mqtt_port,
        mqtt_username=os.environ.get("MQTT_USERNAME") or os.environ.get("PHONECLUSTER_MQTT_USERNAME", ""),
        mqtt_password=os.environ.get("MQTT_PASSWORD") or os.environ.get("PHONECLUSTER_MQTT_PASSWORD", ""),
        api_token=os.environ.get("TUYA_BRIDGE_TOKEN", ""),
    )
    srv = _HardenedHTTPServer(("0.0.0.0", port), make_handler(bridge))
    print(f"tuya_local_bridge listening on 0.0.0.0:{port} (devices={len(bridge.devices)})", flush=True)
    if not bridge.api_token:
        print("WARN: TUYA_BRIDGE_TOKEN is not set; device control API is disabled.", flush=True)
    try:
        srv.serve_forever(poll_interval=3600)  # requests wake it; the default wakes the phone twice a second
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
