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
- Strictly enforces LAN-only private/loopback IP addresses (blocks public, link-local,
  cloud metadata `169.254.0.0/16`, multicast, and unspecified IPs).
- Redacts `local_key` / `token` / `password` in every GET response.
"""

from __future__ import annotations

import html
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

MAX_BODY_BYTES = 64 * 1024
REDACTED_VALUE = "***REDACTED***"
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
_VALID_VERSIONS = {"3.1", "3.2", "3.3", "3.4", "3.5"}


def validate_lan_ip(raw_ip: str) -> str:
    """Validate that a Tuya target IP is a strict private/loopback LAN IP address."""
    clean = str(raw_ip or "").strip()
    try:
        addr = ipaddress.ip_address(clean)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {clean!r}") from exc
    if addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        raise ValueError(f"Disallowed non-LAN IP address: {addr}")
    if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.IPv4Network("169.254.0.0/16"):
        raise ValueError(f"Metadata IP address blocked: {addr}")
    if not (addr.is_private or addr.is_loopback):
        raise ValueError(f"Public IP address blocked (LAN-only bridge): {addr}")
    return str(addr)


def _redact_device(dev: dict[str, Any]) -> dict[str, Any]:
    out = dict(dev)
    if out.get("local_key"):
        out["local_key"] = REDACTED_VALUE
        out["has_local_key"] = True
    else:
        out["has_local_key"] = False
    return out


def _atomic_write_json(path: Path, data: Any, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(str(tmp_path), str(path))
        os.chmod(str(path), mode)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


class TuyaLocalBridge:
    """LAN-only Tuya device registry and DPS dispatcher."""

    def __init__(
        self,
        data_dir: Path,
        *,
        mqtt_host: str = "",
        driver_fn: Callable[[dict[str, Any], str, dict[str, Any] | None], dict[str, Any]] | None = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.devices_path = self.data_dir / "tuya_devices.json"
        self.mqtt_host = mqtt_host.strip()
        self._driver_override = driver_fn
        self._lock = threading.RLock()
        self.devices: dict[str, dict[str, Any]] = {}
        self._last_dps: dict[str, dict[str, Any]] = {}
        self._load_devices()

    def _load_devices(self) -> None:
        if not self.devices_path.is_file():
            return
        try:
            raw = json.loads(self.devices_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for k, v in raw.items():
                    if isinstance(v, dict) and _ID_RE.fullmatch(str(k)):
                        self.devices[str(k)] = v
        except (OSError, ValueError):
            pass

    def _save_devices_locked(self) -> None:
        _atomic_write_json(self.devices_path, self.devices, mode=0o600)

    def _publish_mqtt(self, dev_id: str, payload: dict[str, Any]) -> None:
        if not self.mqtt_host or not shutil.which("mosquitto_pub"):
            return
        try:
            subprocess.run(
                [
                    "mosquitto_pub",
                    "-h",
                    self.mqtt_host,
                    "-t",
                    f"phonecluster/tuya/{dev_id}/state",
                    "-m",
                    json.dumps(payload),
                ],
                capture_output=True,
                timeout=4.0,
            )
        except (OSError, subprocess.SubprocessError):
            pass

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
            existing = self.devices.get(dev_id) or {}
            raw_key = str(raw.get("local_key") or "").strip()
            if raw_key == REDACTED_VALUE and existing.get("local_key"):
                local_key = str(existing["local_key"])
            else:
                local_key = raw_key
            if not local_key:
                raise ValueError("Tuya device requires non-empty 'local_key'")
            rec = {
                "id": dev_id,
                "tuya_id": str(raw.get("tuya_id") or dev_id).strip()[:64],
                "name": str(raw.get("name") or dev_id).strip()[:64],
                "ip": ip,
                "local_key": local_key,
                "version": version,
                "category": str(raw.get("category") or "generic").strip()[:32],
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
            self._save_devices_locked()
            return True

    def list_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            return [_redact_device(self.devices[k]) for k in sorted(self.devices.keys())]

    def _exec_driver(self, dev: dict[str, Any], action: str, dps: dict[str, Any] | None = None) -> dict[str, Any]:
        if self._driver_override is not None:
            return self._driver_override(dict(dev), action, dps)
        try:
            import tinytuya  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError("tinytuya is not installed in this environment (install via Tier 2 venv or Docker image)") from exc

        d = tinytuya.Device(dev["tuya_id"], dev["ip"], dev["local_key"], version=float(dev["version"]))
        d.set_socketTimeout(4.0)
        d.set_socketRetryLimit(2)
        if action == "status":
            res = d.status()
        elif action == "set_dps" and dps:
            res = d.set_multiple_values(dps)
        else:
            raise ValueError(f"Unsupported driver action: {action}")
        return res if isinstance(res, dict) else {"result": res}

    def get_status(self, dev_id: str) -> dict[str, Any]:
        with self._lock:
            dev = self.devices.get(dev_id)
            if not dev:
                raise KeyError(f"Tuya device '{dev_id}' not found")
        res = self._exec_driver(dev, "status", None)
        with self._lock:
            self._last_dps[dev_id] = res
        self._publish_mqtt(dev_id, {"device_id": dev_id, "ts": int(time.time()), "data": res})
        return {"device_id": dev_id, "ok": True, "data": res}

    def set_dps(self, dev_id: str, dps: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(dps, dict) or not dps or len(dps) > 32:
            raise ValueError("'dps' must be a non-empty JSON object with <= 32 entries")
        clean_dps: dict[str, Any] = {}
        for k, v in dps.items():
            sk = str(k).strip()
            if not sk.isdigit():
                raise ValueError(f"DPS key must be numeric string (got {k!r})")
            clean_dps[sk] = v
        with self._lock:
            dev = self.devices.get(dev_id)
            if not dev:
                raise KeyError(f"Tuya device '{dev_id}' not found")
        res = self._exec_driver(dev, "set_dps", clean_dps)
        with self._lock:
            self._last_dps[dev_id] = {"dps": clean_dps, "response": res}
        self._publish_mqtt(dev_id, {"device_id": dev_id, "ts": int(time.time()), "dps": clean_dps})
        return {"device_id": dev_id, "ok": True, "dps": clean_dps, "response": res}

    def render_html(self) -> str:
        devs = self.list_devices()
        rows = "".join(
            f"<tr><td>{html.escape(d['id'])}</td><td>{html.escape(d['name'])}</td>"
            f"<td>{html.escape(d['ip'])}</td><td>{html.escape(d['version'])}</td>"
            f"<td>{html.escape(d['local_key'])}</td></tr>"
            for d in devs
        )
        empty = "<tr><td colspan='5'>No Tuya devices registered yet.</td></tr>"
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>PhoneCluster Tuya Local LAN Bridge</title>"
            "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;padding:20px;}"
            "table{border-collapse:collapse;width:100%;max-width:760px;}th,td{border:1px solid #30363d;padding:6px 10px;text-align:left;}</style></head><body>"
            "<h1>Tuya Local LAN Bridge</h1>"
            "<p>API: <code>GET /devices</code> · <code>POST /devices</code> · "
            "<code>GET /device/&lt;id&gt;/status</code> · <code>POST /device/&lt;id&gt;/dps</code></p>"
            "<table><thead><tr><th>ID</th><th>Name</th><th>LAN IP</th><th>Version</th><th>Local Key</th></tr></thead>"
            f"<tbody>{rows or empty}</tbody></table></body></html>"
        )


def make_handler(bridge: TuyaLocalBridge) -> type[BaseHTTPRequestHandler]:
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

        def _read_json(self) -> dict[str, Any] | None:
            try:
                clen = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"invalid Content-Length"}')
                return None
            if clen <= 0 or clen > MAX_BODY_BYTES:
                self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "application/json", b'{"error":"payload exceeds 64 KB"}')
                return None
            try:
                obj = json.loads(self.rfile.read(clen).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                return None
            if not isinstance(obj, dict):
                self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"JSON body must be an object"}')
                return None
            return obj

        def do_GET(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            if path == "/":
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", bridge.render_html().encode("utf-8"))
            elif path == "/devices":
                self._send(HTTPStatus.OK, "application/json", json.dumps({"devices": bridge.list_devices()}).encode("utf-8"))
            elif path.startswith("/device/") and path.endswith("/status"):
                dev_id = urllib.parse.unquote(path[len("/device/") : -len("/status")].strip("/"))
                try:
                    res = bridge.get_status(dev_id)
                except KeyError as exc:
                    self._send(HTTPStatus.NOT_FOUND, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                    return
                except RuntimeError as exc:
                    self._send(HTTPStatus.SERVICE_UNAVAILABLE, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                    return
                self._send(HTTPStatus.OK, "application/json", json.dumps(res).encode("utf-8"))
            else:
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')

        def do_POST(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            obj = self._read_json()
            if obj is None:
                return
            try:
                if path == "/devices":
                    res = {"device": bridge.register_device(obj)}
                elif path.startswith("/device/") and path.endswith("/dps"):
                    dev_id = urllib.parse.unquote(path[len("/device/") : -len("/dps")].strip("/"))
                    dps = obj.get("dps") if "dps" in obj else obj
                    res = bridge.set_dps(dev_id, dps)
                else:
                    self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')
                    return
            except KeyError as exc:
                self._send(HTTPStatus.NOT_FOUND, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                return
            except RuntimeError as exc:
                self._send(HTTPStatus.SERVICE_UNAVAILABLE, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                return
            except (ValueError, TypeError) as exc:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                return
            self._send(HTTPStatus.OK, "application/json", json.dumps(res).encode("utf-8"))

        def do_DELETE(self) -> None:  # noqa: N802
            path = urllib.parse.urlsplit(self.path).path
            if path.startswith("/devices/"):
                dev_id = urllib.parse.unquote(path[len("/devices/") :].strip("/"))
                if bridge.remove_device(dev_id):
                    self._send(HTTPStatus.OK, "application/json", json.dumps({"deleted": dev_id}).encode("utf-8"))
                else:
                    self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"device not found"}')
            else:
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')

    return Handler


def main() -> None:
    port = int(os.environ.get("PORT", "8196"))
    data_dir = Path(os.environ.get("DATA_DIR", "./data"))
    mqtt_host = os.environ.get("MQTT_HOST") or os.environ.get("PHONECLUSTER_MQTT_HOST", "")
    bridge = TuyaLocalBridge(data_dir, mqtt_host=mqtt_host)
    srv = ThreadingHTTPServer(("0.0.0.0", port), make_handler(bridge))
    print(f"tuya_local_bridge listening on 0.0.0.0:{port} (devices={len(bridge.devices)})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
