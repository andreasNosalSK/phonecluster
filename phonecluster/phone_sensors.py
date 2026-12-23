"""On-Device Phone Hardware Sensor Bridge Controller (`pc sensors`).

Zero external dependencies (Python 3.9+ stdlib only).
Coordinates opt-in lightweight sensor bridges in `scripts/sensors/`:
- `camera`: RTSP/MJPEG stream bridge (`scripts/sensors/camera_bridge.sh`) targeting
  `mediamtx-cam-hub` or `printfarm-ai-watcher`.
- `imu`: 3-axis accelerometer bridge (`scripts/sensors/imu_bridge.py`) posting bounded
  in-memory JSON bursts to `vibration-fft-analyzer`.
- `oled`: Dim, pixel-shifted terminal status HUD (`scripts/sensors/oled_status.sh`)
  pulling local worker `/health` to prevent OLED burn-in.

All generated commands use `shell=False` argv arrays with strictly validated options
and LAN-SSRF-guarded target URLs (blocking `169.254.0.0/16`, non-LAN/public targets,
URL userinfo leaks, and shell metacharacters).
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import threading
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from .auth import is_webhook_address_unsafe, is_webhook_target_unsafe
from .config import validate_node_id

LOG = logging.getLogger("phonecluster.phone_sensors")

VALID_SENSOR_KINDS: tuple[str, ...] = ("camera", "imu", "oled")
VALID_CAMERA_MODES: tuple[str, ...] = ("rtsp", "mjpeg")
VALID_IMU_SOURCES: tuple[str, ...] = ("auto", "termux", "iio", "synthetic")

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_RESOLUTION_RE = re.compile(r"^[1-9][0-9]{1,3}x[1-9][0-9]{1,3}$")
_CAMERA_SOURCE_RE = re.compile(r"^(?:auto|termux|/dev/video[0-9]{1,2})$")
_SINGLE_LABEL_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_LAN_HOST_SUFFIXES: tuple[str, ...] = (
    ".local",
    ".lan",
    ".home",
    ".home.arpa",
    ".internal",
    ".cluster",
    ".ts.net",
)
_FORBIDDEN_URL_CHARS = frozenset(" \t\r\n\x00;@|$`'\"<>")
_IPV4_LINK_LOCAL = ipaddress.IPv4Network("169.254.0.0/16")
_IPV4_THIS_NET = ipaddress.IPv4Network("0.0.0.0/8")
_IPV4_CGNAT = ipaddress.IPv4Network("100.64.0.0/10")

DEFAULT_SENSORS_DIR = Path(__file__).resolve().parent.parent / "scripts" / "sensors"

WorkerActionFn = Callable[[str, str, dict[str, Any]], dict[str, Any]]


def validate_sensor_kind(kind: str) -> str:
    """Validate sensor bridge kind strictly against `camera | imu | oled`."""
    clean = str(kind or "").strip().lower()
    if clean not in VALID_SENSOR_KINDS:
        raise ValueError(f"Sensor kind must be one of {', '.join(VALID_SENSOR_KINDS)} (got {kind!r})")
    return clean


def _is_lan_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_loopback: bool = False) -> bool:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return _is_lan_ip(addr.ipv4_mapped, allow_loopback=allow_loopback)
        if addr.is_link_local or addr.is_multicast or addr.is_unspecified or getattr(addr, "is_site_local", False):
            return False
        if addr.is_loopback:
            return bool(allow_loopback)
        return bool(addr.is_private and not addr.is_global)
    if addr in _IPV4_LINK_LOCAL or addr in _IPV4_THIS_NET or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    if addr.is_loopback:
        return bool(allow_loopback)
    if addr in _IPV4_CGNAT:
        return True
    return bool(addr.is_private and not addr.is_reserved)


def validate_sensor_target_url(
    url: str,
    *,
    kind: str,
    resolve_dns: bool = True,
) -> str:
    """Validate a sensor bridge target URL against LAN-SSRF, scheme, userinfo, and metacharacter rules."""
    clean_kind = validate_sensor_kind(kind)
    clean = str(url or "").strip()
    if not clean:
        if clean_kind == "camera":
            raise ValueError("Camera bridge requires a target URL (e.g. rtsp://192.168.1.10:8555/phone1)")
        return ""

    if any((c in _FORBIDDEN_URL_CHARS) or ord(c) < 32 or ord(c) == 127 for c in clean):
        raise ValueError("Sensor target URL contains forbidden whitespace, userinfo, or shell characters")

    try:
        parsed = urllib.parse.urlsplit(clean)
        raw_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Malformed sensor target URL: {exc}") from exc

    scheme = parsed.scheme.lower()
    allowed_schemes = {"rtsp", "rtsps", "http", "https"} if clean_kind == "camera" else {"http", "https"}
    if scheme not in allowed_schemes:
        raise ValueError(
            f"Sensor '{clean_kind}' target URL scheme must be one of {sorted(allowed_schemes)} (got {scheme!r})"
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Sensor target URL must not embed credentials/userinfo; pass secrets via env var")
    if not parsed.hostname:
        raise ValueError("Sensor target URL must include a hostname or IP")
    if raw_port is not None and not (1 <= raw_port <= 65535):
        raise ValueError(f"Sensor target URL port out of range: {raw_port}")

    host = parsed.hostname.strip().strip("[]").lower().rstrip(".")
    if not host or "%" in host:
        raise ValueError("Sensor target URL contains invalid host")

    # OLED HUD strictly polls local loopback worker /health
    if clean_kind == "oled":
        if host in {"127.0.0.1", "localhost", "::1"}:
            return clean
        raise ValueError(f"OLED status bridge must target local loopback worker (/health), got host '{host}'")

    # Camera & IMU allow LAN private IPs (plus loopback for local co-located services)
    allow_lo = True
    try:
        lit = ipaddress.ip_address(host)
    except ValueError:
        lit = None

    if lit is not None:
        if not _is_lan_ip(lit, allow_loopback=allow_lo):
            raise ValueError(
                f"Sensor '{clean_kind}' target IP '{lit}' blocked by LAN-SSRF guard (no 169.254/16 or public internet)"
            )
        return clean

    is_lan_name = (
        host == "localhost"
        or host.endswith(_LAN_HOST_SUFFIXES)
        or ("." not in host and bool(_SINGLE_LABEL_HOST_RE.fullmatch(host)))
    )
    if not is_lan_name:
        raise ValueError(
            f"Sensor '{clean_kind}' target host '{host}' must be a LAN IP or local hostname (.local/.lan/.cluster)"
        )

    if scheme in {"http", "https"} and is_webhook_target_unsafe(clean, resolve_dns=False):
        raise ValueError(f"Sensor '{clean_kind}' target URL blocked by SSRF guard")

    if resolve_dns and host != "localhost":
        port = raw_port if raw_port is not None else (554 if scheme.startswith("rtsp") else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            infos = []
        for _fam, _st, _pr, _cn, sa in infos:
            ip_raw = str(sa[0])
            if "%" in ip_raw:
                raise ValueError(f"Sensor host '{host}' resolved to scoped link-local address")
            try:
                resolved_ip = ipaddress.ip_address(ip_raw)
            except ValueError as exc:
                raise ValueError(f"Sensor host '{host}' resolved to invalid IP") from exc
            if scheme in {"http", "https"} and is_webhook_address_unsafe(ip_raw):
                raise ValueError(f"Sensor '{clean_kind}' target URL blocked by SSRF guard")
            if not _is_lan_ip(resolved_ip, allow_loopback=allow_lo):
                raise ValueError(f"Sensor host '{host}' resolved to blocked/non-LAN IP '{resolved_ip}'")

    return clean


def check_node_sensor_compatibility(
    kind: str,
    *,
    tier: int = 0,
    tools: Mapping[str, Any] | None = None,
    os_env: str = "",
) -> dict[str, Any]:
    """Check whether a node's detected tier/OS/tools can run the requested sensor bridge."""
    clean_kind = validate_sensor_kind(kind)
    tmap = {str(k).lower(): bool(v) for k, v in (tools or {}).items()}
    env_low = str(os_env or "").strip().lower()
    missing: list[str] = []
    warnings: list[str] = []

    if clean_kind == "camera":
        has_ffmpeg = tmap.get("ffmpeg", False)
        has_termux_cam = tmap.get("termux-camera-photo", False) or tmap.get("termux_api", False)
        if tmap and not has_ffmpeg:
            missing.append("ffmpeg")
        if env_low == "termux" and tmap and not has_termux_cam:
            warnings.append("Install termux-api package for Android camera capture (termux-camera-photo).")
        if tier == 0 and env_low not in {"termux", "ubuntu-touch", "ubuntu_touch", "debian", "debian13", "linux", ""}:
            warnings.append(f"Verify camera device access (/dev/video0) on os_env={env_low}.")
    elif clean_kind == "imu":
        if tmap and not tmap.get("python3", True):
            missing.append("python3")
        if env_low == "termux" and tmap and not (tmap.get("termux-sensor", False) or tmap.get("termux_api", False)):
            warnings.append("Install termux-api for `termux-sensor` accelerometer access on unrooted Android.")
    else:  # oled
        if tmap and not tmap.get("python3", True):
            warnings.append("python3 missing; OLED HUD will show minimal fallback text.")
        if env_low in {"linux", "debian"} and tier == 0:
            warnings.append("OLED HUD is intended for phone displays with a local terminal/TTY.")

    return {
        "kind": clean_kind,
        "compatible": len(missing) == 0,
        "tier": int(tier),
        "os_env": env_low,
        "missing_tools": missing,
        "warnings": warnings,
    }


@dataclass
class SensorBridgeConfig:
    """Validated configuration for one on-device phone sensor bridge."""

    node_id: str
    kind: str
    target_url: str = ""
    enabled: bool = False
    options: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.node_id = validate_node_id(self.node_id)
        self.kind = validate_sensor_kind(self.kind)
        if not isinstance(self.enabled, bool):
            raise ValueError("sensor bridge enabled must be true or false")
        self.target_url = validate_sensor_target_url(self.target_url, kind=self.kind)
        if not isinstance(self.options, dict):
            raise ValueError("sensor bridge options must be a JSON object")
        self.options = _validate_sensor_options(self.kind, self.options)

    @property
    def service_name(self) -> str:
        return f"pc-sensor-{self.kind}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _validate_sensor_options(kind: str, raw: Mapping[str, Any]) -> dict[str, Any]:
    opts: dict[str, Any] = {}
    if kind == "camera":
        mode = str(raw.get("mode") or "rtsp").strip().lower()
        if mode not in VALID_CAMERA_MODES:
            raise ValueError(f"camera option 'mode' must be one of {VALID_CAMERA_MODES}")
        src = str(raw.get("source") or "auto").strip()
        if not _CAMERA_SOURCE_RE.fullmatch(src):
            raise ValueError(f"camera option 'source' must be auto, termux, or /dev/videoN (got {src!r})")
        fps_raw = raw.get("fps", 10)
        if isinstance(fps_raw, bool) or not isinstance(fps_raw, int) or not (1 <= fps_raw <= 30):
            raise ValueError("camera option 'fps' must be an integer between 1 and 30")
        res = str(raw.get("resolution") or "640x480").strip()
        if not _RESOLUTION_RE.fullmatch(res):
            raise ValueError(f"camera option 'resolution' must match WxH (got {res!r})")
        opts = {"mode": mode, "source": src, "fps": int(fps_raw), "resolution": res}
    elif kind == "imu":
        src = str(raw.get("source") or "auto").strip().lower()
        if src not in VALID_IMU_SOURCES:
            raise ValueError(f"imu option 'source' must be one of {VALID_IMU_SOURCES}")
        sr_raw = raw.get("sample_rate_hz", 50)
        if isinstance(sr_raw, bool) or not isinstance(sr_raw, (int, float)) or not (10.0 <= float(sr_raw) <= 1000.0):
            raise ValueError("imu option 'sample_rate_hz' must be between 10 and 1000")
        win_raw = raw.get("window_size", 64)
        if isinstance(win_raw, bool) or not isinstance(win_raw, int) or not (8 <= win_raw <= 2048):
            raise ValueError("imu option 'window_size' must be an integer between 8 and 2048")
        iv_raw = raw.get("interval_sec", 2.0)
        if isinstance(iv_raw, bool) or not isinstance(iv_raw, (int, float)) or not (0.2 <= float(iv_raw) <= 300.0):
            raise ValueError("imu option 'interval_sec' must be between 0.2 and 300")
        token_env = str(raw.get("token_env") or "APP_API_TOKEN").strip()
        if token_env and not _ENV_NAME_RE.fullmatch(token_env):
            raise ValueError(f"imu option 'token_env' is not a valid env var name: {token_env!r}")
        opts = {
            "source": src,
            "sample_rate_hz": round(float(sr_raw), 2),
            "window_size": int(win_raw),
            "interval_sec": round(float(iv_raw), 2),
            "token_env": token_env,
        }
    else:  # oled
        iv_raw = raw.get("interval_sec", 15)
        if isinstance(iv_raw, bool) or not isinstance(iv_raw, int) or not (1 <= iv_raw <= 600):
            raise ValueError("oled option 'interval_sec' must be an integer between 1 and 600")
        cols_raw = raw.get("shift_cols", 6)
        rows_raw = raw.get("shift_rows", 4)
        for name, val in (("shift_cols", cols_raw), ("shift_rows", rows_raw)):
            if isinstance(val, bool) or not isinstance(val, int) or not (1 <= val <= 40):
                raise ValueError(f"oled option '{name}' must be an integer between 1 and 40")
        opts = {
            "interval_sec": int(iv_raw),
            "shift_cols": int(cols_raw),
            "shift_rows": int(rows_raw),
        }
    return opts


def build_sensor_command(
    bridge: SensorBridgeConfig,
    *,
    scripts_dir: Path | None = None,
) -> dict[str, Any]:
    """Build a strictly `shell=False` argv list and env map for launching a sensor bridge."""
    sdir = Path(scripts_dir) if scripts_dir is not None else DEFAULT_SENSORS_DIR
    opts = bridge.options

    if bridge.kind == "camera":
        script_path = sdir / "camera_bridge.sh"
        argv = [
            "/bin/sh",
            str(script_path),
            "--mode",
            str(opts["mode"]),
            "--target-url",
            bridge.target_url,
            "--source",
            str(opts["source"]),
            "--fps",
            str(opts["fps"]),
            "--resolution",
            str(opts["resolution"]),
        ]
        env = {
            "PHONECLUSTER_NODE_ID": bridge.node_id,
            "CAMERA_MODE": str(opts["mode"]),
            "CAMERA_TARGET_URL": bridge.target_url,
            "CAMERA_SOURCE": str(opts["source"]),
            "CAMERA_FPS": str(opts["fps"]),
            "CAMERA_RESOLUTION": str(opts["resolution"]),
        }
    elif bridge.kind == "imu":
        script_path = sdir / "imu_bridge.py"
        argv = [
            "python3",
            str(script_path),
            "--source",
            str(opts["source"]),
            "--node-id",
            bridge.node_id,
            "--sample-rate",
            str(opts["sample_rate_hz"]),
            "--window-size",
            str(opts["window_size"]),
            "--interval-sec",
            str(opts["interval_sec"]),
        ]
        if bridge.target_url:
            argv.extend(["--target-url", bridge.target_url])
        if opts.get("token_env"):
            argv.extend(["--token-env", str(opts["token_env"])])
        env = {
            "PHONECLUSTER_NODE_ID": bridge.node_id,
            "IMU_SAMPLE_RATE_HZ": str(opts["sample_rate_hz"]),
            "IMU_WINDOW_SIZE": str(opts["window_size"]),
            "IMU_INTERVAL_SEC": str(opts["interval_sec"]),
            "IMU_TOKEN_ENV": str(opts.get("token_env") or "APP_API_TOKEN"),
        }
        if bridge.target_url:
            env["IMU_TARGET_URL"] = bridge.target_url
    else:  # oled
        script_path = sdir / "oled_status.sh"
        worker_url = bridge.target_url or "http://127.0.0.1:8765/health"
        argv = [
            "/bin/sh",
            str(script_path),
            "--worker-url",
            worker_url,
            "--interval",
            str(opts["interval_sec"]),
            "--shift-cols",
            str(opts["shift_cols"]),
            "--shift-rows",
            str(opts["shift_rows"]),
        ]
        env = {
            "PHONECLUSTER_NODE_ID": bridge.node_id,
            "OLED_WORKER_URL": worker_url,
            "OLED_INTERVAL_SEC": str(opts["interval_sec"]),
            "OLED_SHIFT_COLS": str(opts["shift_cols"]),
            "OLED_SHIFT_ROWS": str(opts["shift_rows"]),
        }

    return {
        "node_id": bridge.node_id,
        "kind": bridge.kind,
        "service_name": bridge.service_name,
        "script_path": str(script_path),
        "argv": argv,
        "env": env,
        "shell": False,
    }


def build_worker_service_payload(
    bridge: SensorBridgeConfig,
    *,
    scripts_dir: Path | None = None,
) -> dict[str, Any]:
    """Build a worker supervisor service deployment payload for `pc sensors start`."""
    cmd = build_sensor_command(bridge, scripts_dir=scripts_dir)
    return {
        "name": bridge.service_name,
        "kind": "sensor_bridge",
        "sensor_kind": bridge.kind,
        "node_id": bridge.node_id,
        "argv": cmd["argv"],
        "shell": False,
        "env": cmd["env"],
        "thermal_pausable": bridge.kind == "camera",
        "restart_policy": "on-failure",
    }


class PhoneSensorManager:
    """Tracks and controls opt-in phone hardware sensor bridges (`pc sensors start|stop|status`)."""

    def __init__(
        self,
        controller: Any = None,
        *,
        scripts_dir: Path | None = None,
        worker_action_fn: WorkerActionFn | None = None,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self.controller = controller
        self.scripts_dir = Path(scripts_dir) if scripts_dir is not None else DEFAULT_SENSORS_DIR
        self._worker_action_fn = worker_action_fn
        self._now_fn = now_fn or time.time
        self._lock = threading.RLock()
        self._bridges: dict[tuple[str, str], SensorBridgeConfig] = {}
        self._runtime_state: dict[tuple[str, str], dict[str, Any]] = {}

    def configure_bridge(
        self,
        node_id: str,
        kind: str,
        *,
        target_url: str = "",
        enabled: bool = False,
        options: dict[str, Any] | None = None,
    ) -> SensorBridgeConfig:
        cfg = SensorBridgeConfig(
            node_id=node_id,
            kind=kind,
            target_url=target_url,
            enabled=enabled,
            options=dict(options or {}),
        )
        key = (cfg.node_id, cfg.kind)
        with self._lock:
            self._bridges[key] = cfg
            self._runtime_state.setdefault(
                key,
                {"state": "configured", "updated_at": int(self._now_fn()), "last_error": ""},
            )
        return cfg

    def start_bridge(
        self,
        node_id: str,
        kind: str,
        *,
        target_url: str = "",
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Configure and start a sensor bridge on `node_id` using `shell=False` command payload."""
        clean_nid = validate_node_id(node_id)
        clean_kind = validate_sensor_kind(kind)
        key = (clean_nid, clean_kind)
        with self._lock:
            existing = self._bridges.get(key)
        if existing is None or target_url or options is not None:
            eff_url = target_url if target_url else (existing.target_url if existing else "")
            eff_opts = dict(options) if options is not None else (dict(existing.options) if existing else {})
            cfg = self.configure_bridge(
                clean_nid,
                clean_kind,
                target_url=eff_url,
                enabled=True,
                options=eff_opts,
            )
        else:
            cfg = self.configure_bridge(
                existing.node_id,
                existing.kind,
                target_url=existing.target_url,
                enabled=True,
                options=dict(existing.options),
            )

        payload = build_worker_service_payload(cfg, scripts_dir=self.scripts_dir)
        ts = int(self._now_fn())
        if self._worker_action_fn is not None:
            res = self._worker_action_fn(clean_nid, "start", payload)
            ok = bool(res.get("ok", True))
            err = str(res.get("error") or "")
        else:
            res = {"ok": True, "planned_only": True}
            ok = True
            err = ""

        with self._lock:
            self._runtime_state[key] = {
                "state": "running" if ok else "error",
                "updated_at": ts,
                "last_error": err,
                "service_name": cfg.service_name,
            }
        return {
            "ok": ok,
            "node_id": clean_nid,
            "kind": clean_kind,
            "service_name": cfg.service_name,
            "payload": payload,
            "result": res,
            "error": err,
        }

    def stop_bridge(self, node_id: str, kind: str) -> dict[str, Any]:
        """Stop a configured sensor bridge on `node_id`."""
        clean_nid = validate_node_id(node_id)
        clean_kind = validate_sensor_kind(kind)
        key = (clean_nid, clean_kind)
        service_name = f"pc-sensor-{clean_kind}"
        ts = int(self._now_fn())

        if self._worker_action_fn is not None:
            res = self._worker_action_fn(clean_nid, "stop", {"name": service_name, "node_id": clean_nid})
            ok = bool(res.get("ok", True))
            err = str(res.get("error") or "")
        else:
            res = {"ok": True, "planned_only": True}
            ok = True
            err = ""

        with self._lock:
            if key in self._bridges:
                self._bridges[key].enabled = False
            self._runtime_state[key] = {
                "state": "stopped" if ok else "error",
                "updated_at": ts,
                "last_error": err,
                "service_name": service_name,
            }
        return {
            "ok": ok,
            "node_id": clean_nid,
            "kind": clean_kind,
            "service_name": service_name,
            "result": res,
            "error": err,
        }

    def status(self, *, node_id: str | None = None) -> dict[str, Any]:
        """Return configured bridges and runtime status (filtered optionally by `node_id`)."""
        clean_filter = validate_node_id(node_id) if node_id else None
        rows: list[dict[str, Any]] = []
        with self._lock:
            for (nid, kind), cfg in sorted(self._bridges.items()):
                if clean_filter and nid != clean_filter:
                    continue
                rt = self._runtime_state.get((nid, kind), {})
                rows.append(
                    {
                        "node_id": nid,
                        "kind": kind,
                        "service_name": cfg.service_name,
                        "enabled": cfg.enabled,
                        "target_url": cfg.target_url,
                        "options": dict(cfg.options),
                        "state": rt.get("state", "configured"),
                        "updated_at": rt.get("updated_at", 0),
                        "last_error": rt.get("last_error", ""),
                    }
                )
        return {
            "scripts_dir": str(self.scripts_dir),
            "bridge_count": len(rows),
            "bridges": rows,
        }
