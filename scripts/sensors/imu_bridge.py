#!/usr/bin/env python3
"""PhoneCluster Opt-In On-Device IMU / Accelerometer Sensor Bridge.

Python 3.9+ stdlib ONLY (zero pip dependencies, zero persistent disk writes).
Reads bounded in-memory 3-axis accelerometer bursts from:
  - Termux API (`termux-sensor -s accelerometer`, `shell=False`)
  - Linux IIO sysfs (`/sys/bus/iio/devices/iio:device*/in_accel_{x,y,z}_raw`)
  - Synthetic sine wave (`--source synthetic` for offline tests/calibration)

Emits or HTTP-POSTs JSON bursts directly compatible with `vibration-fft-analyzer`
(`POST /api/ingest` with `{sample_rate_hz, x, y, z}` + optional `Authorization: Bearer`).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

MAX_WINDOW_SAMPLES = 2048
MIN_WINDOW_SAMPLES = 8
DEFAULT_IIO_ROOT = Path("/sys/bus/iio/devices")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_LAN_SUFFIXES = (".local", ".lan", ".home", ".home.arpa", ".internal", ".cluster", ".ts.net")
_SINGLE_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_IPV4_LINK_LOCAL = ipaddress.IPv4Network("169.254.0.0/16")
_IPV4_THIS_NET = ipaddress.IPv4Network("0.0.0.0/8")
_IPV4_CGNAT = ipaddress.IPv4Network("100.64.0.0/10")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())


def validate_ingest_url(url: str) -> str:
    """Validate LAN HTTP(S) target URL for `vibration-fft-analyzer` (blocks metadata/public/userinfo)."""
    clean = str(url or "").strip()
    if not clean or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in clean):
        raise ValueError("IMU target URL must be non-empty and free of control characters")
    parsed = urllib.parse.urlsplit(clean)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("IMU target URL must use http:// or https:// with a valid host")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("IMU target URL must not embed credentials/userinfo")
    raw_port = parsed.port
    if raw_port is not None and not (1 <= raw_port <= 65535):
        raise ValueError("IMU target URL port out of range")
    host = parsed.hostname.strip().strip("[]").lower().rstrip(".")
    if not host or "%" in host:
        raise ValueError("IMU target URL contains invalid host")
    try:
        lit = ipaddress.ip_address(host)
    except ValueError:
        lit = None
    if lit is not None:
        if isinstance(lit, ipaddress.IPv6Address):
            if lit.ipv4_mapped is not None:
                lit = lit.ipv4_mapped
            else:
                if lit.is_link_local or lit.is_multicast or lit.is_unspecified:
                    raise ValueError(f"Blocked IMU target IP: {lit}")
                if not (lit.is_private or lit.is_loopback):
                    raise ValueError(f"IMU target IP must be LAN/loopback, not public: {lit}")
                return clean
        if isinstance(lit, ipaddress.IPv4Address):
            if lit in _IPV4_LINK_LOCAL or lit in _IPV4_THIS_NET or lit.is_multicast:
                raise ValueError(f"Blocked IMU target IP: {lit}")
            if not (lit.is_private or lit.is_loopback or lit in _IPV4_CGNAT):
                raise ValueError(f"IMU target IP must be LAN/loopback, not public: {lit}")
            return clean
    if host == "localhost" or host.endswith(_LAN_SUFFIXES) or ("." not in host and _SINGLE_LABEL_RE.fullmatch(host)):
        return clean
    raise ValueError(f"IMU target host '{host}' must be a LAN IP or local hostname")


def _read_float_file(path: Path) -> float | None:
    try:
        val = float(path.read_text(encoding="utf-8", errors="ignore").strip())
        return val if math.isfinite(val) else None
    except (OSError, ValueError):
        return None


def find_iio_accelerometer(iio_root: Path = DEFAULT_IIO_ROOT) -> Path | None:
    """Locate the first Linux IIO device exposing `in_accel_{x,y,z}_raw`."""
    if not iio_root.is_dir():
        return None
    try:
        entries = sorted(iio_root.iterdir(), key=lambda p: p.name)
    except OSError:
        return None
    for dev in entries:
        if not dev.is_dir():
            continue
        if (
            (dev / "in_accel_x_raw").is_file()
            and (dev / "in_accel_y_raw").is_file()
            and (dev / "in_accel_z_raw").is_file()
        ):
            return dev
    return None


def read_iio_window(
    dev_dir: Path,
    *,
    window_size: int = 64,
    sample_rate_hz: float = 50.0,
) -> tuple[list[float], list[float], list[float]]:
    """Sample a bounded in-memory 3-axis accelerometer window from Linux IIO sysfs."""
    n = max(MIN_WINDOW_SAMPLES, min(MAX_WINDOW_SAMPLES, int(window_size)))
    scale = _read_float_file(dev_dir / "in_accel_scale") or 1.0
    dt = 1.0 / max(10.0, min(1000.0, float(sample_rate_hz)))
    xs: list[float] = []
    ys: list[float] = []
    zs: list[float] = []
    for i in range(n):
        t0 = time.monotonic()
        rx = _read_float_file(dev_dir / "in_accel_x_raw")
        ry = _read_float_file(dev_dir / "in_accel_y_raw")
        rz = _read_float_file(dev_dir / "in_accel_z_raw")
        xs.append(round((rx if rx is not None else 0.0) * scale, 6))
        ys.append(round((ry if ry is not None else 0.0) * scale, 6))
        zs.append(round((rz if rz is not None else 0.0) * scale, 6))
        if i + 1 < n:
            rem = dt - (time.monotonic() - t0)
            if rem > 0.0:
                time.sleep(min(rem, 0.2))
    return xs, ys, zs


def parse_termux_sensor_output(raw_text: str, *, max_samples: int = MAX_WINDOW_SAMPLES) -> tuple[list[float], list[float], list[float]]:
    """Parse one or more JSON blocks emitted by `termux-sensor -s accelerometer -n <N>`."""
    xs: list[float] = []
    ys: list[float] = []
    zs: list[float] = []
    dec = json.JSONDecoder()
    idx = 0
    text = str(raw_text or "")
    length = len(text)
    while idx < length and len(xs) < max_samples:
        while idx < length and text[idx].isspace():
            idx += 1
        if idx >= length:
            break
        try:
            obj, end = dec.raw_decode(text, idx)
        except ValueError:
            idx += 1
            continue
        idx = end
        if not isinstance(obj, dict):
            continue
        for entry in obj.values():
            if not isinstance(entry, dict):
                continue
            vals = entry.get("values")
            if isinstance(vals, list) and len(vals) >= 3:
                try:
                    x, y, z = float(vals[0]), float(vals[1]), float(vals[2])
                    if math.isfinite(x) and math.isfinite(y) and math.isfinite(z):
                        xs.append(round(x, 6))
                        ys.append(round(y, 6))
                        zs.append(round(z, 6))
                        break
                except (TypeError, ValueError):
                    continue
    return xs, ys, zs


def read_termux_window(
    *,
    window_size: int = 64,
    sample_rate_hz: float = 50.0,
    timeout_sec: float = 15.0,
) -> tuple[list[float], list[float], list[float]]:
    """Sample a bounded in-memory window via `termux-sensor` (`shell=False`)."""
    n = max(MIN_WINDOW_SAMPLES, min(MAX_WINDOW_SAMPLES, int(window_size)))
    delay_ms = max(5, int(round(1000.0 / max(10.0, min(200.0, float(sample_rate_hz))))))
    res = subprocess.run(
        ["termux-sensor", "-s", "accelerometer", "-n", str(n), "-d", str(delay_ms)],
        shell=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=max(5.0, float(timeout_sec)),
    )
    if res.returncode != 0:
        raise RuntimeError(f"termux-sensor failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()[:160]}")
    xs, ys, zs = parse_termux_sensor_output(res.stdout, max_samples=n)
    if len(xs) < MIN_WINDOW_SAMPLES:
        raise RuntimeError(f"termux-sensor returned insufficient samples ({len(xs)} < {MIN_WINDOW_SAMPLES})")
    return xs, ys, zs


def read_synthetic_window(*, window_size: int = 64, sample_rate_hz: float = 50.0) -> tuple[list[float], list[float], list[float]]:
    """Generate a deterministic synthetic 3-axis burst (for offline smoke testing)."""
    n = max(MIN_WINDOW_SAMPLES, min(MAX_WINDOW_SAMPLES, int(window_size)))
    sr = max(10.0, float(sample_rate_hz))
    xs = [round(0.25 * math.sin(2.0 * math.pi * 12.0 * i / sr), 6) for i in range(n)]
    ys = [round(0.15 * math.cos(2.0 * math.pi * 20.0 * i / sr), 6) for i in range(n)]
    zs = [round(9.81 + 0.05 * math.sin(2.0 * math.pi * 12.0 * i / sr), 6) for i in range(n)]
    return xs, ys, zs


def build_imu_frame(
    xs: list[float],
    ys: list[float],
    zs: list[float],
    *,
    sample_rate_hz: float,
    node_id: str = "",
    source: str = "auto",
) -> dict[str, Any]:
    return {
        "node_id": node_id,
        "source": source,
        "sample_rate_hz": round(float(sample_rate_hz), 2),
        "x": xs[:MAX_WINDOW_SAMPLES],
        "y": ys[:MAX_WINDOW_SAMPLES],
        "z": zs[:MAX_WINDOW_SAMPLES],
        "ts": int(time.time()),
    }


def post_imu_frame(
    target_url: str,
    frame: dict[str, Any],
    *,
    token_env: str = "APP_API_TOKEN",
    timeout_sec: float = 6.0,
) -> tuple[bool, str]:
    clean_url = validate_ingest_url(target_url)
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "PhoneCluster-ImuBridge/1.0",
    }
    if token_env:
        if not _ENV_NAME_RE.fullmatch(token_env):
            raise ValueError(f"Invalid token_env name: {token_env!r}")
        tok = str(os.environ.get(token_env) or "").strip()
        if tok and not any(c in tok for c in ("\r", "\n", "\x00")):
            headers["Authorization"] = f"Bearer {tok}"
    body = json.dumps(frame, allow_nan=False).encode("utf-8")
    req = urllib.request.Request(clean_url, data=body, headers=headers, method="POST")
    try:
        with _OPENER.open(req, timeout=timeout_sec) as resp:
            code = int(getattr(resp, "status", 200))
            return 200 <= code < 300, f"HTTP {code}"
    except urllib.error.HTTPError as exc:
        try:
            return False, f"HTTP {exc.code}"
        finally:
            try:
                exc.close()
            except OSError:
                pass
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return False, str(exc)[:180]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PhoneCluster IMU/Accelerometer Bridge for vibration-fft-analyzer")
    parser.add_argument("--source", choices=("auto", "termux", "iio", "synthetic"), default="auto")
    parser.add_argument("--target-url", default=os.environ.get("IMU_TARGET_URL", ""), help="LAN /api/ingest endpoint")
    parser.add_argument("--token-env", default=os.environ.get("IMU_TOKEN_ENV", "APP_API_TOKEN"))
    parser.add_argument("--node-id", default=os.environ.get("PHONECLUSTER_NODE_ID", ""))
    parser.add_argument("--sample-rate", type=float, default=float(os.environ.get("IMU_SAMPLE_RATE_HZ", "50")))
    parser.add_argument("--window-size", type=int, default=int(os.environ.get("IMU_WINDOW_SIZE", "64")))
    parser.add_argument("--interval-sec", type=float, default=float(os.environ.get("IMU_INTERVAL_SEC", "2.0")))
    parser.add_argument("--iio-dir", default=str(DEFAULT_IIO_ROOT))
    parser.add_argument("--once", action="store_true", help="Emit/post a single burst and exit")
    parser.add_argument("--dry-run", action="store_true", help="Validate args and exit without reading hardware")
    args = parser.parse_args(argv)

    window_size = max(MIN_WINDOW_SAMPLES, min(MAX_WINDOW_SAMPLES, int(args.window_size)))
    sample_rate = max(10.0, min(1000.0, float(args.sample_rate)))
    if args.target_url:
        validate_ingest_url(args.target_url)

    if args.dry_run:
        print(
            json.dumps(
                {
                    "ok": True,
                    "source": args.source,
                    "sample_rate_hz": sample_rate,
                    "window_size": window_size,
                    "target_url": args.target_url,
                }
            )
        )
        return 0

    iio_root = Path(args.iio_dir)
    while True:
        src = args.source
        if src == "auto":
            if find_iio_accelerometer(iio_root) is not None:
                src = "iio"
            elif shutil.which("termux-sensor"):
                src = "termux"
            else:
                print("imu_bridge: no IIO accelerometer or termux-sensor found", file=sys.stderr)
                return 1

        if src == "iio":
            dev = find_iio_accelerometer(iio_root)
            if dev is None:
                print(f"imu_bridge: no IIO accelerometer found under {iio_root}", file=sys.stderr)
                return 1
            xs, ys, zs = read_iio_window(dev, window_size=window_size, sample_rate_hz=sample_rate)
        elif src == "termux":
            xs, ys, zs = read_termux_window(window_size=window_size, sample_rate_hz=sample_rate)
        else:
            xs, ys, zs = read_synthetic_window(window_size=window_size, sample_rate_hz=sample_rate)

        frame = build_imu_frame(xs, ys, zs, sample_rate_hz=sample_rate, node_id=args.node_id, source=src)
        if args.target_url:
            ok, detail = post_imu_frame(args.target_url, frame, token_env=args.token_env)
            if not ok:
                print(f"imu_bridge: ingest failed ({detail})", file=sys.stderr)
                if args.once:
                    return 1
        else:
            print(json.dumps(frame, separators=(",", ":")), flush=True)

        if args.once:
            return 0
        time.sleep(max(0.2, float(args.interval_sec)))


if __name__ == "__main__":
    raise SystemExit(main())
