#!/usr/bin/env python3
"""PhoneCluster Air Quality AI Guardian (`:8182`).

Stdlib-only SQLite + EWMA/Z-score anomaly & 10-minute ventilation forecaster:
- Ingests `{voc_index, pm25, co2_ppm, temp_c, humidity_pct, source}` via `POST /api/ingest`
  or optional background `mosquitto_sub -t printfarm/air/#`.
- Persists rolling 7-day history in SQLite (`data/air_quality.db`).
- Computes AQI, EWMA + Z-score anomaly alerts, 10-minute trend forecast, and exhaust fan
  duty recommendation (`0%`, `50%`, `100%`), publishing optional `printfarm/fan/cmd`.
- Serves an offline SVG sparkline dashboard at `GET /` and JSON telemetry at `GET /api/status`.
"""

from __future__ import annotations

import html
import json
import math
import os
import shutil
import sqlite3
import subprocess
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

MAX_BODY_BYTES = 64 * 1024
RETENTION_SEC = 7 * 86400


def compute_aqi(pm25: float, voc_index: float, co2_ppm: float) -> int:
    """Compute composite indoor AQI (0..500) combining PM2.5 EPA scale, VOC index, and CO2."""
    p = max(0.0, float(pm25))
    if p <= 12.0:
        pm_aqi = (p / 12.0) * 50.0
    elif p <= 35.4:
        pm_aqi = 50.0 + ((p - 12.0) / 23.4) * 50.0
    elif p <= 55.4:
        pm_aqi = 100.0 + ((p - 35.4) / 20.0) * 50.0
    elif p <= 150.4:
        pm_aqi = 150.0 + ((p - 55.4) / 95.0) * 50.0
    else:
        pm_aqi = min(500.0, 200.0 + ((p - 150.4) / 100.0) * 100.0)
    voc_aqi = max(0.0, (float(voc_index) - 100.0) * 0.75)
    co2_aqi = max(0.0, (float(co2_ppm) - 800.0) * 0.12)
    return int(round(min(500.0, max(pm_aqi, voc_aqi, co2_aqi))))


class AirQualityGuardian:
    """SQLite-backed indoor air quality & print-enclosure ventilation engine."""

    def __init__(self, db_path: Path, *, mqtt_host: str = "") -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.mqtt_host = mqtt_host.strip()
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS readings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                source TEXT NOT NULL,
                voc_index REAL NOT NULL,
                pm25 REAL NOT NULL,
                co2_ppm REAL NOT NULL,
                temp_c REAL NOT NULL,
                humidity_pct REAL NOT NULL,
                aqi INTEGER NOT NULL
            )
            """
        )
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_readings_ts ON readings(ts)")
        self._conn.commit()
        self._last_fan_duty = -1
        self._stop = threading.Event()
        self._mqtt_proc: subprocess.Popen[str] | None = None

    def close(self) -> None:
        self._stop.set()
        if self._mqtt_proc is not None:
            try:
                self._mqtt_proc.terminate()
            except OSError:
                pass
        with self._lock:
            self._conn.close()

    def _publish_fan_cmd(self, duty_pct: int, reason: str) -> None:
        if not self.mqtt_host or not shutil.which("mosquitto_pub"):
            return
        try:
            subprocess.run(
                [
                    "mosquitto_pub",
                    "-h",
                    self.mqtt_host,
                    "-t",
                    "printfarm/fan/cmd",
                    "-m",
                    json.dumps({"fan_duty_pct": duty_pct, "reason": reason, "ts": int(time.time())}),
                ],
                capture_output=True,
                timeout=4.0,
            )
        except (OSError, subprocess.SubprocessError):
            pass

    def ingest(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("Payload must be a JSON object")

        def _f(key: str, default: float) -> float:
            v = payload.get(key, default)
            if isinstance(v, bool):
                raise ValueError(f"'{key}' must be numeric")
            fv = float(v)
            if not math.isfinite(fv):
                raise ValueError(f"'{key}' must be finite")
            return fv

        ts = _f("ts", time.time())
        voc = max(0.0, _f("voc_index", 100.0))
        pm25 = max(0.0, _f("pm25", 5.0))
        co2 = max(300.0, _f("co2_ppm", 450.0))
        temp_c = _f("temp_c", 23.0)
        hum = max(0.0, min(100.0, _f("humidity_pct", 45.0)))
        source = str(payload.get("source") or "sensor")[:64]
        aqi = compute_aqi(pm25, voc, co2)

        with self._lock:
            self._conn.execute(
                "INSERT INTO readings (ts, source, voc_index, pm25, co2_ppm, temp_c, humidity_pct, aqi) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (ts, source, voc, pm25, co2, temp_c, hum, aqi),
            )
            self._conn.execute("DELETE FROM readings WHERE ts < ?", (ts - RETENTION_SEC,))
            self._conn.commit()
        status = self.status()
        duty = int(status["recommended_fan_duty_pct"])
        if duty != self._last_fan_duty:
            self._last_fan_duty = duty
            self._publish_fan_cmd(duty, status["advisory"])
        return status

    def _compute_analytics(self, rows: list[tuple[Any, ...]]) -> dict[str, Any]:
        if not rows:
            return {
                "latest": None,
                "count": 0,
                "ewma_voc": 0.0,
                "ewma_pm25": 0.0,
                "zscore_voc": 0.0,
                "zscore_pm25": 0.0,
                "anomaly_detected": False,
                "forecast_10m": {"voc_index": 0.0, "pm25": 0.0},
                "recommended_fan_duty_pct": 0,
                "advisory": "Waiting for air quality sensor readings.",
            }
        # Rows ordered chronologically (oldest -> newest)
        vocs = [float(r[2]) for r in rows]
        pms = [float(r[3]) for r in rows]
        ts_arr = [float(r[0]) for r in rows]

        alpha = 0.25
        ewma_voc = vocs[0]
        ewma_pm = pms[0]
        for v, p in zip(vocs[1:-1], pms[1:-1]):
            ewma_voc = alpha * v + (1.0 - alpha) * ewma_voc
            ewma_pm = alpha * p + (1.0 - alpha) * ewma_pm

        base_vocs = vocs[:-1] if len(vocs) > 1 else vocs
        base_pms = pms[:-1] if len(pms) > 1 else pms
        mean_v = sum(base_vocs) / len(base_vocs)
        mean_p = sum(base_pms) / len(base_pms)
        std_v = math.sqrt(sum((x - mean_v) ** 2 for x in base_vocs) / len(base_vocs))
        std_p = math.sqrt(sum((x - mean_p) ** 2 for x in base_pms) / len(base_pms))

        cur_v = vocs[-1]
        cur_p = pms[-1]
        cur_co2 = float(rows[-1][4])
        cur_aqi = int(rows[-1][7])
        z_v = (cur_v - ewma_voc) / max(std_v, 5.0)
        z_p = (cur_p - ewma_pm) / max(std_p, 1.5)
        anomaly = (len(rows) >= 4) and (z_v >= 2.5 or z_p >= 2.5)

        # Rate-of-rise linear slope over recent window for 10-minute (600s) forecast
        win = min(len(rows), 10)
        dt = max(1.0, ts_arr[-1] - ts_arr[-win]) if win >= 2 else 60.0
        dv_dt = (vocs[-1] - vocs[-win]) / dt if win >= 2 else 0.0
        dp_dt = (pms[-1] - pms[-win]) / dt if win >= 2 else 0.0
        f_voc = max(0.0, round(cur_v + dv_dt * 600.0, 1))
        f_pm = max(0.0, round(cur_p + dp_dt * 600.0, 1))

        if cur_aqi >= 150 or cur_p >= 55.0 or cur_v >= 350.0 or f_pm >= 65.0 or f_voc >= 400.0:
            fan = 100
            adv = "HIGH FUMES/PARTICULATES — Running exhaust fan at 100%; ventilate room."
        elif cur_aqi >= 75 or anomaly or cur_p >= 25.0 or cur_v >= 200.0 or cur_co2 >= 1200.0 or f_voc >= 250.0:
            fan = 50
            adv = "Elevated VOC/PM2.5 trend or spike detected — Recommended exhaust fan 50%."
        else:
            fan = 0
            adv = "Air quality nominal — Exhaust fan idle (0%)."

        last = rows[-1]
        return {
            "latest": {
                "ts": last[0],
                "source": last[1],
                "voc_index": last[2],
                "pm25": last[3],
                "co2_ppm": last[4],
                "temp_c": last[5],
                "humidity_pct": last[6],
                "aqi": last[7],
            },
            "count": len(rows),
            "ewma_voc": round(ewma_voc, 2),
            "ewma_pm25": round(ewma_pm, 2),
            "zscore_voc": round(z_v, 2),
            "zscore_pm25": round(z_p, 2),
            "anomaly_detected": anomaly,
            "forecast_10m": {"voc_index": f_voc, "pm25": f_pm},
            "recommended_fan_duty_pct": fan,
            "advisory": adv,
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT ts, source, voc_index, pm25, co2_ppm, temp_c, humidity_pct, aqi "
                "FROM readings ORDER BY id DESC LIMIT 120"
            )
            rows = list(reversed(cur.fetchall()))
        analytics = self._compute_analytics(rows)
        return {
            "service": "air-quality-ai-guardian",
            **analytics,
            "recent": [
                {"ts": r[0], "voc_index": r[2], "pm25": r[3], "co2_ppm": r[4], "aqi": r[7]}
                for r in rows[-40:]
            ],
        }

    def start_mqtt_listener(self) -> None:
        if not self.mqtt_host or not shutil.which("mosquitto_sub"):
            return

        def _loop() -> None:
            while not self._stop.is_set():
                try:
                    proc = subprocess.Popen(
                        ["mosquitto_sub", "-h", self.mqtt_host, "-t", "printfarm/air/#"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        text=True,
                    )
                    self._mqtt_proc = proc
                    assert proc.stdout is not None
                    for line in proc.stdout:
                        if self._stop.is_set():
                            break
                        try:
                            obj = json.loads(line.strip())
                            if isinstance(obj, dict):
                                self.ingest(obj)
                        except (ValueError, json.JSONDecodeError):
                            continue
                except OSError:
                    pass
                self._stop.wait(5.0)

        threading.Thread(target=_loop, name="airq-mqtt", daemon=True).start()

    def render_html(self) -> str:
        st = self.status()
        recent = st["recent"]
        pts = ""
        if len(recent) >= 2:
            max_v = max(100.0, max(float(r["voc_index"]) for r in recent))
            step = 400.0 / max(1, len(recent) - 1)
            coords = [
                f"{i * step:.1f},{90.0 - (float(r['voc_index']) / max_v) * 80.0:.1f}"
                for i, r in enumerate(recent)
            ]
            pts = " ".join(coords)
        latest = st["latest"] or {}
        svg = (
            "<svg viewBox='0 0 420 100' width='420' height='100' style='background:#161b22;border-radius:8px;'>"
            + (f"<polyline fill='none' stroke='#58a6ff' stroke-width='2.5' points='{pts}'/>" if pts else "")
            + "</svg>"
        )
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>PhoneCluster Air Quality AI Guardian</title>"
            "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;padding:20px;}"
            ".card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:14px;max-width:680px;}</style></head><body>"
            "<div class='card'><h1>Air Quality AI Guardian</h1>"
            f"<p><strong>Advisory:</strong> {html.escape(st['advisory'])}</p>"
            f"<p>AQI: <strong>{html.escape(str(latest.get('aqi', '-')))}</strong> · "
            f"VOC: <strong>{html.escape(str(latest.get('voc_index', '-')))}</strong> (10m forecast: {st['forecast_10m']['voc_index']}) · "
            f"PM2.5: <strong>{html.escape(str(latest.get('pm25', '-')))}</strong> µg/m³ · "
            f"Exhaust Fan Duty: <strong>{int(st['recommended_fan_duty_pct'])}%</strong></p>"
            f"<p>Anomaly Detected: <strong>{'YES' if st['anomaly_detected'] else 'No'}</strong> "
            f"(Z_voc={st['zscore_voc']}, Z_pm25={st['zscore_pm25']})</p>"
            f"{svg}"
            "<p><small>API: <code>POST /api/ingest</code> · <code>GET /api/status</code></small></p>"
            "</div></body></html>"
        )


def make_handler(guardian: AirQualityGuardian) -> type[BaseHTTPRequestHandler]:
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
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", guardian.render_html().encode("utf-8"))
            elif path == "/api/status":
                self._send(HTTPStatus.OK, "application/json", json.dumps(guardian.status()).encode("utf-8"))
            else:
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path != "/api/ingest":
                self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')
                return
            try:
                clen = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"invalid Content-Length"}')
                return
            if clen <= 0 or clen > MAX_BODY_BYTES:
                self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "application/json", b'{"error":"payload exceeds 64 KB"}')
                return
            try:
                obj = json.loads(self.rfile.read(clen).decode("utf-8"))
                res = guardian.ingest(obj)
            except (ValueError, json.JSONDecodeError) as exc:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                return
            self._send(HTTPStatus.OK, "application/json", json.dumps(res).encode("utf-8"))

    return Handler


def main() -> None:
    port = int(os.environ.get("PORT", "8182"))
    data_dir = Path(os.environ.get("DATA_DIR", "./data"))
    mqtt_host = os.environ.get("MQTT_HOST") or os.environ.get("PHONECLUSTER_MQTT_HOST", "")
    guardian = AirQualityGuardian(data_dir / "air_quality.db", mqtt_host=mqtt_host)
    guardian.start_mqtt_listener()
    srv = ThreadingHTTPServer(("0.0.0.0", port), make_handler(guardian))
    print(f"air_quality_guardian listening on 0.0.0.0:{port} (db={guardian.db_path})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        guardian.close()
        srv.server_close()


if __name__ == "__main__":
    main()
