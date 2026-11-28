#!/usr/bin/env python3
"""PhoneCluster 3-Axis Vibration FFT & Klipper Input Shaper Analyzer (`:8184`).

Stdlib-first (gracefully accelerates with `numpy.fft.rfft` when installed, else exact
pure-Python Cooley-Tukey radix-2 FFT):
- Accepts `{sample_rate_hz, x: [...], y: [...], z: [...]}` via `POST /api/ingest`.
- Computes magnitude spectrum, top 5 resonant peak frequencies (Hz), and Klipper
  Input Shaper recommendations (`mzv` / `ei`).
- Serves an inline SVG spectrum analyzer & peak table at `GET /` and `GET /api/latest`.
"""

from __future__ import annotations

import cmath
import html
import json
import math
import os
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_SAMPLES = 16384


def _fft_radix2(buf: list[complex]) -> list[complex]:
    """Iterative pure-Python Cooley-Tukey radix-2 FFT (requires power-of-2 length)."""
    n = len(buf)
    if n <= 1:
        return list(buf)
    a = list(buf)
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            a[i], a[j] = a[j], a[i]
    length = 2
    while length <= n:
        ang = -2.0 * math.pi / length
        wlen = complex(math.cos(ang), math.sin(ang))
        half = length >> 1
        for i in range(0, n, length):
            w = 1.0 + 0.0j
            for k in range(half):
                u = a[i + k]
                v = a[i + k + half] * w
                a[i + k] = u + v
                a[i + k + half] = u - v
                w *= wlen
        length <<= 1
    return a


def compute_rfft_magnitude(samples: list[float], sample_rate_hz: float) -> tuple[list[float], list[float]]:
    """Compute one-sided magnitude spectrum `(freqs_hz, mags)` with DC removal & Hann window."""
    if len(samples) < 8:
        raise ValueError("Need at least 8 samples for FFT analysis")
    n_orig = min(len(samples), MAX_SAMPLES)
    vals = [float(v) for v in samples[:n_orig]]
    mean_v = sum(vals) / n_orig
    windowed = [
        (vals[i] - mean_v) * (0.5 - 0.5 * math.cos(2.0 * math.pi * i / max(1, n_orig - 1)))
        for i in range(n_orig)
    ]
    n_fft = 1
    while n_fft < n_orig:
        n_fft <<= 1

    try:
        import numpy as np  # type: ignore[import-not-found]

        spec = np.fft.rfft(np.array(windowed, dtype=np.float64), n=n_fft)
        mags = (np.abs(spec) * (2.0 / n_orig)).tolist()
        freqs = np.fft.rfftfreq(n_fft, d=1.0 / sample_rate_hz).tolist()
        return [round(float(f), 3) for f in freqs], [round(float(m), 6) for m in mags]
    except Exception:
        padded = [complex(v, 0.0) for v in windowed] + [0.0j] * (n_fft - n_orig)
        spec_c = _fft_radix2(padded)
        half = n_fft // 2 + 1
        scale = 2.0 / n_orig
        freqs = [round(i * sample_rate_hz / n_fft, 3) for i in range(half)]
        mags = [round(abs(spec_c[i]) * scale, 6) for i in range(half)]
        return freqs, mags


def find_top_peaks(freqs: list[float], mags: list[float], *, top_k: int = 5, min_freq_hz: float = 1.0) -> list[dict[str, float]]:
    """Return top `k` local spectral peak frequencies above `min_freq_hz`."""
    peaks: list[tuple[float, float]] = []
    for i in range(1, len(mags) - 1):
        if freqs[i] < min_freq_hz:
            continue
        if mags[i] >= mags[i - 1] and mags[i] >= mags[i + 1] and mags[i] > 0.0:
            peaks.append((mags[i], freqs[i]))
    peaks.sort(key=lambda item: item[0], reverse=True)
    return [{"freq_hz": round(f, 2), "magnitude": round(m, 5)} for m, f in peaks[:top_k]]


def analyze_vibration_burst(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("Payload must be a JSON object")
    sr = float(payload.get("sample_rate_hz") or 0.0)
    if not math.isfinite(sr) or sr < 10.0 or sr > 100000.0:
        raise ValueError("sample_rate_hz must be between 10 and 100000")

    axes: dict[str, list[float]] = {}
    for axis in ("x", "y", "z"):
        raw = payload.get(axis)
        if raw is not None:
            if not isinstance(raw, list) or len(raw) < 8:
                raise ValueError(f"Axis '{axis}' must be an array of at least 8 numbers")
            if len(raw) > MAX_SAMPLES:
                raise ValueError(f"Axis '{axis}' exceeds {MAX_SAMPLES} samples")
            axes[axis] = [float(v) for v in raw]
    if not axes:
        raise ValueError("Provide at least one axis array ('x', 'y', or 'z')")

    per_axis: dict[str, Any] = {}
    combined_freqs: list[float] = []
    combined_mags: list[float] = []
    for axis, data in axes.items():
        freqs, mags = compute_rfft_magnitude(data, sr)
        peaks = find_top_peaks(freqs, mags, top_k=5)
        per_axis[axis] = {"peaks": peaks, "dominant_hz": peaks[0]["freq_hz"] if peaks else 0.0}
        if not combined_freqs:
            combined_freqs = freqs
            combined_mags = [m * m for m in mags]
        else:
            n_min = min(len(combined_mags), len(mags))
            for i in range(n_min):
                combined_mags[i] += mags[i] * mags[i]
    combined_mags = [round(math.sqrt(v), 6) for v in combined_mags]
    top_peaks = find_top_peaks(combined_freqs, combined_mags, top_k=5)

    shaper_x = per_axis.get("x", {}).get("dominant_hz") or (top_peaks[0]["freq_hz"] if top_peaks else 0.0)
    shaper_y = per_axis.get("y", {}).get("dominant_hz") or shaper_x
    shaper_type = "ei" if (len(top_peaks) >= 2 and abs(top_peaks[0]["freq_hz"] - top_peaks[1]["freq_hz"]) < 8.0) else "mzv"

    # Downsample spectrum to <= 200 bins for compact JSON/SVG rendering
    step = max(1, len(combined_freqs) // 200)
    return {
        "ts": int(time.time()),
        "sample_rate_hz": sr,
        "axes": per_axis,
        "top_peaks": top_peaks,
        "klipper_suggestion": {
            "shaper_type_x": shaper_type,
            "shaper_freq_x": round(float(shaper_x), 1),
            "shaper_type_y": shaper_type,
            "shaper_freq_y": round(float(shaper_y), 1),
        },
        "spectrum": {
            "freqs_hz": combined_freqs[::step],
            "magnitudes": combined_mags[::step],
        },
    }


class VibrationAnalyzerState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.latest: dict[str, Any] | None = None

    def update(self, payload: dict[str, Any]) -> dict[str, Any]:
        res = analyze_vibration_burst(payload)
        with self._lock:
            self.latest = res
        return res

    def get_latest(self) -> dict[str, Any]:
        with self._lock:
            return self.latest or {"service": "vibration-fft-analyzer", "latest": None, "top_peaks": []}

    def render_html(self) -> str:
        st = self.get_latest()
        spec = st.get("spectrum") or {}
        freqs = spec.get("freqs_hz") or []
        mags = spec.get("magnitudes") or []
        pts = ""
        if len(freqs) >= 2 and len(mags) == len(freqs):
            max_m = max(1e-6, max(mags))
            max_f = max(1.0, max(freqs))
            pts = " ".join(
                f"{(f / max_f) * 520.0:.1f},{140.0 - (m / max_m) * 125.0:.1f}"
                for f, m in zip(freqs, mags)
            )
        rows = "".join(
            f"<tr><td>#{i + 1}</td><td>{p['freq_hz']} Hz</td><td>{p['magnitude']}</td></tr>"
            for i, p in enumerate(st.get("top_peaks") or [])
        )
        kl = st.get("klipper_suggestion") or {}
        kl_snippet = (
            f"[input_shaper]\nshaper_type_x: {kl.get('shaper_type_x', 'mzv')}\n"
            f"shaper_freq_x: {kl.get('shaper_freq_x', 0)}\n"
            f"shaper_type_y: {kl.get('shaper_type_y', 'mzv')}\n"
            f"shaper_freq_y: {kl.get('shaper_freq_y', 0)}"
        ) if kl else "# Ingest accelerometer burst via POST /api/ingest"
        empty_row = "<tr><td colspan='3'>No bursts ingested yet.</td></tr>"
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>PhoneCluster Vibration FFT &amp; Input Shaper</title>"
            "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;padding:20px;}"
            "table{border-collapse:collapse;margin-top:10px;}th,td{border:1px solid #30363d;padding:6px 12px;}"
            "pre{background:#161b22;padding:12px;border-radius:8px;max-width:540px;}</style></head><body>"
            "<h1>Vibration FFT &amp; Klipper Input Shaper Analyzer</h1>"
            "<svg viewBox='0 0 540 150' width='540' height='150' style='background:#161b22;border-radius:8px;'>"
            + (f"<polyline fill='none' stroke='#3fb950' stroke-width='2' points='{pts}'/>" if pts else "")
            + "</svg>"
            "<h2>Top Resonant Peaks</h2>"
            "<table><thead><tr><th>Rank</th><th>Frequency</th><th>Magnitude</th></tr></thead>"
            f"<tbody>{rows or empty_row}</tbody></table>"
            f"<h2>Suggested Klipper Config</h2><pre>{html.escape(kl_snippet)}</pre>"
            "<p><small>API: <code>POST /api/ingest</code> · <code>GET /api/latest</code></small></p>"
            "</body></html>"
        )


def make_handler(state: VibrationAnalyzerState) -> type[BaseHTTPRequestHandler]:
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
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", state.render_html().encode("utf-8"))
            elif path == "/api/latest":
                self._send(HTTPStatus.OK, "application/json", json.dumps(state.get_latest()).encode("utf-8"))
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
                self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "application/json", b'{"error":"payload exceeds 2 MB"}')
                return
            try:
                obj = json.loads(self.rfile.read(clen).decode("utf-8"))
                res = state.update(obj)
            except (ValueError, json.JSONDecodeError) as exc:
                self._send(HTTPStatus.BAD_REQUEST, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                return
            self._send(HTTPStatus.OK, "application/json", json.dumps(res).encode("utf-8"))

    return Handler


def main() -> None:
    port = int(os.environ.get("PORT", "8184"))
    state = VibrationAnalyzerState()
    srv = ThreadingHTTPServer(("0.0.0.0", port), make_handler(state))
    print(f"vibration_fft_service listening on 0.0.0.0:{port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
