#!/usr/bin/env python3
"""PhoneCluster 3-Axis Vibration FFT & Klipper Input Shaper Analyzer (`:8184`).

Stdlib-first (gracefully accelerates with `numpy.fft.rfft` when installed, else exact
pure-Python Cooley-Tukey radix-2 FFT):
- Accepts `{sample_rate_hz, x: [...], y: [...], z: [...]}` via `POST /api/ingest`.
- Computes magnitude spectrum, top 5 resonant peak frequencies (Hz), and Klipper
  Input Shaper recommendations (`mzv` / `ei`).
- Serves an inline SVG spectrum analyzer & peak table at `GET /` and `GET /api/latest`.

Auth: `POST` requests require `Authorization: Bearer $APP_API_TOKEN` (generated per cluster by the
PhoneCluster Master; `pc apps credentials vibration-fft-analyzer`). Without a token the write API is disabled.
"""

from __future__ import annotations

import cmath
import functools
import hmac
import html
import json
import math
import operator
import os
import signal
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_SAMPLES = 16384


@functools.lru_cache(maxsize=2)  # the three axes of a burst share them
def _roots(n: int) -> list[complex]:
    return [cmath.exp(-2j * math.pi * k / n) for k in range(n // 2)]


@functools.lru_cache(maxsize=1)
def _hann_window(n: int) -> list[float]:
    return [0.5 - 0.5 * math.cos(2.0 * math.pi * i / max(1, n - 1)) for i in range(n)]


def _fft_radix2(buf: list[complex]) -> list[complex]:
    """Cooley-Tukey radix-2 FFT (power-of-2 length) on whole lists, which Python does faster than an index loop."""
    n = len(buf)
    roots = _roots(n)

    def transform(vals: list[complex]) -> list[complex]:
        size = len(vals)
        if size <= 1:
            return list(vals)
        if size == 2:
            return [vals[0] + vals[1], vals[0] - vals[1]]
        even, odd = transform(vals[::2]), transform(vals[1::2])
        turned = list(map(operator.mul, roots[:: n // size], odd))
        return [*map(operator.add, even, turned), *map(operator.sub, even, turned)]

    return transform(buf)


def _rfft(vals: list[float]) -> list[complex]:
    """The `n / 2 + 1` bins of a real signal (power-of-2 length >= 2), through one FFT of half the length."""
    half = len(vals) // 2
    spec = _fft_radix2(list(map(complex, vals[::2], vals[1::2])))
    spec.append(spec[0])
    out = [
        0.5 * (a + b - 1j * w * (a - b))
        for a, b, w in zip(spec, map(complex.conjugate, reversed(spec)), _roots(len(vals)))
    ]
    out.append(complex(spec[0].real - spec[0].imag))
    return out


def _as_finite_float(val: Any, name: str) -> float:
    if isinstance(val, bool):
        raise ValueError(f"{name} must be a number, not bool")
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"{name} must be a finite number")
    return f


def _next_pow2(n: int) -> int:
    p = 1
    while p < n:
        p <<= 1
    return p


def compute_rfft_magnitude(
    samples: list[float],
    sample_rate_hz: float,
    *,
    n_fft: int | None = None,
) -> tuple[list[float], list[float]]:
    """One-sided magnitude spectrum `(freqs_hz, mags)` of finite floats, with DC removal & Hann window."""
    if len(samples) < 8:
        raise ValueError("Need at least 8 samples for FFT analysis")
    n_orig = min(len(samples), MAX_SAMPLES)
    vals = samples[:n_orig]
    mean_v = sum(vals) / n_orig
    windowed = [(v - mean_v) * w for v, w in zip(vals, _hann_window(n_orig))]
    min_fft = _next_pow2(n_orig)
    fft_len = _next_pow2(max(min_fft, int(n_fft))) if n_fft is not None else min_fft
    if fft_len > MAX_SAMPLES * 2:
        fft_len = MAX_SAMPLES * 2

    try:
        import numpy as np  # type: ignore[import-not-found]

        spec = np.fft.rfft(np.array(windowed, dtype=np.float64), n=fft_len)
        mags = (np.abs(spec) * (2.0 / n_orig)).tolist()
        freqs = np.fft.rfftfreq(fft_len, d=1.0 / sample_rate_hz).tolist()
        return [round(float(f), 3) for f in freqs], [round(float(m), 6) for m in mags]
    except Exception:
        spec_c = _rfft(windowed + [0.0] * (fft_len - n_orig))
        half = fft_len // 2 + 1
        scale = 2.0 / n_orig
        freqs = [round(i * sample_rate_hz / fft_len, 3) for i in range(half)]
        mags = [round(abs(c) * scale, 6) for c in spec_c]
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
    raw_sr = payload.get("sample_rate_hz")
    if raw_sr is None:
        raise ValueError("sample_rate_hz is required (between 10 and 100000)")
    sr = _as_finite_float(raw_sr, "sample_rate_hz")
    if sr < 10.0 or sr > 100000.0:
        raise ValueError("sample_rate_hz must be between 10 and 100000")

    axes: dict[str, list[float]] = {}
    for axis in ("x", "y", "z"):
        raw = payload.get(axis)
        if raw is not None:
            if not isinstance(raw, list) or len(raw) < 8:
                raise ValueError(f"Axis '{axis}' must be an array of at least 8 numbers")
            if len(raw) > MAX_SAMPLES:
                raise ValueError(f"Axis '{axis}' exceeds {MAX_SAMPLES} samples")
            axes[axis] = [_as_finite_float(v, f"axis '{axis}' sample") for v in raw]
    if not axes:
        raise ValueError("Provide at least one axis array ('x', 'y', or 'z')")

    # Use a shared power-of-2 FFT grid across all provided axes so frequency bins align exactly
    shared_n_fft = _next_pow2(max(len(d) for d in axes.values()))
    per_axis: dict[str, Any] = {}
    combined_freqs: list[float] = []
    combined_mags: list[float] = []
    for axis, data in axes.items():
        freqs, mags = compute_rfft_magnitude(data, sr, n_fft=shared_n_fft)
        peaks = find_top_peaks(freqs, mags, top_k=5)
        per_axis[axis] = {"peaks": peaks, "dominant_hz": peaks[0]["freq_hz"] if peaks else 0.0}
        if not combined_freqs:
            combined_freqs = freqs
            combined_mags = [m * m for m in mags]
        else:
            for i in range(len(combined_mags)):
                combined_mags[i] += mags[i] * mags[i]
    combined_mags = [round(math.sqrt(v), 6) for v in combined_mags]
    top_peaks = find_top_peaks(combined_freqs, combined_mags, top_k=5)

    shaper_x = per_axis.get("x", {}).get("dominant_hz") or (top_peaks[0]["freq_hz"] if top_peaks else 0.0)
    shaper_y = per_axis.get("y", {}).get("dominant_hz") or shaper_x
    shaper_type = "ei" if (len(top_peaks) >= 2 and abs(top_peaks[0]["freq_hz"] - top_peaks[1]["freq_hz"]) < 8.0) else "mzv"

    # Downsample to about 200 bins for compact JSON/SVG; each keeps its highest value, or the peaks go missing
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
            "magnitudes": [max(combined_mags[i : i + step]) for i in range(0, len(combined_mags), step)],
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


def make_handler(state: VibrationAnalyzerState, api_token: str | None = None) -> type[BaseHTTPRequestHandler]:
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
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", state.render_html().encode("utf-8"))
            elif path == "/api/latest":
                self._send_json(HTTPStatus.OK, state.get_latest())
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path != "/api/ingest":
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
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "payload exceeds 2 MB"})
                return
            raw = self.rfile.read(clen)
            if len(raw) != clen:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "truncated request body"})
                return
            try:
                obj = json.loads(raw.decode("utf-8"))
                res = state.update(obj)
            except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, res)

    return Handler


def main() -> None:
    # In a container this is process 1, which ignores SIGTERM without a handler: stopping took 10 seconds.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    port = int(os.environ.get("PORT", "8184"))
    state = VibrationAnalyzerState()
    if not resolve_api_token():
        print("WARN: APP_API_TOKEN is not set; the write API is disabled.", flush=True)
    srv = _HardenedHTTPServer(("0.0.0.0", port), make_handler(state))
    print(f"vibration_fft_service listening on 0.0.0.0:{port}", flush=True)
    try:
        srv.serve_forever(poll_interval=3600)  # requests wake it; the default wakes the phone twice a second
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
