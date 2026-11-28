#!/usr/bin/env python3
"""PhoneCluster Interactive Offline FIR / IIR DSP Signal Workbench (`:8188`).

Pure-Python stdlib (or SciPy-accelerated) Digital Signal Processing lab:
- Windowed-sinc FIR filter designer (low-pass, high-pass, band-pass; Hann/Hamming/Blackman).
- Bilinear-transform 2nd-order Butterworth IIR biquad filter designer (low-pass, high-pass, band-pass).
- Computes filter coefficients (`b`, `a`), frequency response `H(e^jw)` (magnitude dB & phase deg),
  and filters optional input signal arrays.
- Serves an interactive offline HTML + inline SVG Bode plotter at `GET /` and `POST /api/design`.
"""

from __future__ import annotations

import cmath
import html
import json
import math
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

MAX_BODY_BYTES = 512 * 1024
MAX_SIGNAL_LEN = 8192


def _window_fn(name: str, n: int, i: int) -> float:
    if n <= 1:
        return 1.0
    x = 2.0 * math.pi * i / (n - 1)
    w = name.lower()
    if w == "hann":
        return 0.5 - 0.5 * math.cos(x)
    if w == "blackman":
        return 0.42 - 0.5 * math.cos(x) + 0.08 * math.cos(2.0 * x)
    # default Hamming
    return 0.54 - 0.46 * math.cos(x)


def _design_fir_lowpass(fc_norm: float, num_taps: int, window: str) -> list[float]:
    m = (num_taps - 1) / 2.0
    h: list[float] = []
    for i in range(num_taps):
        k = i - m
        sinc = 2.0 * fc_norm if abs(k) < 1e-12 else math.sin(2.0 * math.pi * fc_norm * k) / (math.pi * k)
        h.append(sinc * _window_fn(window, num_taps, i))
    s = sum(h)
    return [v / s for v in h] if abs(s) > 1e-12 else h


def _design_fir(mode: str, fs: float, cutoff_hz: float, cutoff_high_hz: float | None, num_taps: int, window: str) -> tuple[list[float], list[float]]:
    taps = max(5, min(255, int(num_taps)))
    if taps % 2 == 0:
        taps += 1
    fc = cutoff_hz / fs
    if mode == "lowpass":
        b = _design_fir_lowpass(fc, taps, window)
    elif mode == "highpass":
        lp = _design_fir_lowpass(fc, taps, window)
        mid = taps // 2
        b = [-v for v in lp]
        b[mid] += 1.0
    elif mode == "bandpass":
        if cutoff_high_hz is None or cutoff_high_hz <= cutoff_hz:
            raise ValueError("bandpass requires cutoff_high_hz > cutoff_hz")
        lp_hi = _design_fir_lowpass(cutoff_high_hz / fs, taps, window)
        lp_lo = _design_fir_lowpass(fc, taps, window)
        b = [hi - lo for hi, lo in zip(lp_hi, lp_lo)]
    else:
        raise ValueError(f"Unsupported filter mode '{mode}' (use lowpass, highpass, bandpass)")
    return [round(v, 8) for v in b], [1.0]


def _design_iir_biquad(mode: str, fs: float, cutoff_hz: float, cutoff_high_hz: float | None) -> tuple[list[float], list[float]]:
    """Design a 2nd-order Butterworth IIR biquad via bilinear transform."""
    if mode == "lowpass":
        k = math.tan(math.pi * cutoff_hz / fs)
        k2 = k * k
        s2 = math.sqrt(2.0) * k
        norm = 1.0 / (1.0 + s2 + k2)
        b = [k2 * norm, 2.0 * k2 * norm, k2 * norm]
        a = [1.0, 2.0 * (k2 - 1.0) * norm, (1.0 - s2 + k2) * norm]
    elif mode == "highpass":
        k = math.tan(math.pi * cutoff_hz / fs)
        k2 = k * k
        s2 = math.sqrt(2.0) * k
        norm = 1.0 / (1.0 + s2 + k2)
        b = [norm, -2.0 * norm, norm]
        a = [1.0, 2.0 * (k2 - 1.0) * norm, (1.0 - s2 + k2) * norm]
    elif mode == "bandpass":
        if cutoff_high_hz is None or cutoff_high_hz <= cutoff_hz:
            raise ValueError("bandpass requires cutoff_high_hz > cutoff_hz")
        f0 = math.sqrt(cutoff_hz * cutoff_high_hz)
        bw = cutoff_high_hz - cutoff_hz
        w0 = 2.0 * math.pi * f0 / fs
        q = max(0.25, f0 / max(1e-6, bw))
        alpha = math.sin(w0) / (2.0 * q)
        a0 = 1.0 + alpha
        b = [alpha / a0, 0.0, -alpha / a0]
        a = [1.0, (-2.0 * math.cos(w0)) / a0, (1.0 - alpha) / a0]
    else:
        raise ValueError(f"Unsupported filter mode '{mode}' (use lowpass, highpass, bandpass)")
    return [round(v, 8) for v in b], [round(v, 8) for v in a]


def compute_freq_response(b: list[float], a: list[float], fs: float, num_points: int = 128) -> dict[str, list[float]]:
    freqs: list[float] = []
    mag_db: list[float] = []
    phase_deg: list[float] = []
    n_pts = max(16, min(512, int(num_points)))
    for i in range(n_pts):
        f = (fs * 0.5) * i / (n_pts - 1)
        w = 2.0 * math.pi * f / fs
        num = sum(bk * cmath.exp(-1j * w * k) for k, bk in enumerate(b))
        den = sum(ak * cmath.exp(-1j * w * k) for k, ak in enumerate(a))
        h = num / den if abs(den) > 1e-15 else 0j
        mag = max(1e-9, abs(h))
        freqs.append(round(f, 3))
        mag_db.append(round(20.0 * math.log10(mag), 3))
        phase_deg.append(round(math.degrees(cmath.phase(h)), 2))
    return {"freqs_hz": freqs, "mag_db": mag_db, "phase_deg": phase_deg}


def apply_filter(b: list[float], a: list[float], signal: list[float]) -> list[float]:
    """Direct Form I causal difference equation filter."""
    y: list[float] = []
    a0 = a[0] if a and abs(a[0]) > 1e-12 else 1.0
    for n in range(len(signal)):
        acc = 0.0
        for k, bk in enumerate(b):
            if n - k >= 0:
                acc += bk * signal[n - k]
        for k in range(1, len(a)):
            if n - k >= 0:
                acc -= a[k] * y[n - k]
        y.append(round(acc / a0, 6))
    return y


def design_filter(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("Payload must be a JSON object")
    ftype = str(payload.get("filter_type") or "fir").strip().lower()
    mode = str(payload.get("mode") or "lowpass").strip().lower()
    fs = float(payload.get("sample_rate_hz") or 1000.0)
    fc = float(payload.get("cutoff_hz") or 150.0)
    fc_hi_raw = payload.get("cutoff_high_hz")
    fc_hi = float(fc_hi_raw) if fc_hi_raw not in (None, "") else None
    num_taps = int(payload.get("num_taps") or 51)
    window = str(payload.get("window") or "hamming").strip().lower()

    if not math.isfinite(fs) or fs <= 0 or fs > 1e8:
        raise ValueError("sample_rate_hz must be positive and <= 1e8")
    nyq = fs * 0.5
    if not math.isfinite(fc) or not (0.0 < fc < nyq):
        raise ValueError(f"cutoff_hz ({fc}) must lie strictly between 0 and Nyquist ({nyq} Hz)")
    if fc_hi is not None and (not math.isfinite(fc_hi) or not (fc < fc_hi < nyq)):
        raise ValueError(f"cutoff_high_hz ({fc_hi}) must lie between cutoff_hz ({fc}) and Nyquist ({nyq} Hz)")

    if ftype == "fir":
        b, a = _design_fir(mode, fs, fc, fc_hi, num_taps, window)
    elif ftype == "iir":
        b, a = _design_iir_biquad(mode, fs, fc, fc_hi)
    else:
        raise ValueError("filter_type must be 'fir' or 'iir'")

    resp = compute_freq_response(b, a, fs, num_points=128)
    filtered: list[float] | None = None
    raw_sig = payload.get("signal")
    if raw_sig is not None:
        if not isinstance(raw_sig, list) or len(raw_sig) > MAX_SIGNAL_LEN:
            raise ValueError(f"signal must be a list of at most {MAX_SIGNAL_LEN} floats")
        sig_f = [float(v) for v in raw_sig]
        filtered = apply_filter(b, a, sig_f)

    return {
        "filter_type": ftype,
        "mode": mode,
        "sample_rate_hz": fs,
        "cutoff_hz": fc,
        "cutoff_high_hz": fc_hi,
        "window": window if ftype == "fir" else "butterworth-bilinear",
        "b": b,
        "a": a,
        "response": resp,
        "filtered_signal": filtered,
    }


def render_workbench_html() -> str:
    demo = design_filter({"filter_type": "fir", "mode": "lowpass", "sample_rate_hz": 1000, "cutoff_hz": 150, "num_taps": 51})
    freqs = demo["response"]["freqs_hz"]
    mags = demo["response"]["mag_db"]
    max_f = max(1.0, max(freqs))
    pts = " ".join(
        f"{(f / max_f) * 500.0:.1f},{max(5.0, min(145.0, 20.0 - m * 1.8)):.1f}"
        for f, m in zip(freqs, mags)
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>PhoneCluster DSP Signal Workbench</title>"
        "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;padding:20px;}"
        "input,select,button{background:#161b22;color:#e6edf3;border:1px solid #30363d;border-radius:6px;padding:6px 10px;margin:4px;}"
        "button{background:#1f6feb;cursor:pointer;}</style></head><body>"
        "<h1>Interactive Offline DSP Filter Workbench (FIR &amp; IIR)</h1>"
        "<div>"
        "<select id='ft'><option value='fir'>FIR (Windowed-Sinc)</option><option value='iir'>IIR (Butterworth Biquad)</option></select>"
        "<select id='md'><option value='lowpass'>Low-Pass</option><option value='highpass'>High-Pass</option><option value='bandpass'>Band-Pass</option></select>"
        "<input id='fs' type='number' value='1000' title='Sample Rate Hz'/>"
        "<input id='fc' type='number' value='150' title='Cutoff Hz'/>"
        "<input id='fch' type='number' placeholder='High Cutoff (BP)'/>"
        "<input id='taps' type='number' value='51' title='FIR Taps'/>"
        "<button onclick='runDesign()'>Design &amp; Plot</button>"
        "</div>"
        "<h2>Magnitude Response (dB)</h2>"
        f"<svg id='bode' viewBox='0 0 520 155' width='520' height='155' style='background:#161b22;border-radius:8px;'>"
        f"<polyline id='bode-line' fill='none' stroke='#58a6ff' stroke-width='2.5' points='{html.escape(pts)}'/></svg>"
        "<pre id='out' style='background:#161b22;padding:12px;border-radius:8px;max-width:680px;overflow:auto;'>"
        f"Demo FIR Low-Pass 150 Hz @ 1000 Hz · {len(demo['b'])} taps</pre>"
        "<script>async function runDesign(){"
        "const body={filter_type:ft.value,mode:md.value,sample_rate_hz:Number(fs.value),cutoff_hz:Number(fc.value),num_taps:Number(taps.value)};"
        "if(fch.value) body.cutoff_high_hz=Number(fch.value);"
        "const r=await fetch('/api/design',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});"
        "const d=await r.json(); if(!r.ok){out.textContent='Error: '+(d.error||r.status);return;}"
        "const f=d.response.freqs_hz, m=d.response.mag_db, mf=Math.max(1,f[f.length-1]);"
        "document.getElementById('bode-line').setAttribute('points',f.map((x,i)=>(x/mf*500).toFixed(1)+','+Math.max(5,Math.min(145,20-m[i]*1.8)).toFixed(1)).join(' '));"
        "out.textContent='b = '+JSON.stringify(d.b.slice(0,12))+(d.b.length>12?' ...':'')+'\\na = '+JSON.stringify(d.a);"
        "}</script></body></html>"
    )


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
            self._send(HTTPStatus.OK, "text/html; charset=utf-8", render_workbench_html().encode("utf-8"))
        else:
            self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path != "/api/design":
            self._send(HTTPStatus.NOT_FOUND, "application/json", b'{"error":"not found"}')
            return
        try:
            clen = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send(HTTPStatus.BAD_REQUEST, "application/json", b'{"error":"invalid Content-Length"}')
            return
        if clen <= 0 or clen > MAX_BODY_BYTES:
            self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "application/json", b'{"error":"payload exceeds 512 KB"}')
            return
        try:
            obj = json.loads(self.rfile.read(clen).decode("utf-8"))
            res = design_filter(obj)
        except (ValueError, json.JSONDecodeError) as exc:
            self._send(HTTPStatus.BAD_REQUEST, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
            return
        self._send(HTTPStatus.OK, "application/json", json.dumps(res).encode("utf-8"))


def main() -> None:
    port = int(os.environ.get("PORT", "8188"))
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"dsp_workbench listening on 0.0.0.0:{port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
