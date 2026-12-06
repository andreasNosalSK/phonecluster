"""Hardware Benchmark & Thermal Soak Suite (`pc bench [--usb-vs-wifi] [--soak 10m]`).

Pure Python 3.9+ stdlib benchmarks with strict MicroSD/flash wear protection:
- CPU benchmark: deterministic SHA-256 + integer throughput score
- Flash I/O benchmark: hard-capped at `1024 KB` in a private `0700` temp dir with guaranteed cleanup
- Transport benchmark: USB vs Wi-Fi control/data latency & throughput comparison
- Thermal soak: tracks `deg_c_per_min` temperature rise rate and aborts safely at `abort_temp_c`
- Atomic `0600` summary persistence with bounded history and Markdown table formatter
"""

from __future__ import annotations

import concurrent.futures
import datetime
import hashlib
import json
import math
import os
import random
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from .auth import safe_json_dumps
from .battery_guard import extract_battery_details
from .config import validate_node_id
from .state_vault import _atomic_write_bytes

MIN_DURATION_SEC = 1.0
MAX_DURATION_SEC = 3600.0
MAX_FLASH_BENCH_KB = 1024
BENCH_SUMMARY_FILENAME = "bench_summary.json"
BENCH_HISTORY_LIMIT = 50

_DURATION_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([smhSMH]?)\s*$")


def parse_duration_sec(spec: str | int | float) -> float:
    """Parse a duration string (`30s`, `10m`, `1h`, or numeric seconds) bounded to `[1, 3600]`."""
    if isinstance(spec, bool):
        raise ValueError("Duration cannot be a boolean")
    if isinstance(spec, (int, float)):
        val = float(spec)
    elif isinstance(spec, str):
        m = _DURATION_RE.fullmatch(spec)
        if not m:
            raise ValueError(f"Invalid duration {spec!r} (expected e.g. '30s', '10m', '1h')")
        num = float(m.group(1))
        unit = m.group(2).lower()
        mult = 1.0 if unit in {"", "s"} else (60.0 if unit == "m" else 3600.0)
        val = num * mult
    else:
        raise ValueError(f"Invalid duration type: {type(spec).__name__}")

    if not math.isfinite(val) or val < MIN_DURATION_SEC or val > MAX_DURATION_SEC:
        raise ValueError(
            f"Duration must be between {int(MIN_DURATION_SEC)}s and {int(MAX_DURATION_SEC)}s (got {spec!r})"
        )
    return round(val, 3)


def _cpu_worker_loop(duration_sec: float, seed: int) -> tuple[int, int]:
    """Deterministic SHA-256 (4 KiB block) + integer mix loop."""
    buf = bytearray(((i * 31 + seed) & 0xFF) for i in range(4096))
    digest = hashlib.sha256(buf).digest()
    acc = seed & 0xFFFFFFFF
    ops = 0
    bytes_hashed = 0
    deadline = time.perf_counter() + duration_sec
    while True:
        h = hashlib.sha256()
        h.update(digest)
        h.update(buf)
        digest = h.digest()
        acc = (acc * 1664525 + 1013904223 + digest[0]) & 0xFFFFFFFF
        ops += 1
        bytes_hashed += len(buf) + len(digest)
        if (ops & 0x0F) == 0 and time.perf_counter() >= deadline:
            break
    # Keep acc observable so work is never dead-code eliminated
    return ops, bytes_hashed + (acc & 1)


def run_cpu_bench(duration_sec: float = 1.0, *, workers: int = 1) -> dict[str, Any]:
    """Run a deterministic pure-stdlib SHA-256 + integer CPU benchmark."""
    if isinstance(duration_sec, bool) or isinstance(workers, bool):
        raise ValueError("duration_sec and workers must be numeric")
    dur = float(duration_sec)
    if not math.isfinite(dur) or dur < 0.05 or dur > 60.0:
        raise ValueError("duration_sec must be between 0.05 and 60.0")
    n_workers = max(1, min(32, int(workers)))

    t0 = time.perf_counter()
    if n_workers == 1:
        total_ops, total_bytes = _cpu_worker_loop(dur, seed=1)
    else:
        total_ops = 0
        total_bytes = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=n_workers) as pool:
            futs = [pool.submit(_cpu_worker_loop, dur, idx + 1) for idx in range(n_workers)]
            for fut in futs:
                ops_i, bytes_i = fut.result()
                total_ops += ops_i
                total_bytes += bytes_i
    elapsed = max(1e-6, time.perf_counter() - t0)
    ops_per_sec = round(total_ops / elapsed, 2)
    mb_per_sec = round((total_bytes / (1024.0 * 1024.0)) / elapsed, 2)
    score = round(ops_per_sec / 100.0, 2)

    return {
        "ok": True,
        "workers": n_workers,
        "cpu_count": os.cpu_count() or 1,
        "duration_sec": round(elapsed, 4),
        "ops": total_ops,
        "ops_per_sec": ops_per_sec,
        "mb_per_sec": mb_per_sec,
        "score": score,
    }


def run_flash_io_bench(
    work_dir: Path | str | None = None,
    total_kb: int = 256,
    block_kb: int = 4,
) -> dict[str, Any]:
    """Run a wear-protected random read/write flash I/O bench (hard-capped at 1024 KB, `0700` temp dir)."""
    if isinstance(total_kb, bool) or isinstance(block_kb, bool):
        raise ValueError("total_kb and block_kb must be integers")
    req_total = int(total_kb)
    req_block = int(block_kb)
    if req_total <= 0 or req_block <= 0:
        raise ValueError("total_kb and block_kb must be positive integers")

    capped = req_total > MAX_FLASH_BENCH_KB
    eff_total_kb = min(MAX_FLASH_BENCH_KB, max(4, req_total))
    eff_block_kb = min(eff_total_kb, max(1, req_block))
    num_blocks = max(1, eff_total_kb // eff_block_kb)
    eff_total_kb = num_blocks * eff_block_kb
    block_bytes = eff_block_kb * 1024
    total_bytes = num_blocks * block_bytes

    parent_dir: str | None = None
    if work_dir is not None:
        p = Path(work_dir).expanduser()
        if p.is_symlink():
            raise ValueError(f"Refusing to benchmark inside symlinked work_dir: {p}")
        p.mkdir(parents=True, exist_ok=True)
        parent_dir = str(p)

    tmp_dir = Path(tempfile.mkdtemp(prefix="pc-bench-io-", dir=parent_dir))
    try:
        try:
            os.chmod(str(tmp_dir), 0o700)
        except OSError:
            pass
        bench_file = tmp_dir / "io_bench.bin"
        rng = random.Random(20261206)
        payload = bytes((i * 73 + 19) & 0xFF for i in range(block_bytes))
        write_order = list(range(num_blocks))
        rng.shuffle(write_order)
        read_order = list(range(num_blocks))
        rng.shuffle(read_order)

        # Write phase
        t0 = time.perf_counter()
        with bench_file.open("wb") as fh:
            for idx in write_order:
                fh.seek(idx * block_bytes)
                fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        write_sec = max(1e-6, time.perf_counter() - t0)

        # Random read phase
        t1 = time.perf_counter()
        bytes_read = 0
        with bench_file.open("rb") as fh:
            for idx in read_order:
                fh.seek(idx * block_bytes)
                chunk = fh.read(block_bytes)
                bytes_read += len(chunk)
        read_sec = max(1e-6, time.perf_counter() - t1)

        write_iops = round(num_blocks / write_sec, 2)
        read_iops = round(num_blocks / read_sec, 2)
        write_mb_s = round((total_bytes / (1024.0 * 1024.0)) / write_sec, 3)
        read_mb_s = round((bytes_read / (1024.0 * 1024.0)) / read_sec, 3)
    finally:
        shutil.rmtree(str(tmp_dir), ignore_errors=True)

    return {
        "ok": True,
        "total_kb": eff_total_kb,
        "requested_total_kb": req_total,
        "max_cap_kb": MAX_FLASH_BENCH_KB,
        "capped": capped,
        "block_kb": eff_block_kb,
        "blocks": num_blocks,
        "write_sec": round(write_sec, 4),
        "read_sec": round(read_sec, 4),
        "write_iops": write_iops,
        "read_iops": read_iops,
        "write_mb_s": write_mb_s,
        "read_mb_s": read_mb_s,
        "temp_dir": str(tmp_dir),
        "temp_dir_cleaned": not tmp_dir.exists(),
    }


def _percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    idx = min(len(ordered) - 1, max(0, int(math.ceil((pct / 100.0) * len(ordered))) - 1))
    return ordered[idx]


def run_transport_bench(
    controller: Any,
    node_id: str,
    *,
    samples: int = 5,
    timeout_sec: float = 3.0,
    probe_fn: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Compare USB vs Wi-Fi control/data latency & throughput safely for `node_id`."""
    clean_id = validate_node_id(node_id)
    n_samples = max(1, min(50, int(samples)))

    lock = getattr(controller, "config_lock", None)
    if lock is not None:
        with lock:
            node = controller.config.get_node(clean_id)
    else:
        node = controller.config.get_node(clean_id)

    transport = getattr(controller, "transport", None)
    default_probe = getattr(transport, "_default_probe_plane", None) if transport is not None else None

    planes_report: dict[str, dict[str, Any]] = {}
    for plane in ("usb", "wifi"):
        host = ""
        port = 0
        if callable(getattr(node, "plane_endpoint", None)):
            host, port = node.plane_endpoint(plane)
        elif plane == "usb":
            host = str(getattr(node, "usb_host", "") or "")
            port = int(getattr(node, "usb_worker_port", 0) or getattr(node, "worker_port", 8765))
        else:
            host = str(getattr(node, "wifi_host", "") or getattr(node, "host", "") or "")
            port = int(getattr(node, "wifi_worker_port", 0) or getattr(node, "worker_port", 8765))

        if not host or port <= 0:
            planes_report[plane] = {"configured": False, "available": False, "samples": 0}
            continue

        latencies: list[float] = []
        throughputs: list[float] = []
        errors: list[str] = []

        for _ in range(n_samples):
            try:
                if probe_fn is not None:
                    res = probe_fn(node, plane, host, port)
                elif callable(default_probe):
                    res = default_probe(node, plane, host, port, float(timeout_sec))
                else:
                    res = (False, 0.0, "no transport probe available")
            except Exception as exc:
                res = (False, 0.0, str(exc))

            if isinstance(res, dict):
                ok = bool(res.get("ok", False))
                lat_ms = float(res.get("latency_ms") or 0.0)
                tp = res.get("throughput_mbps")
                err = str(res.get("error") or "")
                if ok:
                    latencies.append(max(0.0, lat_ms))
                    if tp is not None and not isinstance(tp, bool):
                        tp_f = float(tp)
                        if math.isfinite(tp_f) and tp_f >= 0.0:
                            throughputs.append(tp_f)
                else:
                    errors.append(err or "probe failed")
            elif isinstance(res, (tuple, list)) and len(res) >= 2:
                ok = bool(res[0])
                lat_ms = float(res[1] or 0.0)
                err = str(res[2]) if len(res) >= 3 else ""
                if ok:
                    latencies.append(max(0.0, lat_ms))
                else:
                    errors.append(err or "probe failed")
            else:
                errors.append("invalid probe response")

        ok_count = len(latencies)
        fail_count = n_samples - ok_count
        planes_report[plane] = {
            "configured": True,
            "available": ok_count > 0,
            "host": host,
            "port": port,
            "samples": n_samples,
            "ok_count": ok_count,
            "fail_count": fail_count,
            "loss_pct": round((fail_count / float(n_samples)) * 100.0, 1),
            "min_ms": round(min(latencies), 2) if latencies else None,
            "avg_ms": round(sum(latencies) / float(ok_count), 2) if latencies else None,
            "p95_ms": round(_percentile(latencies, 95.0), 2) if latencies else None,
            "max_ms": round(max(latencies), 2) if latencies else None,
            "avg_throughput_mbps": (
                round(sum(throughputs) / float(len(throughputs)), 2) if throughputs else None
            ),
            "last_error": errors[-1] if errors else "",
        }

    usb_avg = planes_report["usb"].get("avg_ms")
    wifi_avg = planes_report["wifi"].get("avg_ms")
    faster_plane = "unavailable"
    latency_delta_ms: float | None = None
    speedup: float | None = None
    if usb_avg is not None and wifi_avg is not None:
        latency_delta_ms = round(wifi_avg - usb_avg, 2)
        if usb_avg < wifi_avg:
            faster_plane = "usb"
        elif wifi_avg < usb_avg:
            faster_plane = "wifi"
        else:
            faster_plane = "tie"
        if usb_avg > 0:
            speedup = round(wifi_avg / usb_avg, 2)
    elif usb_avg is not None:
        faster_plane = "usb"
    elif wifi_avg is not None:
        faster_plane = "wifi"

    return {
        "ok": any(p.get("available") for p in planes_report.values()),
        "node_id": clean_id,
        "planes": planes_report,
        "comparison": {
            "faster_plane": faster_plane,
            "latency_delta_ms": latency_delta_ms,
            "usb_speedup_vs_wifi": speedup,
        },
    }


def run_thermal_soak(
    controller: Any,
    node_id: str,
    *,
    duration_sec: float = 60.0,
    sample_interval_sec: float = 5.0,
    abort_temp_c: float = 45.0,
    health_fn: Callable[[str], dict[str, Any] | None] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    clock_fn: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Monitor node temperature over a soak window, computing `deg_c_per_min` with safe thermal abort."""
    clean_id = validate_node_id(node_id)
    dur = parse_duration_sec(duration_sec)
    if isinstance(sample_interval_sec, bool) or isinstance(abort_temp_c, bool):
        raise ValueError("sample_interval_sec and abort_temp_c must be numeric")
    interval = float(sample_interval_sec)
    if not math.isfinite(interval) or interval <= 0.0:
        raise ValueError("sample_interval_sec must be > 0")
    ceiling = float(abort_temp_c)
    if not math.isfinite(ceiling) or not (25.0 <= ceiling <= 85.0):
        raise ValueError("abort_temp_c must be between 25.0 and 85.0 C")

    use_virtual_clock = sleep_fn is not None and clock_fn is None
    virtual_now = 0.0

    def _now() -> float:
        if clock_fn is not None:
            return float(clock_fn())
        if use_virtual_clock:
            return virtual_now
        return time.monotonic()

    def _sleep(sec: float) -> None:
        nonlocal virtual_now
        if sleep_fn is not None:
            sleep_fn(sec)
            if use_virtual_clock:
                virtual_now += sec
        else:
            time.sleep(sec)

    def _read_health() -> dict[str, Any] | None:
        if health_fn is not None:
            return health_fn(clean_id)
        lock = getattr(controller, "config_lock", None)
        if lock is not None:
            with lock:
                node = controller.config.get_node(clean_id)
        else:
            node = controller.config.get_node(clean_id)
        snap = controller.check_node_health(node)
        return snap.health if getattr(snap, "online", False) else None

    start_t = _now()
    samples: list[dict[str, Any]] = []
    aborted = False
    abort_reason = ""

    while True:
        elapsed = max(0.0, _now() - start_t)
        health = _read_health()
        det = extract_battery_details(health)
        temp_c = det.get("temp_c")
        samples.append({"elapsed_sec": round(elapsed, 2), "temp_c": temp_c})

        if temp_c is not None and temp_c >= ceiling:
            aborted = True
            abort_reason = f"Thermal ceiling reached on {clean_id}: {temp_c:.1f}C >= {ceiling:.1f}C"
            break

        remaining = dur - elapsed
        if remaining <= 1e-6:
            break
        step = min(interval, remaining)
        _sleep(step)

    valid_pts = [(float(s["elapsed_sec"]), float(s["temp_c"])) for s in samples if s["temp_c"] is not None]
    start_temp = valid_pts[0][1] if valid_pts else None
    end_temp = valid_pts[-1][1] if valid_pts else None
    peak_temp = max(t for _, t in valid_pts) if valid_pts else None
    peak_rise = round(peak_temp - start_temp, 2) if (peak_temp is not None and start_temp is not None) else None

    deg_c_per_min: float | None = None
    if len(valid_pts) >= 2:
        t0, temp0 = valid_pts[0]
        t1, temp1 = valid_pts[-1]
        dt_min = (t1 - t0) / 60.0
        if dt_min > 0.0:
            deg_c_per_min = round((temp1 - temp0) / dt_min, 3)

    final_elapsed = round(max(0.0, _now() - start_t), 2)
    return {
        "ok": not aborted and bool(valid_pts),
        "node_id": clean_id,
        "aborted": aborted,
        "abort_reason": abort_reason,
        "abort_temp_c": round(ceiling, 1),
        "duration_sec": dur,
        "elapsed_sec": final_elapsed,
        "start_temp_c": start_temp,
        "end_temp_c": end_temp,
        "peak_temp_c": peak_temp,
        "peak_rise_c": peak_rise,
        "deg_c_per_min": deg_c_per_min,
        "sample_count": len(samples),
        "samples": samples,
    }


def save_bench_summary(state_dir: Path | str, summary: dict[str, Any]) -> Path:
    """Persist benchmark summary atomically (`0600`) with bounded history in `state_dir`."""
    base = Path(state_dir).expanduser()
    if base.is_symlink():
        raise ValueError(f"Refusing to write benchmark summary into symlinked directory: {base}")
    base.mkdir(parents=True, exist_ok=True)
    dest = base / BENCH_SUMMARY_FILENAME
    if dest.is_symlink():
        raise ValueError(f"Refusing to overwrite symlinked benchmark summary: {dest}")

    existing = load_bench_summary(base)
    history: list[dict[str, Any]] = []
    if isinstance(existing, dict) and isinstance(existing.get("history"), list):
        history = [item for item in existing["history"] if isinstance(item, dict)]

    entry = dict(summary)
    entry.setdefault(
        "recorded_at",
        datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    history.append(entry)
    history = history[-BENCH_HISTORY_LIMIT:]

    payload = {
        "schema_version": 1,
        "latest": entry,
        "history": history,
    }
    _atomic_write_bytes(dest, (safe_json_dumps(payload) + "\n").encode("utf-8"), mode=0o600)
    return dest


def load_bench_summary(state_dir: Path | str) -> dict[str, Any] | None:
    """Load persisted benchmark summary from `state_dir`, or return `None` if absent/invalid."""
    base = Path(state_dir).expanduser()
    src = base / BENCH_SUMMARY_FILENAME
    if not src.exists() or src.is_symlink() or not src.is_file():
        return None
    try:
        data = json.loads(src.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None


def format_bench_markdown(summary: dict[str, Any]) -> str:
    """Render benchmark results as a clean Markdown report for README / placement documentation."""
    lines: list[str] = ["## PhoneCluster Hardware Benchmark Summary", ""]
    node_id = summary.get("node_id")
    if node_id:
        lines.append(f"- **Node:** `{node_id}`")
    if summary.get("recorded_at"):
        lines.append(f"- **Recorded:** `{summary['recorded_at']}`")
    if node_id or summary.get("recorded_at"):
        lines.append("")

    cpu = summary.get("cpu")
    if isinstance(cpu, dict):
        lines.extend(
            [
                "### CPU Benchmark",
                "| Workers | Ops/sec | Throughput (MB/s) | Score |",
                "| ---: | ---: | ---: | ---: |",
                f"| {cpu.get('workers', 1)} | {cpu.get('ops_per_sec', 0)} | {cpu.get('mb_per_sec', 0)} | **{cpu.get('score', 0)}** |",
                "",
            ]
        )

    io_res = summary.get("flash_io")
    if isinstance(io_res, dict):
        lines.extend(
            [
                "### Flash I/O Benchmark",
                "| Size (KB) | Block (KB) | Write IOPS | Write MB/s | Read IOPS | Read MB/s |",
                "| ---: | ---: | ---: | ---: | ---: | ---: |",
                (
                    f"| {io_res.get('total_kb', 0)} | {io_res.get('block_kb', 0)} | "
                    f"{io_res.get('write_iops', 0)} | {io_res.get('write_mb_s', 0)} | "
                    f"{io_res.get('read_iops', 0)} | {io_res.get('read_mb_s', 0)} |"
                ),
                "",
            ]
        )

    transport = summary.get("transport")
    if isinstance(transport, dict) and isinstance(transport.get("planes"), dict):
        lines.extend(
            [
                "### USB vs Wi-Fi Transport",
                "| Plane | Host | Avg (ms) | P95 (ms) | Loss (%) | Throughput (Mbps) |",
                "| :--- | :--- | ---: | ---: | ---: | ---: |",
            ]
        )
        for plane_name in ("usb", "wifi"):
            p = transport["planes"].get(plane_name) or {}
            if not p.get("configured"):
                lines.append(f"| `{plane_name}` | *(not configured)* | - | - | - | - |")
            else:
                tp_s = str(p["avg_throughput_mbps"]) if p.get("avg_throughput_mbps") is not None else "-"
                lines.append(
                    f"| `{plane_name}` | `{p.get('host', '-')}` | {p.get('avg_ms', '-')} | "
                    f"{p.get('p95_ms', '-')} | {p.get('loss_pct', '-')} | {tp_s} |"
                )
        comp = transport.get("comparison") or {}
        if comp.get("faster_plane"):
            lines.append("")
            lines.append(f"- **Faster plane:** `{comp['faster_plane']}`")
        lines.append("")

    soak = summary.get("thermal_soak")
    if isinstance(soak, dict):
        lines.extend(
            [
                "### Thermal Soak",
                "| Duration (s) | Start (C) | Peak (C) | Rise Rate (C/min) | Aborted |",
                "| ---: | ---: | ---: | ---: | :--- |",
                (
                    f"| {soak.get('elapsed_sec', 0)} | {soak.get('start_temp_c', '-')} | "
                    f"{soak.get('peak_temp_c', '-')} | {soak.get('deg_c_per_min', '-')} | "
                    f"{'YES' if soak.get('aborted') else 'no'} |"
                ),
                "",
            ]
        )

    return "\n".join(lines).rstrip() + "\n"
