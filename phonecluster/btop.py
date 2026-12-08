"""btop-style curses dashboard for `pc top`.

Layout (wide terminals): a CPU box with a history graph and one bar per core, then memory/swap/disk,
network, temperature/battery, a phone list, and a process / service / job list. Narrower terminals get
a compact stacked view; tiny ones a one-line summary. Phones that do not report per-core CPU (Android
often blocks /proc/stat) show total CPU only.

Rendering is split from curses: `render_screen()` draws into a `Canvas` (text + style per cell) so it
can be tested without a terminal; `run_btop()` paints the canvas with curses and handles keys. Cluster
data is polled in a background thread so the UI never freezes on a slow phone. Stdlib only.
"""

from __future__ import annotations

import collections
import math
import os
import subprocess
import threading
import time
import unicodedata
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from .tui import _TUI_SORT_MODES, _clean_term_text, _format_uptime, _safe_int, _safe_num, _sort_nodes_for_tui

CLUSTER_KEY = "__cluster__"
GRAPH_CHARS = " ▁▂▃▄▅▆▇█"
METER_CHAR = "■"
PANELS = ("procs", "services", "jobs")
PANEL_TITLES = {"procs": "processes", "services": "services", "jobs": "jobs"}
MIN_W, MIN_H = 36, 10
HISTORY_LEN = 300

# ---------------------------------------------------------------------------
# Canvas
# ---------------------------------------------------------------------------


def _cell_text(text: str) -> str:
    """One printable, single-width character per cell (wide/combining/control chars become '?')."""
    out = []
    for ch in _clean_term_text(text, 4000):
        if unicodedata.combining(ch):
            continue
        if unicodedata.east_asian_width(ch) in {"W", "F"} or not ch.isprintable():
            out.append("?")
        else:
            out.append(ch)
    return "".join(out)


class Canvas:
    """A width x height grid of (char, style) cells."""

    def __init__(self, width: int, height: int) -> None:
        self.w = max(1, int(width))
        self.h = max(1, int(height))
        self._chars = [[" "] * self.w for _ in range(self.h)]
        self._styles = [["default"] * self.w for _ in range(self.h)]

    def put(self, y: int, x: int, text: str, style: str = "default", max_w: int | None = None) -> int:
        """Write `text` at (y, x), clipped to the canvas (and `max_w`). Returns the next x."""
        if y < 0 or y >= self.h:
            return x
        clean = _cell_text(text)
        if max_w is not None:
            clean = clean[: max(0, max_w)]
        for ch in clean:
            if 0 <= x < self.w:
                self._chars[y][x] = ch
                self._styles[y][x] = style
            x += 1
        return x

    def fill(self, y: int, x: int, w: int, ch: str = " ", style: str = "default") -> None:
        self.put(y, x, ch * max(0, w), style)

    def box(self, y: int, x: int, h: int, w: int, title: str = "", style: str = "border", subtitle: str = "") -> None:
        if h < 2 or w < 4:
            return
        self.put(y, x, "╭" + "─" * (w - 2) + "╮", style)
        for row in range(y + 1, y + h - 1):
            self.put(row, x, "│", style)
            self.put(row, x + w - 1, "│", style)
        self.put(y + h - 1, x, "╰" + "─" * (w - 2) + "╯", style)
        if title:
            self.put(y, x + 2, f" {title} ", "title", max_w=w - 4)
        if subtitle:
            sub = f" {subtitle} "
            room = w - 4 - (len(title) + 3 if title else 0)
            if room > 6:
                sub = sub[:room]
                self.put(y, x + w - 2 - len(sub), sub, "dim")

    def text(self) -> str:
        """Plain text (no colors). Empty meter cells become '·' so bars stay readable."""
        return "\n".join(
            "".join("·" if s == "meter_empty" else c for c, s in zip(row_c, row_s)).rstrip()
            for row_c, row_s in zip(self._chars, self._styles)
        )

    def style_at(self, y: int, x: int) -> str:
        return self._styles[y][x]

    def runs(self, y: int) -> Iterable[tuple[int, str, str]]:
        """Yield (x, text, style) runs of equal style for row y."""
        row_c, row_s = self._chars[y], self._styles[y]
        start = 0
        for x in range(1, self.w + 1):
            if x == self.w or row_s[x] != row_s[start]:
                yield start, "".join(row_c[start:x]), row_s[start]
                start = x


# ---------------------------------------------------------------------------
# Metrics model
# ---------------------------------------------------------------------------


def _pct(used: float, total: float) -> float | None:
    return max(0.0, min(100.0, used / total * 100.0)) if total > 0 else None


def _level_style(pct: float, warn_at: float = 60.0, bad_at: float = 85.0) -> str:
    if pct >= bad_at:
        return "bad"
    if pct >= warn_at:
        return "warn"
    return "ok"


class NodeHistory:
    """Ring buffers of one phone's (or the cluster's) metrics."""

    def __init__(self, maxlen: int = HISTORY_LEN) -> None:
        self.maxlen = maxlen
        self.cpu: collections.deque[float] = collections.deque(maxlen=maxlen)
        self.mem: collections.deque[float] = collections.deque(maxlen=maxlen)
        self.swap: collections.deque[float] = collections.deque(maxlen=maxlen)
        self.rx: collections.deque[float] = collections.deque(maxlen=maxlen)
        self.tx: collections.deque[float] = collections.deque(maxlen=maxlen)
        self.temp: collections.deque[float] = collections.deque(maxlen=maxlen)
        self.battery: collections.deque[float] = collections.deque(maxlen=maxlen)
        self.cores: list[collections.deque[float]] = []

    def add_cores(self, per_core: list[float]) -> None:
        if len(self.cores) != len(per_core):
            self.cores = [collections.deque(maxlen=self.maxlen) for _ in per_core]
        for buf, val in zip(self.cores, per_core):
            buf.append(val)


def node_metrics(node: dict[str, Any]) -> dict[str, Any]:
    """Normalize one node entry from `cluster_summary()` into plain numbers (None = not reported)."""
    h = node.get("health") if isinstance(node.get("health"), dict) else {}
    online = bool(node.get("online"))
    cores_raw = h.get("per_core_pct")
    per_core = (
        [max(0.0, min(100.0, _safe_num(v, 0.0))) for v in cores_raw[:256]]
        if isinstance(cores_raw, list)
        else []
    )
    cpu = h.get("cpu_pct")
    cpu_val = max(0.0, min(100.0, _safe_num(cpu, 0.0))) if cpu is not None else None
    mem_tot = max(0, _safe_int(h.get("mem_total_mb"), 0))
    mem_avail = max(0, _safe_int(h.get("mem_available_mb"), 0))
    swap_tot = max(0, _safe_int(h.get("swap_total_mb"), 0))
    swap_used = max(0, _safe_int(h.get("swap_used_mb"), 0))
    disk_tot = max(0.0, _safe_num(h.get("disk_total_gb"), 0.0))
    disk_free = max(0.0, _safe_num(h.get("disk_free_gb"), 0.0))
    temp = h.get("temp_c")
    temp_val = _safe_num(temp, -999.0) if temp is not None else None
    if temp_val is not None and not (-40.0 <= temp_val <= 150.0):
        temp_val = None
    bat = h.get("battery_pct")
    bat_val = _safe_int(bat, -1) if bat is not None else -1
    rx = h.get("net_rx_kbps")
    tx = h.get("net_tx_kbps")
    return {
        "online": online,
        "cpu": cpu_val if online else None,
        "per_core": per_core if online else [],
        "cores": max(0, _safe_int(h.get("cpu_cores"), 0)),
        "load": tuple(_safe_num(h.get(k), 0.0) for k in ("load_1m", "load_5m", "load_15m")),
        "mem_total_mb": mem_tot,
        "mem_used_mb": max(0, mem_tot - mem_avail),
        "mem_pct": _pct(mem_tot - mem_avail, mem_tot) if online else None,
        "swap_total_mb": swap_tot,
        "swap_used_mb": min(swap_used, swap_tot),
        "swap_pct": _pct(swap_used, swap_tot) if online else None,
        "disk_total_gb": disk_tot,
        "disk_used_gb": max(0.0, disk_tot - disk_free),
        "disk_pct": _pct(disk_tot - disk_free, disk_tot) if online else None,
        "rx_kbps": max(0.0, _safe_num(rx, 0.0)) if (online and rx is not None) else None,
        "tx_kbps": max(0.0, _safe_num(tx, 0.0)) if (online and tx is not None) else None,
        "temp_c": temp_val if online else None,
        "battery_pct": bat_val if (online and 0 <= bat_val <= 100) else None,
        "battery_status": _clean_term_text(h.get("battery_status") or "", 16),
        "battery_health": _clean_term_text(h.get("battery_health") or "", 16),
        "uptime_sec": _safe_int(h.get("uptime_sec"), -1) if h.get("uptime_sec") is not None else None,
        "active_jobs": max(0, _safe_int(h.get("active_jobs"), 0)),
        "max_concurrency": max(1, _safe_int(h.get("max_concurrency", node.get("max_concurrency", 2)), 2)),
        "ready": bool(node.get("ready_for_jobs")),
        "reasons": [_clean_term_text(r, 40) for r in (h.get("not_ready_reasons") or []) if isinstance(r, str)],
        "top_processes": [p for p in (h.get("top_processes") or []) if isinstance(p, dict)],
        "managed_services": [s for s in (h.get("managed_services") or []) if isinstance(s, dict)],
        "os": _clean_term_text(h.get("os_env") or "", 16),
        "arch": _clean_term_text(h.get("arch") or "", 12),
    }


def cluster_metrics(nodes: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate of every online phone, in the same shape as `node_metrics()`."""
    ms = [node_metrics(n) for n in nodes]
    online = [m for m in ms if m["online"]]
    cpus = [m["cpu"] for m in online if m["cpu"] is not None]
    weights = [max(1, m["cores"]) for m in online if m["cpu"] is not None]
    mem_tot = sum(m["mem_total_mb"] for m in online)
    mem_used = sum(m["mem_used_mb"] for m in online)
    swap_tot = sum(m["swap_total_mb"] for m in online)
    swap_used = sum(m["swap_used_mb"] for m in online)
    disk_tot = sum(m["disk_total_gb"] for m in online)
    disk_used = sum(m["disk_used_gb"] for m in online)
    rx = [m["rx_kbps"] for m in online if m["rx_kbps"] is not None]
    tx = [m["tx_kbps"] for m in online if m["tx_kbps"] is not None]
    temps = [m["temp_c"] for m in online if m["temp_c"] is not None]
    bats = [m["battery_pct"] for m in online if m["battery_pct"] is not None]
    return {
        "online": bool(online),
        "cpu": (sum(c * w for c, w in zip(cpus, weights)) / sum(weights)) if cpus else None,
        "per_core": [],
        "cores": sum(m["cores"] for m in online),
        "load": (0.0, 0.0, 0.0),
        "mem_total_mb": mem_tot,
        "mem_used_mb": mem_used,
        "mem_pct": _pct(mem_used, mem_tot),
        "swap_total_mb": swap_tot,
        "swap_used_mb": swap_used,
        "swap_pct": _pct(swap_used, swap_tot),
        "disk_total_gb": disk_tot,
        "disk_used_gb": disk_used,
        "disk_pct": _pct(disk_used, disk_tot),
        "rx_kbps": sum(rx) if rx else None,
        "tx_kbps": sum(tx) if tx else None,
        "temp_c": max(temps) if temps else None,
        "battery_pct": min(bats) if bats else None,
        "battery_status": "lowest" if bats else "",
        "battery_health": "",
        "uptime_sec": None,
        "active_jobs": sum(m["active_jobs"] for m in online),
        "max_concurrency": sum(m["max_concurrency"] for m in online) or 1,
        "ready": any(m["ready"] for m in online),
        "reasons": [],
        "top_processes": [],
        "managed_services": [],
        "os": "",
        "arch": "",
        "online_count": len(online),
        "total_count": len(ms),
    }


class TopModel:
    """Latest cluster data plus per-phone history, updated from the poller thread."""

    def __init__(self, maxlen: int = HISTORY_LEN) -> None:
        self.maxlen = maxlen
        self.lock = threading.Lock()
        self.summary: dict[str, Any] = {}
        self.jobs: list[dict[str, Any]] = []
        self.history: dict[str, NodeHistory] = {}
        self.updated_at: float = 0.0
        self.error: str = ""

    def ingest(self, summary: dict[str, Any], jobs: list[dict[str, Any]] | None = None) -> None:
        nodes = [n for n in (summary.get("nodes") or []) if isinstance(n, dict)]
        with self.lock:
            self.summary = summary
            self.jobs = [j for j in (jobs or []) if isinstance(j, dict)]
            self.updated_at = time.time()
            self.error = ""
            seen = {CLUSTER_KEY}
            for key, metrics in [(CLUSTER_KEY, cluster_metrics(nodes))] + [
                (str(n.get("id") or "?"), node_metrics(n)) for n in nodes
            ]:
                seen.add(key)
                hist = self.history.setdefault(key, NodeHistory(self.maxlen))
                if not metrics["online"]:
                    continue
                hist.cpu.append(metrics["cpu"] if metrics["cpu"] is not None else 0.0)
                hist.mem.append(metrics["mem_pct"] or 0.0)
                hist.swap.append(metrics["swap_pct"] or 0.0)
                hist.rx.append(metrics["rx_kbps"] or 0.0)
                hist.tx.append(metrics["tx_kbps"] or 0.0)
                if metrics["temp_c"] is not None:
                    hist.temp.append(metrics["temp_c"])
                if metrics["battery_pct"] is not None:
                    hist.battery.append(float(metrics["battery_pct"]))
                if metrics["per_core"]:
                    hist.add_cores(metrics["per_core"])
            for stale in [k for k in self.history if k not in seen]:
                self.history.pop(stale, None)

    def record_error(self, message: str) -> None:
        with self.lock:
            self.error = _clean_term_text(message, 200)


@dataclass
class UIState:
    selected: int = 0  # 0 = whole cluster, 1.. = phones in list order
    panel: str = "procs"
    sort_by: str = "config"
    pool: str = "all"
    paused: bool = False
    interval: float = 2.0
    show_help: bool = False
    banner: list[str] = field(default_factory=list)
    prompt: str = ""
    prompt_text: str = ""


def visible_nodes(summary: dict[str, Any], ui: UIState) -> list[dict[str, Any]]:
    nodes = [n for n in (summary.get("nodes") or []) if isinstance(n, dict)]
    if ui.pool != "all":
        nodes = [n for n in nodes if str(n.get("pool", "")) == ui.pool]
    return _sort_nodes_for_tui(nodes, sort_by=ui.sort_by)


# ---------------------------------------------------------------------------
# Drawing helpers
# ---------------------------------------------------------------------------


def fmt_mb(mb: float) -> str:
    return f"{mb / 1024:.1f}G" if mb >= 1024 else f"{int(mb)}M"


def fmt_rate(kbps: float | None) -> str:
    if kbps is None:
        return "n/a"
    if kbps >= 1024:
        return f"{kbps / 1024:.1f} MB/s"
    return f"{kbps:.1f} KB/s"


def draw_meter(cv: Canvas, y: int, x: int, width: int, pct: float | None) -> None:
    """btop-style meter: colored squares up to pct, dim squares after (gradient green -> red)."""
    if width <= 0:
        return
    if pct is None:
        cv.put(y, x, "·" * width, "dim")
        return
    filled = int(round(max(0.0, min(100.0, pct)) / 100.0 * width))
    for i in range(width):
        if i < filled:
            style = _level_style((i + 1) / width * 100.0)
            cv.put(y, x + i, METER_CHAR, style)
        else:
            cv.put(y, x + i, METER_CHAR, "meter_empty")


def draw_graph(
    cv: Canvas, y: int, x: int, height: int, width: int, values: Iterable[float], max_val: float = 100.0,
    styles: tuple[str, str, str] = ("ok", "warn", "bad"),
) -> None:
    """Multi-row block graph, newest sample on the right. Row color by height (low/mid/high)."""
    if height <= 0 or width <= 0:
        return
    vals = list(values)[-width:]
    top = max(max_val, 1e-9)
    offset = width - len(vals)
    for col, v in enumerate(vals):
        units = max(0.0, min(1.0, _safe_num(v, 0.0) / top)) * height * 8
        for row in range(height):  # row 0 = bottom
            cell_units = max(0.0, min(8.0, units - row * 8))
            idx = int(round(cell_units))
            if idx <= 0:
                continue
            frac = (row + 1) / height
            style = styles[0] if frac <= 0.5 else (styles[1] if frac <= 0.8 else styles[2])
            cv.put(y + height - 1 - row, x + offset + col, GRAPH_CHARS[idx], style)
    if not vals:
        cv.put(y + height - 1, x, "·" * width, "dim")


def sparkline(values: Iterable[float], width: int, max_val: float = 100.0) -> str:
    vals = list(values)[-width:] if width > 0 else []
    top = max(max_val, 1e-9)
    chars = [GRAPH_CHARS[max(1, int(round(max(0.0, min(1.0, _safe_num(v, 0.0) / top)) * 8)))] for v in vals]
    return ("·" * (width - len(chars))) + "".join(chars)


def _label_value(cv: Canvas, y: int, x: int, w: int, label: str, value: str, style: str = "default") -> None:
    cv.put(y, x, label, "dim", max_w=w)
    cv.put(y, x + max(0, w - len(value)), value, style, max_w=w)


def _status_dot(node: dict[str, Any]) -> tuple[str, str]:
    if not node.get("online"):
        return "✕", "bad"
    if node.get("quarantined"):
        return "✕", "bad"
    if node.get("ready_for_jobs"):
        return "●", "ok"
    return "●", "warn"


# ---------------------------------------------------------------------------
# Panels
# ---------------------------------------------------------------------------


def _entry_title(entry: dict[str, Any] | None, m: dict[str, Any]) -> str:
    if entry is None:
        return f"cluster · {m.get('online_count', 0)}/{m.get('total_count', 0)} online · {m['cores']} cores"
    nid = _clean_term_text(entry.get("id", "?"), 24)
    parts = [nid]
    if m["cores"]:
        parts.append(f"{m['cores']} cores")
    if m["arch"]:
        parts.append(m["arch"])
    if any(m["load"]):
        parts.append("load " + " ".join(f"{v:.2f}" for v in m["load"]))
    return " · ".join(parts)


def draw_cpu_box(
    cv: Canvas, y: int, x: int, h: int, w: int, entry: dict[str, Any] | None, m: dict[str, Any],
    hist: NodeHistory | None, nodes: list[dict[str, Any]],
) -> None:
    cv.box(y, x, h, w, "cpu", subtitle=_entry_title(entry, m))
    iy, ix, ih, iw = y + 1, x + 2, h - 2, w - 4
    if ih <= 0 or iw <= 0:
        return
    if entry is None:
        rows = [
            (_clean_term_text(n.get("id", "?"), 14), node_metrics(n)["cpu"], node_metrics(n)["online"])
            for n in nodes
        ]
    else:
        rows = [(f"C{i}", v, True) for i, v in enumerate(m["per_core"])]
    label_w = max([len(r[0]) for r in rows] + [3])
    cell_w = label_w + 1 + 10 + 5  # "C0 ■■■■■■■■■■ 45%"
    want_cols = 1 if not rows else max(1, math.ceil(len(rows) / max(1, ih - 1)))
    right_w = min(iw - 10, max(want_cols * (cell_w + 1), 0 if rows else 44)) if iw >= 50 else iw
    graph_w = iw - right_w - 2
    total = m["cpu"]
    if graph_w >= 10:
        draw_graph(cv, iy, ix, ih, graph_w, hist.cpu if hist else [], 100.0)
        rx = ix + graph_w + 2
    else:
        rx = ix
        right_w = iw
    # Total line
    total_txt = f"{total:5.1f}%" if total is not None else "  n/a"
    cv.put(iy, rx, "CPU".ljust(label_w + 1), "bold")
    meter_w = max(4, min(30, right_w - label_w - 8)) if want_cols == 1 else max(4, right_w - label_w - 8)
    draw_meter(cv, iy, rx + label_w + 1, meter_w, total)
    cv.put(iy, rx + label_w + 2 + meter_w, total_txt, _level_style(total or 0.0))
    if not rows:
        msg = (
            "per-core usage not reported by this phone"
            if entry is not None and m["online"]
            else ("offline" if entry is not None else "no phones online")
        )
        cv.put(iy + 1, rx, msg, "dim", max_w=right_w)
        return
    lines_avail = ih - 1
    cols = max(1, math.ceil(len(rows) / max(1, lines_avail)))
    col_w = max(label_w + 10, right_w // cols)
    bar_w = max(3, min(20, col_w - label_w - 7))
    for i, (label, val, online) in enumerate(rows):
        col, row = divmod(i, max(1, lines_avail))
        if col >= cols or row >= lines_avail:
            break
        cx = rx + col * col_w
        cy = iy + 1 + row
        if cx + label_w + 6 > rx + right_w:
            continue
        cv.put(cy, cx, label.ljust(label_w), "dim")
        if not online or val is None:
            cv.put(cy, cx + label_w + 1, "offline" if not online else "n/a", "dim", max_w=bar_w + 5)
            continue
        draw_meter(cv, cy, cx + label_w + 1, bar_w, val)
        cv.put(cy, cx + label_w + 2 + bar_w, f"{val:3.0f}%", _level_style(val), max_w=4)


def draw_mem_box(cv: Canvas, y: int, x: int, h: int, w: int, m: dict[str, Any], hist: NodeHistory | None) -> None:
    cv.box(y, x, h, w, "mem")
    iy, ix, iw = y + 1, x + 2, w - 4
    rows = [
        ("RAM", m["mem_pct"], f"{fmt_mb(m['mem_used_mb'])}/{fmt_mb(m['mem_total_mb'])}", hist.mem if hist else []),
        ("Swap", m["swap_pct"], f"{fmt_mb(m['swap_used_mb'])}/{fmt_mb(m['swap_total_mb'])}" if m["swap_total_mb"] else "none", hist.swap if hist else []),
        ("Disk", m["disk_pct"], f"{m['disk_used_gb']:.0f}/{m['disk_total_gb']:.0f}G" if m["disk_total_gb"] else "n/a", []),
    ]
    line = 0
    for label, pct, detail, series in rows:
        if line >= h - 2:
            break
        pct_txt = f"{pct:3.0f}%" if pct is not None else " n/a"
        head = f"{label:<5}"
        meter_w = max(3, min(24, iw - len(head) - len(detail) - 8))
        cv.put(iy + line, ix, head, "dim")
        draw_meter(cv, iy + line, ix + len(head), meter_w, pct if (label != "Swap" or m["swap_total_mb"]) else None)
        cv.put(iy + line, ix + len(head) + meter_w + 1, pct_txt, _level_style(pct or 0.0))
        cv.put(iy + line, ix + iw - len(detail), detail, "default")
        line += 1
        if series and line < h - 2 and h - 2 >= 6:
            cv.put(iy + line, ix + len(head), sparkline(series, iw - len(head), 100.0), "cyan")
            line += 1


def draw_net_box(cv: Canvas, y: int, x: int, h: int, w: int, m: dict[str, Any], hist: NodeHistory | None) -> None:
    cv.box(y, x, h, w, "net")
    iy, ix, ih, iw = y + 1, x + 2, h - 2, w - 4
    if ih <= 0:
        return
    rx_s = list(hist.rx) if hist else []
    tx_s = list(hist.tx) if hist else []
    peak = max(rx_s + tx_s + [1.0])
    if m["rx_kbps"] is None and m["tx_kbps"] is None:
        cv.put(iy, ix, "network rate not reported", "dim", max_w=iw)
        return
    if ih >= 4:
        gh = (ih - 2) // 2
        _label_value(cv, iy, ix, iw, "↓ download", fmt_rate(m["rx_kbps"]), "cyan")
        draw_graph(cv, iy + 1, ix, gh, iw, rx_s, peak, styles=("cyan", "cyan", "cyan"))
        _label_value(cv, iy + 1 + gh, ix, iw, "↑ upload", fmt_rate(m["tx_kbps"]), "purple")
        draw_graph(cv, iy + 2 + gh, ix, ih - 2 - gh, iw, tx_s, peak, styles=("purple", "purple", "purple"))
    else:
        _label_value(cv, iy, ix, iw, "↓ " + sparkline(rx_s, max(4, iw - 14), peak), fmt_rate(m["rx_kbps"]), "cyan")
        if ih > 1:
            _label_value(cv, iy + 1, ix, iw, "↑ " + sparkline(tx_s, max(4, iw - 14), peak), fmt_rate(m["tx_kbps"]), "purple")


def draw_sensors_box(
    cv: Canvas, y: int, x: int, h: int, w: int, m: dict[str, Any], hist: NodeHistory | None, safety: dict[str, Any]
) -> None:
    cv.box(y, x, h, w, "sensors")
    iy, ix, iw = y + 1, x + 2, w - 4
    limit = _safe_num(safety.get("max_temp_c", 40.0), 40.0)
    lines = 0
    temp = m["temp_c"]
    if temp is not None:
        style = "bad" if temp >= limit else ("warn" if temp >= limit - 3 else "ok")
        val = f"{temp:.1f}°C / limit {limit:.0f}°C"
    else:
        style, val = "dim", "not reported"
    _label_value(cv, iy, ix, iw, "Temp", val, style)
    lines += 1
    if hist and hist.temp and lines < h - 2 and h - 2 >= 4:
        cv.put(iy + lines, ix + 5, sparkline(hist.temp, iw - 5, max(limit + 10.0, 1.0)), style)
        lines += 1
    if lines < h - 2:
        bat = m["battery_pct"]
        status = " ".join(s for s in (m["battery_status"].lower(), m["battery_health"].lower()) if s and s != "unknown")
        cv.put(iy + lines, ix, "Batt", "dim")
        if bat is not None:
            meter_w = max(3, min(16, iw - 12 - len(status)))
            draw_meter(cv, iy + lines, ix + 5, meter_w, float(bat))
            cv.put(iy + lines, ix + 6 + meter_w, f"{bat:3d}%", "ok" if bat >= 30 else "warn")
            cv.put(iy + lines, ix + iw - len(status), status, "dim", max_w=max(0, iw - meter_w - 11))
        else:
            cv.put(iy + lines, ix + iw - 12, "not reported", "dim")
        lines += 1
    if lines < h - 2:
        up = _format_uptime(m["uptime_sec"]) if m["uptime_sec"] is not None and m["uptime_sec"] >= 0 else "-"
        jobs = f"{m['active_jobs']}/{m['max_concurrency']}"
        _label_value(cv, iy + lines, ix, iw, "Up " + up, "jobs " + jobs, "accent")
        lines += 1
    if lines < h - 2 and m["reasons"]:
        cv.put(iy + lines, ix, "! " + ", ".join(m["reasons"]), "warn", max_w=iw)


def draw_nodes_box(
    cv: Canvas, y: int, x: int, h: int, w: int, nodes: list[dict[str, Any]], ui: UIState, summary: dict[str, Any]
) -> None:
    sub = f"sort {ui.sort_by}" + (f" · pool {ui.pool}" if ui.pool != "all" else "")
    cv.box(y, x, h, w, "phones", subtitle=sub)
    iy, ix, ih, iw = y + 1, x + 1, h - 2, w - 2
    if ih <= 0:
        return
    entries: list[dict[str, Any] | None] = [None] + nodes
    show_cols = iw >= 40
    name_w = max(8, min(22, iw - (26 if show_cols else 6)))
    with_header = ih >= 3
    if with_header:
        head = f"  {'name':<{name_w}}" + ("  cpu  mem temp  bat" if show_cols else "")
        cv.put(iy, ix, head[:iw], "dim")
        iy += 1
    rows = ih - 1 if with_header else ih
    start = max(0, min(ui.selected - rows // 2, len(entries) - rows))
    for row, idx in enumerate(range(start, min(len(entries), start + rows))):
        entry = entries[idx]
        cy = iy + row
        sel = idx == ui.selected
        base = "sel" if sel else "default"
        if sel:
            cv.fill(cy, ix, iw, " ", "sel")
        if entry is None:
            cm = cluster_metrics(nodes)
            cv.put(cy, ix, "◆ ", "sel" if sel else "accent")
            cv.put(cy, ix + 2, f"{'all phones':<{name_w}}", base, max_w=name_w)
            m = cm
        else:
            dot, dstyle = _status_dot(entry)
            cv.put(cy, ix, dot + " ", "sel" if sel else dstyle)
            cv.put(cy, ix + 2, f"{_clean_term_text(entry.get('id', '?'), name_w):<{name_w}}", base, max_w=name_w)
            m = node_metrics(entry)
        if not show_cols:
            continue
        cx = ix + 2 + name_w
        if entry is not None and not m["online"]:
            cv.put(cy, cx, "  offline", "sel" if sel else "bad")
            continue
        cells = [
            (f"{m['cpu']:4.0f}%" if m["cpu"] is not None else "   - ", m["cpu"]),
            (f"{m['mem_pct']:4.0f}%" if m["mem_pct"] is not None else "   - ", m["mem_pct"]),
            (f"{m['temp_c']:4.0f}°" if m["temp_c"] is not None else "   - ", None),
            (f"{m['battery_pct']:4d}%" if m["battery_pct"] is not None else "   - ", None),
        ]
        for text, pct in cells:
            style = "sel" if sel else (_level_style(pct) if pct is not None else "default")
            cx = cv.put(cy, cx, " " + text, style)


def _proc_rows(entry: dict[str, Any] | None, m: dict[str, Any], nodes: list[dict[str, Any]]) -> list[tuple[str, ...]]:
    rows: list[tuple[str, float, float, str, str]] = []
    sources = [(entry, m)] if entry is not None else [(n, node_metrics(n)) for n in nodes]
    for node, nm in sources:
        nid = _clean_term_text((node or {}).get("id", ""), 14)
        for p in nm["top_processes"]:
            rows.append(
                (
                    str(_safe_int(p.get("pid"), 0)),
                    _safe_num(p.get("cpu_pct"), 0.0),
                    _safe_num(p.get("mem_pct"), 0.0),
                    _clean_term_text(p.get("name", "?"), 32),
                    nid,
                )
            )
    rows.sort(key=lambda r: (r[1], r[2]), reverse=True)
    return [(pid, f"{cpu:5.1f}", f"{mem:5.1f}", name, nid) for pid, cpu, mem, name, nid in rows]


def draw_list_box(
    cv: Canvas, y: int, x: int, h: int, w: int, ui: UIState, entry: dict[str, Any] | None, m: dict[str, Any],
    nodes: list[dict[str, Any]], jobs: list[dict[str, Any]],
) -> None:
    tabs = "  ".join(("[" + PANEL_TITLES[p] + "]") if p == ui.panel else PANEL_TITLES[p] for p in PANELS)
    cv.box(y, x, h, w, PANEL_TITLES[ui.panel], subtitle=tabs + " (Tab)")
    iy, ix, ih, iw = y + 1, x + 2, h - 2, w - 4
    if ih <= 0:
        return
    show_node = entry is None
    if ui.panel == "procs":
        rows = _proc_rows(entry, m, nodes)
        node_w = 12 if show_node and iw >= 50 else 0
        name_w = max(8, iw - 7 - 7 - 7 - (node_w + 1 if node_w else 0))
        header = f"{'pid':>6} {'name':<{name_w}}{' ' + 'phone'.ljust(node_w) if node_w else ''} {'cpu%':>6} {'mem%':>6}"
        cv.put(iy, ix, header, "dim", max_w=iw)
        if not rows:
            cv.put(iy + 1, ix, "no process list reported (needs `ps` on the phone)", "dim", max_w=iw)
        for i, (pid, cpu, mem, name, nid) in enumerate(rows[: ih - 1]):
            line = f"{pid:>6} {name:<{name_w}}{' ' + nid[:node_w].ljust(node_w) if node_w else ''} {cpu:>6} {mem:>6}"
            cv.put(iy + 1 + i, ix, line, _level_style(_safe_num(cpu, 0.0), 30.0, 70.0) if i < 3 else "default", max_w=iw)
        return
    if ui.panel == "services":
        rows_s: list[tuple[str, str, str, str, str]] = []
        sources = [(entry, m)] if entry is not None else [(n, node_metrics(n)) for n in nodes]
        for node, nm in sources:
            nid = _clean_term_text((node or {}).get("id", ""), 14)
            for s in nm["managed_services"]:
                rows_s.append(
                    (
                        _clean_term_text(s.get("name", "?"), 28),
                        _clean_term_text(s.get("status", "?"), 14),
                        _clean_term_text(str(s.get("adapter", "")).replace("tier", "T").split("_")[0], 4),
                        _format_uptime(_safe_int(s.get("uptime_sec"), 0)),
                        nid,
                    )
                )
        node_w = 12 if show_node and iw >= 50 else 0
        name_w = max(8, iw - 15 - 5 - 8 - (node_w + 1 if node_w else 0))
        cv.put(iy, ix, f"{'service':<{name_w}}{' ' + 'phone'.ljust(node_w) if node_w else ''} {'status':<14} {'tier':<4} {'up':>6}", "dim", max_w=iw)
        if not rows_s:
            cv.put(iy + 1, ix, "no managed services reported (deploy one: pc apps deploy <name>)", "dim", max_w=iw)
        for i, (name, status, tier, up, nid) in enumerate(rows_s[: ih - 1]):
            style = "ok" if status == "running" else ("warn" if status in {"thermal_paused", "restarting", "starting"} else "bad")
            cv.put(iy + 1 + i, ix, f"{name:<{name_w}}{' ' + nid[:node_w].ljust(node_w) if node_w else ''} ", "default", max_w=iw)
            cv.put(iy + 1 + i, ix + name_w + (node_w + 1 if node_w else 0) + 1, f"{status:<14} {tier:<4} {up:>6}", style, max_w=iw - name_w)
        return
    # jobs
    rows_j: list[tuple[str, str, str, str]] = []
    want = None if entry is None else str(entry.get("id", ""))
    for nj in jobs:
        nid = str(nj.get("node_id", ""))
        if want is not None and nid != want:
            continue
        for j in nj.get("active") or []:
            if not isinstance(j, dict):
                continue
            text_lines = str(j.get("last_output") or j.get("command") or "").strip().splitlines()
            out_line = _clean_term_text(text_lines[-1] if text_lines else "", 200)
            rows_j.append(
                (
                    _clean_term_text(nid, 14),
                    _clean_term_text(j.get("job_id", "?"), 20),
                    f"{_safe_int(j.get('running_sec'), 0)}s",
                    out_line,
                )
            )
    cv.put(iy, ix, f"{'phone':<14} {'job':<20} {'time':>6}  output", "dim", max_w=iw)
    if not rows_j:
        cv.put(iy + 1, ix, "no running jobs (run one: press r, or `pc run <command>`)", "dim", max_w=iw)
    for i, (nid, jid, secs, out_line) in enumerate(rows_j[: ih - 1]):
        cv.put(iy + 1 + i, ix, f"{nid:<14} {jid:<20} {secs:>6}  {out_line}", "default", max_w=iw)


def draw_header(cv: Canvas, summary: dict[str, Any], ui: UIState, error: str, updated_at: float) -> None:
    cv.fill(0, 0, cv.w, " ", "header")
    live = "⏸ paused" if ui.paused else f"● {ui.interval:g}s"
    if error:
        live = "! " + error
    right = f"{live}  {time.strftime('%H:%M:%S', time.localtime(updated_at or time.time()))} "
    right = right[-max(0, cv.w - 14):] if len(right) > cv.w - 14 else right
    right_x = cv.w - len(right)
    cv.put(0, right_x, right, "header_warn" if (ui.paused or error) else "header")
    limit = right_x - 1
    name = _clean_term_text(summary.get("cluster_name", "phonecluster"), 24) or "phonecluster"
    ready = _safe_int(summary.get("nodes_ready"), 0)
    total = _safe_int(summary.get("nodes_total"), 0)
    jobs = _safe_int(summary.get("total_active_jobs"), 0)
    x = 1
    for text, style in (
        ("PhoneCluster", "header_title"),
        (f" · {name}", "header"),
        (f"  {ready}/{total} ready", "header_ok" if ready == total and total else "header_warn"),
        (f"  {jobs} jobs", "header"),
    ):
        if x + len(text) > limit:
            break
        x = cv.put(0, x, text, style)


FOOTER_KEYS = [
    ("↑↓", "select"), ("Tab", "procs/services/jobs"), ("o", "sort"), ("p", "pool"), ("Space", "pause"),
    ("+/-", "speed"), ("r", "run"), ("?", "help"), ("q", "quit"),
]

HELP_LINES = [
    ("↑ ↓  j k  PgUp PgDn  Home End", "select a phone (top entry = whole cluster)"),
    ("Tab  d", "switch the bottom list: processes, services, jobs"),
    ("o", "sort phones: config, cpu, temp, ram, jobs"),
    ("p", "show one pool / tier only"),
    ("Space", "pause or resume updates"),
    ("f", "refresh now"),
    ("+  -", "faster / slower updates"),
    ("r", "run a command on the selected phone"),
    ("a", "run a command on all ready phones"),
    ("x", "run a command where it fits best (auto-route)"),
    ("c", "cancel the selected phone's running job"),
    ("s", "SSH to the selected phone"),
    ("t  T", "cycle transport mode / probe USB + Wi-Fi"),
    ("Esc", "close help or message"),
    ("q", "quit"),
]


def draw_footer(cv: Canvas, ui: UIState) -> None:
    y = cv.h - 1
    cv.fill(y, 0, cv.w, " ", "footer")
    if ui.prompt:
        x = cv.put(y, 1, ui.prompt, "footer_key")
        cv.put(y, x, ui.prompt_text + "▏", "footer", max_w=cv.w - x - 1)
        return
    x = 1
    for key, label in FOOTER_KEYS:
        if x + len(key) + len(label) + 2 > cv.w:
            break
        x = cv.put(y, x, key, "footer_key")
        x = cv.put(y, x + 1, label, "footer") + 2


def draw_overlay(cv: Canvas, title: str, lines: Iterable[tuple[str, str] | str]) -> None:
    """Centered box: (key, description) rows for help, or plain text lines for results."""
    rows = [(str(item[0]), str(item[1])) if isinstance(item, tuple) else (str(item), "") for item in lines]
    key_w = max([len(k) for k, v in rows if v] + [0])
    width = min(cv.w - 2, max([len(k) + (key_w - len(k) + 2 if v else 0) + len(v) for k, v in rows] + [len(title) + 6]) + 4)
    height = min(cv.h - 2, len(rows) + 2)
    y = max(1, (cv.h - height) // 2)
    x = max(0, (cv.w - width) // 2)
    for row in range(height):
        cv.fill(y + row, x, width, " ", "default")
    cv.box(y, x, height, width, title, style="accent")
    for i, (k, v) in enumerate(rows[: height - 2]):
        if v:
            cv.put(y + 1 + i, x + 2, k.ljust(key_w), "footer_key", max_w=width - 4)
            cv.put(y + 1 + i, x + 4 + key_w, v, "default", max_w=width - 6 - key_w)
        else:
            cv.put(y + 1 + i, x + 2, k, "default", max_w=width - 4)


# ---------------------------------------------------------------------------
# Screen layout
# ---------------------------------------------------------------------------


def selected_entry(nodes: list[dict[str, Any]], ui: UIState) -> dict[str, Any] | None:
    ui.selected = max(0, min(ui.selected, len(nodes)))
    return None if ui.selected == 0 else nodes[ui.selected - 1]


def render_screen(model: TopModel, ui: UIState, width: int, height: int) -> Canvas:
    """Draw one full frame. Pure: reads the model, never touches the terminal."""
    cv = Canvas(width, height)
    with model.lock:
        summary = dict(model.summary)
        jobs = list(model.jobs)
        error = model.error
        updated = model.updated_at
        nodes = visible_nodes(summary, ui)
        entry = selected_entry(nodes, ui)
        key = CLUSTER_KEY if entry is None else str(entry.get("id") or "?")
        hist = model.history.get(key)
        m = cluster_metrics(nodes) if entry is None else node_metrics(entry)
        safety = summary.get("safety") if isinstance(summary.get("safety"), dict) else {}

        if width < MIN_W or height < MIN_H:
            msg = [f"pc top needs {MIN_W}x{MIN_H}", f"(now {width}x{height})"]
            cpu = f"cpu {m['cpu']:.0f}%" if m["cpu"] is not None else "cpu -"
            msg.append(f"{_safe_int(summary.get('nodes_ready'), 0)}/{_safe_int(summary.get('nodes_total'), 0)} ready {cpu}")
            for i, line in enumerate(msg[:height]):
                cv.put(i, 0, line, "warn" if i == 0 else "default")
            return cv

        draw_header(cv, summary, ui, error, updated)
        draw_footer(cv, ui)
        body_y, body_h = 1, height - 2

        if not summary:
            cv.put(body_y + 1, 2, "Waiting for the first health sample from your phones...", "dim")
        elif width >= 100 and height >= 28:
            _layout_wide(cv, body_y, body_h, entry, m, hist, nodes, jobs, ui, summary, safety)
        else:
            _layout_compact(cv, body_y, body_h, entry, m, hist, nodes, jobs, ui, summary, safety)

        if ui.show_help:
            draw_overlay(cv, "keys (Esc closes)", HELP_LINES)
        elif ui.banner:
            draw_overlay(cv, "result (Esc closes)", [line for line in ui.banner[: max(1, height - 6)]])
    return cv


def _layout_wide(
    cv: Canvas, y: int, h: int, entry: dict[str, Any] | None, m: dict[str, Any], hist: NodeHistory | None,
    nodes: list[dict[str, Any]], jobs: list[dict[str, Any]], ui: UIState, summary: dict[str, Any], safety: dict[str, Any],
) -> None:
    w = cv.w
    rows_needed = (len(nodes) if entry is None else len(m["per_core"])) + 3
    cpu_h = max(7, min(max(rows_needed, int(h * 0.3)), int(h * 0.4), 16))
    draw_cpu_box(cv, y, 0, cpu_h, w, entry, m, hist, nodes)
    y2 = y + cpu_h
    rest = h - cpu_h
    left_w = max(40, int(w * 0.42))
    right_w = w - left_w
    mem_h = 8 if rest >= 22 else 5
    sens_h = 7 if rest >= 22 else 5
    net_h = max(4, rest - mem_h - sens_h)
    draw_mem_box(cv, y2, 0, mem_h, left_w, m, hist)
    draw_net_box(cv, y2 + mem_h, 0, net_h, left_w, m, hist)
    draw_sensors_box(cv, y2 + mem_h + net_h, 0, sens_h, left_w, m, hist, safety)
    nodes_h = max(5, min(len(nodes) + 4, rest // 2))
    draw_nodes_box(cv, y2, left_w, nodes_h, right_w, nodes, ui, summary)
    draw_list_box(cv, y2 + nodes_h, left_w, rest - nodes_h, right_w, ui, entry, m, nodes, jobs)


def _layout_compact(
    cv: Canvas, y: int, h: int, entry: dict[str, Any] | None, m: dict[str, Any], hist: NodeHistory | None,
    nodes: list[dict[str, Any]], jobs: list[dict[str, Any]], ui: UIState, summary: dict[str, Any], safety: dict[str, Any],
) -> None:
    w = cv.w
    nodes_h = max(3, min(len(nodes) + 3, h // 4))
    draw_nodes_box(cv, y, 0, nodes_h, w, nodes, ui, summary)
    y += nodes_h
    h -= nodes_h
    labels = [_clean_term_text(n.get("id", "?"), 10) for n in nodes] if entry is None else [f"C{i}" for i in range(len(m["per_core"]))]
    per_line = _compact_per_line(w - 4, labels)
    cpu_h = min(max(4, math.ceil(len(labels) / per_line) + 3), max(4, (h * 2) // 5))
    _draw_cpu_compact(cv, y, cpu_h, entry, m, hist, nodes)
    y += cpu_h
    h -= cpu_h
    stats_h = min(6, max(3, h - 4)) if h >= 7 else h
    _draw_stats_compact(cv, y, stats_h, m, hist, safety)
    y += stats_h
    h -= stats_h
    if h >= 3:
        draw_list_box(cv, y, 0, h, w, ui, entry, m, nodes, jobs)


def _compact_per_line(inner_w: int, labels: list[str]) -> int:
    """How many 'label meter pct' cells fit on one line (meter at least 3 wide, 2-space gap)."""
    label_w = max([len(x) for x in labels] + [2])
    return max(1, inner_w // (label_w + 1 + 3 + 5 + 2))


def _draw_cpu_compact(
    cv: Canvas, y: int, h: int, entry: dict[str, Any] | None, m: dict[str, Any], hist: NodeHistory | None,
    nodes: list[dict[str, Any]],
) -> None:
    w = cv.w
    cv.box(y, 0, h, w, "cpu", subtitle=_entry_title(entry, m) if w >= 60 else "")
    ix, iw = 2, w - 4
    total = m["cpu"]
    spark_w = max(0, iw - 22)
    cv.put(y + 1, ix, "CPU ", "bold")
    draw_meter(cv, y + 1, ix + 4, 10, total)
    cv.put(y + 1, ix + 15, f"{total:5.1f}%" if total is not None else "  n/a", _level_style(total or 0.0))
    if spark_w >= 6 and hist:
        cv.put(y + 1, ix + 22, sparkline(hist.cpu, spark_w), "cyan")
    if entry is None:
        cells = [(_clean_term_text(n.get("id", "?"), 10), node_metrics(n)["cpu"]) for n in nodes]
    else:
        cells = [(f"C{i}", v) for i, v in enumerate(m["per_core"])]
    if not cells:
        if h > 3:
            cv.put(y + 2, ix, "per-core usage not reported by this phone" if entry is not None else "no phones", "dim", max_w=iw)
        return
    label_w = max([len(c[0]) for c in cells] + [2])
    per_line = _compact_per_line(iw, [c[0] for c in cells])
    cell_w = max(1, iw // per_line)
    meter_w = max(3, min(10, cell_w - label_w - 7))
    for i, (label, val) in enumerate(cells):
        row, col = divmod(i, per_line)
        cy = y + 2 + row
        if cy >= y + h - 1:
            break
        cx = ix + col * cell_w
        cv.put(cy, cx, label.ljust(label_w), "dim")
        draw_meter(cv, cy, cx + label_w + 1, meter_w, val)
        cv.put(cy, cx + label_w + 2 + meter_w, f"{val:3.0f}%" if val is not None else "  -", _level_style(val or 0.0))


def _draw_stats_compact(
    cv: Canvas, y: int, h: int, m: dict[str, Any], hist: NodeHistory | None, safety: dict[str, Any]
) -> None:
    w = cv.w
    cv.box(y, 0, h, w, "mem · net · sensors")
    ix, iw = 2, w - 4
    lines: list[list[tuple[str, str]]] = []

    def meter_line(label: str, pct: float | None, detail: str) -> list[tuple[str, str]]:
        return [(label, "dim"), ("@meter", str(pct if pct is not None else "")), (f" {pct:3.0f}% " if pct is not None else "  n/a ", _level_style(pct or 0.0)), (detail, "default")]

    lines.append(meter_line("RAM  ", m["mem_pct"], f"{fmt_mb(m['mem_used_mb'])}/{fmt_mb(m['mem_total_mb'])}"))
    swap_detail = f"{fmt_mb(m['swap_used_mb'])}/{fmt_mb(m['swap_total_mb'])}" if m["swap_total_mb"] else "none"
    lines.append(meter_line("Swap ", m["swap_pct"] if m["swap_total_mb"] else None, swap_detail))
    lines.append(meter_line("Disk ", m["disk_pct"], f"{m['disk_used_gb']:.0f}/{m['disk_total_gb']:.0f}G" if m["disk_total_gb"] else "n/a"))
    limit = _safe_num(safety.get("max_temp_c", 40.0), 40.0)
    temp = m["temp_c"]
    t_style = "dim" if temp is None else ("bad" if temp >= limit else ("warn" if temp >= limit - 3 else "ok"))
    bat = m["battery_pct"]
    lines.append(
        [
            ("Net  ", "dim"), (f"↓{fmt_rate(m['rx_kbps'])} ", "cyan"), (f"↑{fmt_rate(m['tx_kbps'])}  ", "purple"),
            ("Temp ", "dim"), (f"{temp:.1f}°C  " if temp is not None else "n/a  ", t_style),
            ("Bat ", "dim"), (f"{bat}%" if bat is not None else "n/a", "ok" if (bat or 0) >= 30 else "warn"),
        ]
    )
    for i, parts in enumerate(lines[: max(0, h - 2)]):
        x = ix
        for text, style in parts:
            if text == "@meter":
                draw_meter(cv, y + 1 + i, x, max(4, min(16, iw // 4)), float(style) if style else None)
                x += max(4, min(16, iw // 4))
                continue
            x = cv.put(y + 1 + i, x, text, style, max_w=max(0, ix + iw - x))


# ---------------------------------------------------------------------------
# Plain-text snapshot (`pc top --once`)
# ---------------------------------------------------------------------------

_ANSI = {
    "default": "", "dim": "\033[2m", "bold": "\033[1m", "title": "\033[1;38;5;75m", "border": "\033[38;5;240m",
    "ok": "\033[38;5;78m", "warn": "\033[38;5;214m", "bad": "\033[38;5;203m", "accent": "\033[38;5;75m",
    "cyan": "\033[38;5;80m", "purple": "\033[38;5;141m", "sel": "\033[1;30;48;5;75m", "meter_empty": "\033[38;5;238m",
    "header": "\033[38;5;252;48;5;236m", "header_title": "\033[1;38;5;75;48;5;236m",
    "header_ok": "\033[38;5;78;48;5;236m", "header_warn": "\033[38;5;214;48;5;236m",
    "footer": "\033[38;5;250;48;5;236m", "footer_key": "\033[1;38;5;214;48;5;236m",
}


def canvas_to_ansi(cv: Canvas) -> str:
    out = []
    for y in range(cv.h):
        parts = []
        for _x, text, style in cv.runs(y):
            code = _ANSI.get(style, "")
            parts.append(f"{code}{text}\033[0m" if code else text)
        out.append("".join(parts).rstrip())
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Curses front end
# ---------------------------------------------------------------------------


class Poller(threading.Thread):
    """Fetches `cluster_summary()` + jobs in the background at the UI's interval."""

    def __init__(self, fetch: Callable[[], tuple[dict[str, Any], list[dict[str, Any]]]], model: TopModel, ui: UIState) -> None:
        super().__init__(name="pc-top-poller", daemon=True)
        self.fetch = fetch
        self.model = model
        self.ui = ui
        self.wake = threading.Event()
        self.stop_event = threading.Event()
        self.changed = threading.Event()

    def run(self) -> None:
        while not self.stop_event.is_set():
            started = time.monotonic()
            if not self.ui.paused or not self.model.summary:
                try:
                    summary, jobs = self.fetch()
                    self.model.ingest(summary, jobs)
                except Exception as exc:  # keep the UI alive; show the error in the header
                    self.model.record_error(f"update failed: {exc}")
                self.changed.set()
            wait = max(0.2, self.ui.interval - (time.monotonic() - started))
            self.wake.wait(wait)
            self.wake.clear()


def _init_colors(curses: Any) -> dict[str, int]:
    attrs = {name: 0 for name in _ANSI}
    attrs["bold"] = curses.A_BOLD
    attrs["dim"] = curses.A_DIM
    attrs["title"] = curses.A_BOLD
    attrs["sel"] = curses.A_REVERSE | curses.A_BOLD
    attrs["header"] = attrs["footer"] = curses.A_REVERSE
    attrs["header_title"] = attrs["footer_key"] = curses.A_REVERSE | curses.A_BOLD
    attrs["header_ok"] = attrs["header_warn"] = curses.A_REVERSE
    if not curses.has_colors():
        return attrs
    try:
        curses.start_color()
        curses.use_default_colors()
        bg = -1
    except curses.error:
        bg = curses.COLOR_BLACK
    rich = getattr(curses, "COLORS", 8) >= 256
    palette = {
        "ok": 78 if rich else curses.COLOR_GREEN,
        "warn": 214 if rich else curses.COLOR_YELLOW,
        "bad": 203 if rich else curses.COLOR_RED,
        "accent": 75 if rich else curses.COLOR_BLUE,
        "cyan": 80 if rich else curses.COLOR_CYAN,
        "purple": 141 if rich else curses.COLOR_MAGENTA,
        "border": 240 if rich else curses.COLOR_WHITE,
        "meter_empty": 238 if rich else curses.COLOR_WHITE,
        "title": 75 if rich else curses.COLOR_CYAN,
    }
    bar_bg = 236 if rich else curses.COLOR_BLACK
    pair = 1
    try:
        for name, fg in palette.items():
            curses.init_pair(pair, fg, bg)
            attrs[name] = curses.color_pair(pair) | (curses.A_BOLD if name == "title" else 0)
            if name == "meter_empty" and not rich:
                attrs[name] |= curses.A_DIM
            pair += 1
        for name, fg, bold in (
            ("header", 252 if rich else curses.COLOR_WHITE, False),
            ("header_title", 75 if rich else curses.COLOR_CYAN, True),
            ("header_ok", 78 if rich else curses.COLOR_GREEN, False),
            ("header_warn", 214 if rich else curses.COLOR_YELLOW, False),
            ("footer", 250 if rich else curses.COLOR_WHITE, False),
            ("footer_key", 214 if rich else curses.COLOR_YELLOW, True),
        ):
            curses.init_pair(pair, fg, bar_bg)
            attrs[name] = curses.color_pair(pair) | (curses.A_BOLD if bold else 0)
            pair += 1
        curses.init_pair(pair, curses.COLOR_BLACK, 75 if rich else curses.COLOR_CYAN)
        attrs["sel"] = curses.color_pair(pair) | curses.A_BOLD
    except curses.error:
        pass
    return attrs


def _paint(stdscr: Any, curses: Any, cv: Canvas, attrs: dict[str, int]) -> None:
    stdscr.erase()
    for y in range(cv.h):
        for x, text, style in cv.runs(y):
            try:
                stdscr.addstr(y, x, text, attrs.get(style, 0))
            except curses.error:
                pass  # writing the bottom-right cell raises; harmless
    stdscr.noutrefresh()
    curses.doupdate()


def _run_command(controller: Any, target: str, command: str, prefix: str) -> list[str]:
    from .master import JobSpec

    spec = JobSpec(index=0, job_id=f"{prefix}-{int(time.time())}-{uuid.uuid4().hex[:6]}", command=command, timeout_sec=60.0)
    lines: list[str] = []
    for o in controller.run_single(spec, target=target):
        status = "ok" if o.ok else "FAILED"
        tier = f" T{o.node_tier}" if getattr(o, "node_tier", None) else ""
        lines.append(f"{_clean_term_text(o.node_id, 20)}{tier}: {status} in {o.duration_sec:.2f}s")
        body = (o.stdout or o.stderr or o.error or "(no output)").strip().splitlines()
        lines.extend("  " + _clean_term_text(line, 200) for line in body[:6])
    return lines or ["No phone ran the command."]


def run_btop(controller: Any, refresh_sec: float = 2.0) -> int:
    """Interactive btop-style UI. Returns an exit code."""
    import curses

    model = TopModel()
    ui = UIState(interval=max(0.5, min(15.0, float(refresh_sec))))

    def fetch() -> tuple[dict[str, Any], list[dict[str, Any]]]:
        return controller.cluster_summary(), controller.get_all_jobs()

    poller = Poller(fetch, model, ui)
    poller.start()

    def _prompt(stdscr: Any, label: str, attrs: dict[str, int]) -> str:
        ui.prompt, ui.prompt_text = label, ""
        try:
            while True:
                h, w = stdscr.getmaxyx()
                _paint(stdscr, curses, render_screen(model, ui, w, h), attrs)
                try:
                    ch = stdscr.get_wch()
                except curses.error:
                    continue  # input timeout: redraw (live data keeps updating) and keep waiting
                if ch in ("\n", "\r", curses.KEY_ENTER):
                    return ui.prompt_text.strip()
                if ch in ("\x1b", "\x03"):
                    return ""
                if ch in (curses.KEY_BACKSPACE, "\x7f", "\b"):
                    ui.prompt_text = ui.prompt_text[:-1]
                elif isinstance(ch, str) and ch.isprintable() and len(ui.prompt_text) < 400:
                    ui.prompt_text += ch
        finally:
            ui.prompt, ui.prompt_text = "", ""

    def _main(stdscr: Any) -> int:
        attrs = _init_colors(curses)
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        stdscr.keypad(True)
        stdscr.timeout(250)
        while True:
            h, w = stdscr.getmaxyx()
            with model.lock:
                nodes = visible_nodes(model.summary, ui)
                all_nodes = [n for n in (model.summary.get("nodes") or []) if isinstance(n, dict)]
                jobs = list(model.jobs)
            _paint(stdscr, curses, render_screen(model, ui, w, h), attrs)
            try:
                key = stdscr.get_wch()
            except curses.error:
                continue
            entry = None if ui.selected == 0 or ui.selected > len(nodes) else nodes[ui.selected - 1]
            if key in ("q", "Q", "\x03"):
                return 0
            if key in ("?", "h", "H"):
                ui.show_help = not ui.show_help
            elif key == "\x1b":
                ui.show_help = False
                ui.banner = []
            elif ui.show_help:
                continue
            elif key in (curses.KEY_UP, "k"):
                ui.selected = (ui.selected - 1) % (len(nodes) + 1)
            elif key in (curses.KEY_DOWN, "j"):
                ui.selected = (ui.selected + 1) % (len(nodes) + 1)
            elif key == curses.KEY_PPAGE:
                ui.selected = max(0, ui.selected - 5)
            elif key == curses.KEY_NPAGE:
                ui.selected = min(len(nodes), ui.selected + 5)
            elif key == curses.KEY_HOME:
                ui.selected = 0
            elif key == curses.KEY_END:
                ui.selected = len(nodes)
            elif key in ("\t", "d", "D"):
                ui.panel = PANELS[(PANELS.index(ui.panel) + 1) % len(PANELS)]
            elif key == curses.KEY_BTAB:
                ui.panel = PANELS[(PANELS.index(ui.panel) - 1) % len(PANELS)]
            elif key in ("o", "O"):
                pos = _TUI_SORT_MODES.index(ui.sort_by) if ui.sort_by in _TUI_SORT_MODES else 0
                ui.sort_by = _TUI_SORT_MODES[(pos + 1) % len(_TUI_SORT_MODES)]
            elif key in ("p", "P"):
                pools = ["all"] + sorted({str(n.get("pool", "compute")) for n in all_nodes})
                pos = pools.index(ui.pool) if ui.pool in pools else 0
                ui.pool = pools[(pos + 1) % len(pools)]
                ui.selected = 0
            elif key == " ":
                ui.paused = not ui.paused
                poller.wake.set()
            elif key in ("f", "F"):
                poller.wake.set()
            elif key == "+":
                ui.interval = max(0.5, round(ui.interval - 0.5, 1))
                poller.wake.set()
            elif key == "-":
                ui.interval = min(15.0, round(ui.interval + 0.5, 1))
            elif key == curses.KEY_RESIZE:
                continue
            elif key in ("r", "R", "a", "A", "x", "X"):
                if key in ("r", "R") and entry is None:
                    ui.banner = ["Select a phone first (↑/↓), or press a to run on all ready phones."]
                    continue
                target = {"r": None, "a": "all", "x": "auto"}[str(key).lower()] or str(entry["id"])
                label = {"all": "Run on all ready phones> ", "auto": "Auto-route> "}.get(
                    target, f"Run on {_clean_term_text(target, 24)}> "
                )
                cmd = _prompt(stdscr, label, attrs)
                if cmd:
                    ui.banner = [f"Running: {_clean_term_text(cmd, 120)} ..."]
                    _paint(stdscr, curses, render_screen(model, ui, *reversed(stdscr.getmaxyx())), attrs)
                    try:
                        ui.banner = _run_command(controller, target, cmd, "top")
                    except Exception as exc:
                        ui.banner = [f"Command failed: {_clean_term_text(exc, 200)}"]
                    poller.wake.set()
            elif key in ("c", "C"):
                if entry is None:
                    ui.banner = ["Select a phone first to cancel its job."]
                    continue
                sel_id = str(entry.get("id"))
                node_jobs = next((n for n in jobs if n.get("node_id") == sel_id), {})
                active = [j for j in (node_jobs.get("active") or []) if isinstance(j, dict)]
                if not active:
                    ui.banner = [f"No running job on {_clean_term_text(sel_id, 20)}."]
                    continue
                jid = str(active[0].get("job_id") or "")
                try:
                    res = controller.cancel_node_job(sel_id, jid)
                    ui.banner = [f"Cancel {jid} on {sel_id}: " + ("done" if res.get("cancelled") else _clean_term_text(res.get("error", "failed"), 120))]
                except KeyError as exc:
                    ui.banner = [f"Cancel failed: {exc}"]
                poller.wake.set()
            elif key == "t":
                from .config import VALID_TRANSPORT_MODES

                with controller.config_lock:
                    cur = controller.config.transport.mode
                pos = VALID_TRANSPORT_MODES.index(cur) if cur in VALID_TRANSPORT_MODES else 0
                nxt = VALID_TRANSPORT_MODES[(pos + 1) % len(VALID_TRANSPORT_MODES)]
                st = controller.transport.apply_mode(nxt)
                ui.banner = [f"Transport mode: {nxt} (dual-plane {st.get('dual_plane_nodes', 0)}, failover {st.get('failover_nodes', 0)})"]
                poller.wake.set()
            elif key == "T":
                st = controller.transport.probe_all()
                ui.banner = [
                    f"Probe done: mode {st.get('mode', 'auto')}, dual-plane {st.get('dual_plane_nodes', 0)}, "
                    f"failover {st.get('failover_nodes', 0)}, offline {st.get('offline_nodes', 0)}"
                ]
            elif key in ("s", "S"):
                if entry is None:
                    ui.banner = ["Select a phone first to open SSH."]
                    continue
                try:
                    with controller.config_lock:
                        node_cfg = controller.config.get_node(str(entry["id"]))
                    host, port, _plane = controller.transport.control_ssh_endpoint(node_cfg)
                except (KeyError, ValueError) as exc:
                    ui.banner = [f"SSH failed: {exc}"]
                    continue
                target_ssh = f"{node_cfg.ssh_user}@{host}" if node_cfg.ssh_user else host
                curses.def_prog_mode()
                curses.endwin()
                try:
                    rc = subprocess.call(["ssh", "-p", str(port), "--", target_ssh])
                    if rc != 0:
                        ui.banner = [f"SSH to {node_cfg.id} exited with code {rc}"]
                except OSError as exc:
                    ui.banner = [f"SSH failed: {exc}"]
                finally:
                    curses.reset_prog_mode()
                    stdscr.refresh()

    try:
        os.environ.setdefault("ESCDELAY", "25")
        return int(curses.wrapper(_main) or 0)
    except KeyboardInterrupt:
        return 0
    finally:
        poller.stop_event.set()
        poller.wake.set()
