"""btop for the whole phone cluster (`pc top`): one combined screen, laid out like btop.

    ╭¹cpu┐all phones┌──────────── clock ──────────┐BAT 60% ■■■■┌┐2000ms┌╮
    │ CPU history graph (cluster or focused phone)  ╭ cpu model ── GHz ╮│
    │                                               │CPU ■■■■■■■  19% °C││
    │                                               │phone-a ■■■ 30% °C ││
    │                                               │C0 ▂▃▅ 40%  C1 … % ││
    ╰───────────────────────────────────────────────╰──────────────────╯╯
    ╭²mem─────────╮╭disks───── io╮╭⁴proc┐filter┌──── per-core reverse tree < cpu >╮
    │Total/Used/  ││mount ▲r ▼w  ││Node Pid Program Command Threads User MemB Cpu%  │
    │Available... ││Used: 20% ■■ ││...                                              │
    ╭³net──── ←b iface n→╮       ...
    │download / upload graphs, rate, top and total                                   │

Everything is cluster-wide by default: every core of every phone, memory and disks summed with a
per-phone breakdown, network for all phones or one interface, and the processes of all phones with a
node column. Tab focuses a single phone. Older workers that do not report per-core CPU, mounts,
interfaces or process details show "not reported" for that part.

`render_screen()` draws into a `Canvas` (text + style per cell) so layouts are testable without a
terminal; `run_btop()` paints it with curses and handles keys. A background thread polls the
cluster so the UI never freezes on a slow phone. Stdlib only.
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

from .tui import _clean_term_text, _format_uptime, _safe_int, _safe_num

CLUSTER_KEY = "__cluster__"
ALL_NET = "__all__"
GRAPH_CHARS = " ▁▂▃▄▅▆▇█"
METER_CHAR = "■"
MIN_W, MIN_H = 36, 10
HISTORY_LEN = 300
MIN_INTERVAL, MAX_INTERVAL = 0.1, 10.0  # seconds, like btop's 100 ms .. 10 s
BOXES = ("cpu", "mem", "net", "proc")
BOX_NUM = {"cpu": "¹", "mem": "²", "net": "³", "proc": "⁴"}
PROC_VIEWS = ("procs", "services", "jobs")

# btop's default theme in xterm-256 colours: style -> (256-colour fg, 8-colour fallback name, bold, 256-colour bg)
THEME: dict[str, tuple[int, str, bool, int | None]] = {
    "default": (252, "white", False, None),
    "bold": (255, "white", True, None),
    "title": (255, "white", True, None),
    "hotkey": (167, "red", True, None),          # hi_fg  #b54040
    "dim": (243, "white", False, None),          # graph_text / inactive
    "meter_empty": (237, "black", False, None),  # meter_bg #404040
    "border": (240, "white", False, None),
    "border_cpu": (65, "green", False, None),    # cpu_box  #556d59
    "border_mem": (101, "yellow", False, None),  # mem_box  #6c6c4b
    "border_net": (61, "blue", False, None),     # net_box  #5c588d
    "border_proc": (95, "red", False, None),     # proc_box #805252
    "sel": (255, "white", True, 88),             # selected_bg #6a2f2f, selected_fg white
    "accent": (252, "white", True, None),
    # cpu / temperature gradient: #50f095 -> #f2e266 -> #fa1e1e
    "ok": (84, "green", False, None), "warn": (221, "yellow", False, None), "bad": (196, "red", False, None),
    # memory meters (dark -> bright, like btop's per-meter gradients)
    "used1": (131, "red", False, None), "used2": (167, "red", False, None), "used3": (204, "magenta", False, None),
    "avail1": (100, "yellow", False, None), "avail2": (142, "yellow", False, None), "avail3": (184, "yellow", False, None),
    "cached1": (25, "blue", False, None), "cached2": (32, "cyan", False, None), "cached3": (81, "cyan", False, None),
    "free1": (64, "green", False, None), "free2": (107, "green", False, None), "free3": (150, "green", False, None),
    # network graphs: download #291f75 -> #b6a8ff, upload #620665 -> #dcafde
    "down1": (54, "blue", False, None), "down2": (98, "magenta", False, None), "down3": (147, "magenta", False, None),
    "up1": (90, "magenta", False, None), "up2": (133, "magenta", False, None), "up3": (182, "magenta", False, None),
    "cyan": (117, "cyan", False, None), "purple": (176, "magenta", False, None),
}
GRAD_CPU = ("ok", "warn", "bad")
GRAD = {name: (f"{name}1", f"{name}2", f"{name}3") for name in ("used", "avail", "cached", "free", "down", "up")}
PRESETS: tuple[tuple[str, ...], ...] = (BOXES, ("cpu", "proc"), ("cpu", "mem", "net"))
PROC_SORTS = ("cpu", "mem", "threads", "pid", "program", "user", "node")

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

    def box(self, y: int, x: int, h: int, w: int, title: str = "", style: str = "border", num: str = "") -> None:
        # Each btop box has its own border colour; labels drawn later reuse it via `self.border_style`.
        self.border_style = style
        """Rounded box; `num` is btop's superscript hotkey shown before the title."""
        if h < 2 or w < 4:
            return
        self.put(y, x, "╭" + "─" * (w - 2) + "╮", style)
        for row in range(y + 1, y + h - 1):
            self.put(row, x, "│", style)
            self.put(row, x + w - 1, "│", style)
        self.put(y + h - 1, x, "╰" + "─" * (w - 2) + "╯", style)
        if title:
            nx = x + 2
            if num:
                nx = self.put(y, nx, num, "hotkey")
            self.put(y, nx, title, "title", max_w=w - (nx - x) - 2)

    def label(self, y: int, x: int, text: str, style: str = "default", hot: str = "") -> int:
        """btop-style border label `┐text┌` (the first `hot` letter highlighted). Returns the next x."""
        edge = getattr(self, "border_style", "border")
        x = self.put(y, x, "┐", edge)
        pos = text.find(hot) if hot else -1
        if pos >= 0:
            x = self.put(y, x, text[:pos], style)
            x = self.put(y, x, hot, "hotkey")
            x = self.put(y, x, text[pos + len(hot):], style)
        else:
            x = self.put(y, x, text, style)
        return self.put(y, x, "┌", edge)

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
# Metrics
# ---------------------------------------------------------------------------


def _pct(used: float, total: float) -> float | None:
    return max(0.0, min(100.0, used / total * 100.0)) if total > 0 else None


def _level_style(pct: float, warn_at: float = 60.0, bad_at: float = 85.0) -> str:
    if pct >= bad_at:
        return "bad"
    if pct >= warn_at:
        return "warn"
    return "ok"


def _temp_style(temp: float | None) -> str:
    """btop's temperature gradient: green below 60 °C, yellow to 80 °C, red above."""
    return "dim" if temp is None else _level_style(temp, 60.0, 80.0)


def _num_or_none(val: Any, lo: float, hi: float) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    num = _safe_num(val, float("nan"))
    return num if (not math.isnan(num) and lo <= num <= hi) else None


def node_metrics(node: dict[str, Any]) -> dict[str, Any]:
    """Normalize one node entry from `cluster_summary()` into plain numbers (None = not reported)."""
    h = node.get("health") if isinstance(node.get("health"), dict) else {}
    online = bool(node.get("online"))
    cores_raw = h.get("per_core_pct")
    per_core = [max(0.0, min(100.0, _safe_num(v, 0.0))) for v in cores_raw[:256]] if isinstance(cores_raw, list) else []
    mem_tot = max(0, _safe_int(h.get("mem_total_mb"), 0))
    mem_avail = max(0, _safe_int(h.get("mem_available_mb"), 0))
    swap_tot = max(0, _safe_int(h.get("swap_total_mb"), 0))
    swap_used = min(swap_tot, max(0, _safe_int(h.get("swap_used_mb"), 0)))
    disks: list[dict[str, Any]] = []
    for d in h.get("disks") or []:
        if not isinstance(d, dict):
            continue
        tot = max(0.0, _safe_num(d.get("total_gb"), 0.0))
        used = max(0.0, _safe_num(d.get("used_gb"), 0.0))
        disks.append(
            {
                "mount": _clean_term_text(d.get("mount") or d.get("device") or "?", 40),
                "total_gb": tot,
                "used_gb": used,
                "pct": _pct(used, tot),
                "read_kbps": _num_or_none(d.get("read_kbps"), 0, 1e9),
                "write_kbps": _num_or_none(d.get("write_kbps"), 0, 1e9),
            }
        )
    if not disks and _safe_num(h.get("disk_total_gb"), 0.0) > 0:  # older workers: one work-dir disk
        tot = _safe_num(h.get("disk_total_gb"), 0.0)
        used = max(0.0, tot - _safe_num(h.get("disk_free_gb"), 0.0))
        disks.append({"mount": "workdir", "total_gb": tot, "used_gb": used, "pct": _pct(used, tot),
                      "read_kbps": None, "write_kbps": None})
    ifaces = []
    for i in h.get("net_ifaces") or []:
        if isinstance(i, dict) and i.get("name"):
            ifaces.append(
                {
                    "name": _clean_term_text(i.get("name"), 16),
                    "rx_kbps": max(0.0, _safe_num(i.get("rx_kbps"), 0.0)),
                    "tx_kbps": max(0.0, _safe_num(i.get("tx_kbps"), 0.0)),
                    "rx_total_mb": max(0.0, _safe_num(i.get("rx_total_mb"), 0.0)),
                    "tx_total_mb": max(0.0, _safe_num(i.get("tx_total_mb"), 0.0)),
                }
            )
    rx = h.get("net_rx_kbps")
    tx = h.get("net_tx_kbps")
    bat = _safe_int(h.get("battery_pct"), -1) if h.get("battery_pct") is not None else -1
    temp = _num_or_none(h.get("temp_c"), -40, 150)
    return {
        "id": _clean_term_text(node.get("id", "?"), 24) or "?",
        "online": online,
        "ready": bool(node.get("ready_for_jobs")),
        "cpu": max(0.0, min(100.0, _safe_num(h.get("cpu_pct"), 0.0))) if (online and h.get("cpu_pct") is not None) else None,
        "per_core": per_core if online else [],
        "cores": max(0, _safe_int(h.get("cpu_cores"), 0)) or len(per_core),
        "load": tuple(_safe_num(h.get(k), 0.0) for k in ("load_1m", "load_5m", "load_15m")),
        "cpu_model": _clean_term_text(h.get("cpu_model") or "", 48),
        "cpu_freq_mhz": _num_or_none(h.get("cpu_freq_mhz"), 1, 20000),
        "cpu_temp_c": _num_or_none(h.get("cpu_temp_c"), 0, 150),
        "mem_total_mb": mem_tot,
        "mem_used_mb": max(0, mem_tot - mem_avail),
        "mem_avail_mb": mem_avail,
        "mem_cached_mb": max(0, _safe_int(h.get("mem_cached_mb"), 0)) if h.get("mem_cached_mb") is not None else None,
        "mem_free_mb": max(0, _safe_int(h.get("mem_free_mb"), 0)) if h.get("mem_free_mb") is not None else None,
        "swap_total_mb": swap_tot,
        "swap_used_mb": swap_used,
        "disks": disks if online else [],
        "ifaces": ifaces if online else [],
        "rx_kbps": max(0.0, _safe_num(rx, 0.0)) if (online and rx is not None) else None,
        "tx_kbps": max(0.0, _safe_num(tx, 0.0)) if (online and tx is not None) else None,
        "temp_c": temp if online else None,
        "battery_pct": bat if (online and 0 <= bat <= 100 and h.get("has_battery", True) is not False) else None,
        "battery_status": _clean_term_text(h.get("battery_status") or "", 16),
        "uptime_sec": _safe_int(h.get("uptime_sec"), -1) if h.get("uptime_sec") is not None else None,
        "active_jobs": max(0, _safe_int(h.get("active_jobs"), 0)),
        "max_concurrency": max(1, _safe_int(h.get("max_concurrency", node.get("max_concurrency", 2)), 2)),
        "reasons": [_clean_term_text(r, 40) for r in (h.get("not_ready_reasons") or []) if isinstance(r, str)],
        "processes": [p for p in (h.get("top_processes") or []) if isinstance(p, dict)] if online else [],
        "services": [s for s in (h.get("managed_services") or []) if isinstance(s, dict)] if online else [],
    }


def combined_metrics(ms: list[dict[str, Any]]) -> dict[str, Any]:
    """Cluster totals over the online phones in `ms` (outputs of `node_metrics`)."""
    online = [m for m in ms if m["online"]]
    cpus = [(m["cpu"], max(1, m["cores"])) for m in online if m["cpu"] is not None]

    def total(key: str) -> int:
        return sum(m[key] or 0 for m in online)

    cached = [m["mem_cached_mb"] for m in online if m["mem_cached_mb"] is not None]
    free = [m["mem_free_mb"] for m in online if m["mem_free_mb"] is not None]
    rx = [m["rx_kbps"] for m in online if m["rx_kbps"] is not None]
    tx = [m["tx_kbps"] for m in online if m["tx_kbps"] is not None]
    temps = [t for t in ((m["cpu_temp_c"] if m["cpu_temp_c"] is not None else m["temp_c"]) for m in online) if t is not None]
    bats = [m["battery_pct"] for m in online if m["battery_pct"] is not None]
    freqs = [m["cpu_freq_mhz"] for m in online if m["cpu_freq_mhz"]]
    ups = [m["uptime_sec"] for m in online if m["uptime_sec"]]
    return {
        "online_count": len(online),
        "total_count": len(ms),
        "cpu": (sum(c * w for c, w in cpus) / sum(w for _, w in cpus)) if cpus else None,
        "cores": total("cores"),
        "load": tuple(sum(m["load"][i] for m in online) for i in range(3)),
        "cpu_freq_mhz": (sum(freqs) / len(freqs)) if freqs else None,
        "cpu_temp_c": max(temps) if temps else None,
        "mem_total_mb": total("mem_total_mb"),
        "mem_used_mb": total("mem_used_mb"),
        "mem_avail_mb": total("mem_avail_mb"),
        "mem_cached_mb": sum(cached) if cached else None,
        "mem_free_mb": sum(free) if free else None,
        "swap_total_mb": total("swap_total_mb"),
        "swap_used_mb": total("swap_used_mb"),
        "rx_kbps": sum(rx) if rx else None,
        "tx_kbps": sum(tx) if tx else None,
        "battery_pct": min(bats) if bats else None,
        "uptime_sec": max(ups) if ups else None,
    }


class Series:
    """A ring buffer plus the highest value seen (btop's "Top")."""

    def __init__(self, maxlen: int = HISTORY_LEN) -> None:
        self.values: collections.deque[float] = collections.deque(maxlen=maxlen)
        self.peak = 0.0

    def add(self, val: float) -> None:
        self.values.append(val)
        self.peak = max(self.peak, val)


class TopModel:
    """Latest cluster data plus history (CPU per phone and per core, network per interface)."""

    def __init__(self, maxlen: int = HISTORY_LEN) -> None:
        self.maxlen = maxlen
        self.lock = threading.Lock()
        self.summary: dict[str, Any] = {}
        self.jobs: list[dict[str, Any]] = []
        self.cpu: dict[str, Series] = {}  # CLUSTER_KEY or node id
        self.cores: dict[str, list[Series]] = {}
        self.net: dict[str, tuple[Series, Series]] = {}  # ALL_NET, "node" or "node:iface" -> (down, up)
        self.net_totals: dict[str, tuple[float, float]] = {}
        self.net_zero: dict[str, tuple[float, float]] = {}  # totals when "zero" was pressed
        self.updated_at: float = 0.0
        self.error: str = ""

    def _series(self, key: str) -> Series:
        return self.cpu.setdefault(key, Series(self.maxlen))

    def _net(self, key: str, rx: float, tx: float, totals: tuple[float, float] | None = None) -> None:
        down, up = self.net.setdefault(key, (Series(self.maxlen), Series(self.maxlen)))
        down.add(rx)
        up.add(tx)
        if totals is not None:
            self.net_totals[key] = totals

    def ingest(self, summary: dict[str, Any], jobs: list[dict[str, Any]] | None = None) -> None:
        nodes = [n for n in (summary.get("nodes") or []) if isinstance(n, dict)]
        ms = [node_metrics(n) for n in nodes]
        with self.lock:
            self.summary = summary
            self.jobs = [j for j in (jobs or []) if isinstance(j, dict)]
            self.updated_at = time.time()
            self.error = ""
            comb = combined_metrics(ms)
            if comb["online_count"]:
                self._series(CLUSTER_KEY).add(comb["cpu"] or 0.0)
                all_tot = (
                    sum(i["rx_total_mb"] for m in ms for i in m["ifaces"]),
                    sum(i["tx_total_mb"] for m in ms for i in m["ifaces"]),
                )
                self._net(ALL_NET, comb["rx_kbps"] or 0.0, comb["tx_kbps"] or 0.0, all_tot if any(m["ifaces"] for m in ms) else None)
            seen = {CLUSTER_KEY, ALL_NET}
            for m in ms:
                nid = m["id"]
                seen.add(nid)
                if not m["online"]:
                    continue
                self._series(nid).add(m["cpu"] or 0.0)
                if m["per_core"]:
                    buf = self.cores.get(nid)
                    if buf is None or len(buf) != len(m["per_core"]):
                        buf = self.cores[nid] = [Series(self.maxlen) for _ in m["per_core"]]
                    for s, v in zip(buf, m["per_core"]):
                        s.add(v)
                node_tot = (sum(i["rx_total_mb"] for i in m["ifaces"]), sum(i["tx_total_mb"] for i in m["ifaces"]))
                self._net(nid, m["rx_kbps"] or 0.0, m["tx_kbps"] or 0.0, node_tot if m["ifaces"] else None)
                for i in m["ifaces"]:
                    key = f"{nid}:{i['name']}"
                    seen.add(key)
                    self._net(key, i["rx_kbps"], i["tx_kbps"], (i["rx_total_mb"], i["tx_total_mb"]))
            for store in (self.cpu, self.cores, self.net, self.net_totals):
                for stale in [k for k in store if k not in seen]:
                    store.pop(stale, None)

    def zero_net(self) -> None:
        """btop's "zero": restart the Top and Total figures from now."""
        with self.lock:
            self.net_zero = dict(self.net_totals)
            for down, up in self.net.values():
                down.peak = down.values[-1] if down.values else 0.0
                up.peak = up.values[-1] if up.values else 0.0

    def net_total(self, key: str) -> tuple[float, float] | None:
        tot = self.net_totals.get(key)
        if tot is None:
            return None
        base = self.net_zero.get(key, (0.0, 0.0))
        return (max(0.0, tot[0] - base[0]), max(0.0, tot[1] - base[1]))

    def record_error(self, message: str) -> None:
        with self.lock:
            self.error = _clean_term_text(message, 200)


@dataclass
class UIState:
    focus: str = ""  # "" = whole cluster, else a node id (Tab cycles)
    boxes: set[str] = field(default_factory=lambda: set(BOXES))
    net_sel: str = ALL_NET  # ALL_NET, "node" or "node:iface" (b / n cycle)
    proc_view: str = "procs"
    proc_sort: str = "cpu"
    proc_reverse: bool = False
    proc_tree: bool = False
    per_core: bool = False
    proc_filter: str = ""
    proc_sel: int = 0
    net_auto: bool = True  # btop "auto": scale graphs to the visible window (off: to the all-time top)
    net_sync: bool = False  # btop "sync": download and upload share one scale
    paused: bool = False
    interval: float = 2.0
    show_help: bool = False
    banner: list[str] = field(default_factory=list)
    prompt: str = ""
    prompt_text: str = ""
    attention: str = ""  # "2 problems, 1 warning" from the Needs attention list; "" when all is well
    attention_bad: bool = False


# ---------------------------------------------------------------------------
# Drawing helpers
# ---------------------------------------------------------------------------


def fmt_mb(mb: float | None) -> str:
    if mb is None:
        return "n/a"
    if mb >= 1024 * 1024:
        return f"{mb / 1024 / 1024:.2f} TiB"
    if mb >= 1024:
        return f"{mb / 1024:.2f} GiB"
    return f"{mb:.0f} MiB"


def fmt_gb(gb: float) -> str:
    return fmt_mb(gb * 1024)


def fmt_rate(kbps: float | None) -> str:
    if kbps is None:
        return "n/a"
    if kbps >= 1024:
        return f"{kbps / 1024:.1f} MiB/s"
    if kbps >= 1:
        return f"{kbps:.1f} KiB/s"
    return f"{kbps * 1024:.0f} Byte/s"


def fmt_short_rate(kbps: float | None) -> str:
    if kbps is None:
        return "-"
    if kbps >= 1024:
        return f"{kbps / 1024:.0f}M"
    return f"{kbps:.0f}K"


def fmt_short_mem(mb: float) -> str:
    if mb >= 1024:
        return f"{mb / 1024:.1f}G"
    if mb >= 1:
        return f"{mb:.0f}M"
    return f"{mb * 1024:.0f}K"


def draw_meter(
    cv: Canvas, y: int, x: int, width: int, pct: float | None, grad: tuple[str, str, str] = GRAD_CPU
) -> None:
    """btop meter: squares up to pct coloured along a 3-step gradient (`grad`), dim squares after."""
    if width <= 0:
        return
    if pct is None:
        cv.put(y, x, "·" * width, "dim")
        return
    filled = int(round(max(0.0, min(100.0, pct)) / 100.0 * width))
    for i in range(width):
        if i >= filled:
            cv.put(y, x + i, METER_CHAR, "meter_empty")
            continue
        pos = (i + 1) / width
        cv.put(y, x + i, METER_CHAR, grad[0] if pos <= 0.5 else (grad[1] if pos <= 0.8 else grad[2]))


def draw_graph(
    cv: Canvas, y: int, x: int, height: int, width: int, values: Iterable[float], max_val: float = 100.0,
    styles: tuple[str, str, str] = ("ok", "warn", "bad"), downward: bool = False,
) -> None:
    """Multi-row block graph, newest sample on the right. `downward` hangs bars from the top (btop upload)."""
    if height <= 0 or width <= 0:
        return
    vals = list(values)[-width:]
    top = max(max_val, 1e-9)
    offset = width - len(vals)
    for col, v in enumerate(vals):
        units = max(0.0, min(1.0, _safe_num(v, 0.0) / top)) * height * 8
        for row in range(height):  # row 0 = baseline
            idx = int(round(max(0.0, min(8.0, units - row * 8))))
            if idx <= 0:
                continue
            frac = (row + 1) / height
            style = styles[0] if frac <= 0.5 else (styles[1] if frac <= 0.8 else styles[2])
            if downward:
                cv.put(y + row, x + offset + col, "█" if idx >= 6 else "▀", style)
            else:
                cv.put(y + height - 1 - row, x + offset + col, GRAPH_CHARS[idx], style)


def sparkline(values: Iterable[float], width: int, max_val: float = 100.0) -> str:
    vals = list(values)[-width:] if width > 0 else []
    top = max(max_val, 1e-9)
    chars = [GRAPH_CHARS[max(1, int(round(max(0.0, min(1.0, _safe_num(v, 0.0) / top)) * 8)))] for v in vals]
    return ("·" * (width - len(chars))) + "".join(chars)


def _lr(cv: Canvas, y: int, x: int, w: int, left: str, right: str, ls: str = "default", rs: str = "default") -> None:
    cv.put(y, x, left, ls, max_w=w)
    if right:
        cv.put(y, x + max(len(left) + 1, w - len(right)), right, rs, max_w=max(0, w - len(left) - 1))


def _scope(ms: list[dict[str, Any]], ui: UIState) -> list[dict[str, Any]]:
    if ui.focus:
        picked = [m for m in ms if m["id"] == ui.focus]
        if picked:
            return picked
        ui.focus = ""
    return ms


# ---------------------------------------------------------------------------
# ¹cpu
# ---------------------------------------------------------------------------


def _core_lines(scope: list[dict[str, Any]], model: TopModel) -> list[tuple[str, Any]]:
    """Per phone: a header line, then its cores as (label, history, value) cells."""
    out: list[tuple[str, Any]] = []
    for m in scope:
        if len(scope) > 1:  # with one phone focused, the CPU line above already is that phone
            out.append(("node", m))
        if not m["online"]:
            continue
        if not m["per_core"]:
            out.append(("note", "  per-core usage not reported"))
            continue
        hist = model.cores.get(m["id"]) or []
        cells = [(f"C{i}", list(hist[i].values) if i < len(hist) else [v], v) for i, v in enumerate(m["per_core"])]
        out.append(("cells", (m, cells)))
    return out


def _fit_core_lines(lines: list[tuple[str, Any]], avail: int, inner_w: int) -> list[tuple[str, Any]]:
    """Lay cores out in as many columns as fit; fall back to one-line strips, then to headers only."""
    if avail <= 0:
        return []
    for min_cell in (20, 15, 12):
        cols = max(1, inner_w // min_cell)
        out: list[tuple[str, Any]] = []
        for kind, payload in lines:
            if kind == "cells":
                cells = payload[1]
                for i in range(0, len(cells), cols):
                    out.append(("cores", (cols, cells[i:i + cols])))
            else:
                out.append((kind, payload))
        if len(out) <= avail:
            return out
    strips = [("strip", (p[0], [c[2] for c in p[1]])) if k == "cells" else (k, p) for k, p in lines]
    if len(strips) <= avail:
        return strips
    headers = [x for x in lines if x[0] == "node"]
    if len(headers) <= avail:
        return headers
    # Not even one line per phone: pack "name cpu%" for every phone into the lines we have
    cells = []
    for _k, m in headers:
        cpu = f"{m['cpu']:.0f}%" if m["cpu"] is not None else ("off" if not m["online"] else "-")
        cells.append(f"{m['id'][:10]} {cpu}")
    packed: list[tuple[str, Any]] = []
    line = ""
    for idx, cell in enumerate(cells):
        rest = len(cells) - idx
        if line and len(line) + len(cell) + 2 > inner_w:
            if len(packed) + 1 >= avail:  # last line: say how many phones did not fit
                line = f"{line}  +{rest}" if len(line) + len(str(rest)) + 3 <= inner_w else line
                break
            packed.append(("note", line))
            line = ""
        line = f"{line}  {cell}" if line else cell
    if line:
        packed.append(("note", line))
    return packed


def preset_label(ui: UIState) -> str:
    """Index of the btop-style preset matching the visible boxes, or "*" for a custom mix."""
    for idx, preset in enumerate(PRESETS):
        if set(preset) == ui.boxes:
            return str(idx)
    return "*"


def draw_cpu_box(
    cv: Canvas, y: int, h: int, w: int, model: TopModel, ms: list[dict[str, Any]], ui: UIState,
    updated: float, error: str,
) -> None:
    cv.box(y, 0, h, w, "cpu", style="border_cpu", num=BOX_NUM["cpu"])
    scope = _scope(ms, ui)
    comb = combined_metrics(scope)
    # Top border like btop: menu, preset, focus, clock (centered), battery meter, "- 2000ms +"
    x = 6
    if w >= 70:
        x = cv.label(y, x, "menu", "default", hot="m")
        x = cv.label(y, x, f"preset {preset_label(ui)}", "default", hot="p")
    x = cv.label(y, x, ui.focus or "all phones", "accent")
    clock = time.strftime("%H:%M:%S", time.localtime(updated or time.time()))
    cx = max(x + 1, (w - len(clock)) // 2)
    cv.put(y, cx, clock, "bold")
    if error:
        rtxt, rstyle = "! " + error[:40], "bad"
    elif ui.paused:
        rtxt, rstyle = "paused", "warn"
    else:
        rtxt, rstyle = f"{ui.interval * 1000:.0f}ms", "bold"
    rx = max(cx + len(clock) + 2, w - len(rtxt) - 8)
    nx = cv.put(y, rx, "┐", "border_cpu")
    nx = cv.put(y, nx, "- ", "hotkey")
    nx = cv.put(y, nx, rtxt, rstyle)
    nx = cv.put(y, nx, " +", "hotkey")
    cv.put(y, nx, "┌", "border_cpu")
    if comb["battery_pct"] is not None:
        bat_txt = f"BAT {comb['battery_pct']:3d}% "
        bx = rx - len(bat_txt) - 13
        if bx > cx + len(clock) + 1:
            nx = cv.put(y, bx, "┐", "border_cpu")
            nx = cv.put(y, nx, bat_txt, "default")
            draw_meter(cv, y, nx, 10, float(comb["battery_pct"]))
            cv.put(y, nx + 10, "┌", "border_cpu")
    iy, ih = y + 1, h - 2
    if ih <= 1:
        return
    panel_w = min(w - 4, max(34, int(w * 0.42)))
    show_graph = w - panel_w - 4 >= 16
    if not show_graph:
        panel_w = w - 2
    px = w - panel_w - 1
    title = scope[0]["cpu_model"] if (len(scope) == 1 and scope[0]["cpu_model"]) else (
        f"{comb['online_count']}/{comb['total_count']} phones · {comb['cores']} cores")
    freq = f"{comb['cpu_freq_mhz'] / 1000:.1f} GHz" if comb["cpu_freq_mhz"] else ""
    cv.box(iy, px, ih, panel_w, style="border_cpu")
    cv.put(iy, px + 2, title, "title", max_w=panel_w - len(freq) - 6)
    if freq:
        cv.put(iy, px + panel_w - len(freq) - 2, freq, "default")
    inner_x, inner_w, inner_h = px + 1, panel_w - 2, ih - 2
    row = iy + 1
    if inner_h >= 1:
        temp = comb["cpu_temp_c"]
        tail = f"{comb['cpu']:4.0f}%" if comb["cpu"] is not None else "  n/a"
        temp_txt = f" {temp:3.0f}°C" if temp is not None else ""
        meter_w = max(4, inner_w - 4 - len(tail) - len(temp_txt) - 1)
        cv.put(row, inner_x, "CPU ", "bold")
        draw_meter(cv, row, inner_x + 4, meter_w, comb["cpu"])
        cv.put(row, inner_x + 4 + meter_w, tail, _level_style(comb["cpu"] or 0.0))
        if temp_txt:
            cv.put(row, inner_x + inner_w - len(temp_txt), temp_txt, _temp_style(temp))
        row += 1
    reserve = 1 if inner_h >= 4 else 0  # load average line
    last_row = iy + inner_h - reserve  # last usable row (inclusive)
    for kind, payload in _fit_core_lines(_core_lines(scope, model), last_row - row + 1, inner_w):
        if row > last_row:
            break
        if kind == "node":
            m = payload
            name = m["id"][: max(4, inner_w - 22)]
            cv.put(row, inner_x, name, "accent" if m["online"] else "bad")
            if m["online"]:
                mw = max(3, min(12, inner_w - len(name) - 14))
                draw_meter(cv, row, inner_x + len(name) + 1, mw, m["cpu"])
                state = f"{m['cpu']:4.0f}%" if m["cpu"] is not None else "  n/a"
                cv.put(row, inner_x + len(name) + 1 + mw, state, _level_style(m["cpu"] or 0.0))
                temp = m["cpu_temp_c"] if m["cpu_temp_c"] is not None else m["temp_c"]
                if temp is not None:
                    t_txt = f"{temp:3.0f}°C"
                    cv.put(row, inner_x + inner_w - len(t_txt), t_txt, _temp_style(temp))
            else:
                cv.put(row, inner_x + inner_w - 7, "offline", "bad")
        elif kind == "cores":
            cols, cells = payload
            col_w = inner_w // cols
            for c, (label, series, val) in enumerate(cells):
                ccx = inner_x + c * col_w
                bar_w = max(1, col_w - 4 - 7)  # label, sparkline, " 100%", one space gap
                cv.put(row, ccx, label.ljust(4), "dim")
                cv.put(row, ccx + 4, sparkline(series, bar_w), _level_style(val))
                cv.put(row, ccx + 4 + bar_w, f"{val:5.0f}%", _level_style(val))
        elif kind == "strip":
            m, vals = payload
            head = f"  {len(vals)}c "
            cv.put(row, inner_x, head, "dim")
            cv.put(row, inner_x + len(head), "".join(GRAPH_CHARS[max(1, int(round(v / 100 * 8)))] for v in vals),
                   "cyan", max_w=inner_w - len(head))
        elif kind == "note":
            cv.put(row, inner_x, payload, "dim", max_w=inner_w)
        row += 1
    if reserve:
        _lr(cv, iy + inner_h, inner_x, inner_w, "", "Load avg: " + " ".join(f"{v:.2f}" for v in comb["load"]))
    if show_graph:
        gx, gw = 2, px - 3
        series = model.cpu.get(ui.focus or CLUSTER_KEY)
        draw_graph(cv, iy, gx, ih - 1, gw, series.values if series else [], 100.0)
        foot = (f"up {_format_uptime(comb['uptime_sec'])}   " if comb["uptime_sec"] else "") + (
            f"{comb['online_count']}/{comb['total_count']} phones online")
        cv.put(iy + ih - 1, gx, foot, "dim", max_w=gw)


# ---------------------------------------------------------------------------
# ²mem + disks
# ---------------------------------------------------------------------------


MEM_GRAD = {"Used:": GRAD["used"], "Available:": GRAD["avail"], "Cached:": GRAD["cached"], "Free:": GRAD["free"],
            "Swap:": GRAD["used"]}


def draw_mem_box(cv: Canvas, y: int, x: int, h: int, w: int, ms: list[dict[str, Any]], ui: UIState) -> None:
    cv.box(y, x, h, w, "mem", style="border_mem", num=BOX_NUM["mem"])
    c = combined_metrics(_scope(ms, ui))
    ix, iw, iy, ih = x + 1, w - 2, y + 1, h - 2
    tot = c["mem_total_mb"]
    rows = [
        ("Total:", fmt_mb(tot) if tot else "n/a", None),
        ("Used:", fmt_mb(c["mem_used_mb"]), _pct(c["mem_used_mb"], tot)),
        ("Available:", fmt_mb(c["mem_avail_mb"]), _pct(c["mem_avail_mb"], tot)),
        ("Cached:", fmt_mb(c["mem_cached_mb"]), _pct(c["mem_cached_mb"], tot) if c["mem_cached_mb"] is not None else None),
        ("Free:", fmt_mb(c["mem_free_mb"]), _pct(c["mem_free_mb"], tot) if c["mem_free_mb"] is not None else None),
        ("Swap:", (fmt_mb(c["swap_used_mb"]) + " / " + fmt_mb(c["swap_total_mb"])) if c["swap_total_mb"] else "none",
         _pct(c["swap_used_mb"], c["swap_total_mb"]) if c["swap_total_mb"] else None),
    ]
    two_line = ih >= len(rows) * 2 - 1
    row = iy
    for label, value, pct in rows:
        if row >= iy + ih:
            break
        grad = MEM_GRAD.get(label, GRAD["used"])
        if two_line or label == "Total:":
            _lr(cv, row, ix, iw, label, value, "bold" if label == "Total:" else "default")
            row += 1
            if label == "Total:" or row >= iy + ih:
                continue
            cv.put(row, ix + 1, f"{pct:3.0f}%" if pct is not None else "n/a", "default")
            draw_meter(cv, row, ix + 6, max(3, iw - 7), pct, grad)
        else:  # one line per row: label, meter, value
            cv.put(row, ix, label, "default")
            mw = max(3, iw - 11 - len(value) - 1)
            draw_meter(cv, row, ix + 11, mw, pct, grad)
            cv.put(row, ix + iw - len(value), value, "default")
        row += 1


def draw_disks_box(cv: Canvas, y: int, x: int, h: int, w: int, ms: list[dict[str, Any]], ui: UIState) -> None:
    cv.box(y, x, h, w, "disks", style="border_mem")
    if w > 12:
        cv.put(y, x + w - 5, "io", "dim")
    scope = _scope(ms, ui)
    ix, iw, iy, ih = x + 1, w - 2, y + 1, h - 2
    entries = [(m["id"], d) for m in scope for d in m["disks"]]
    if not entries:
        cv.put(iy, ix, "no disks reported", "dim", max_w=iw)
        return
    two_line = ih >= len(entries) * 2
    row = iy
    for nid, d in entries:
        if row >= iy + ih:
            break
        name = d["mount"] if len(scope) == 1 else f"{nid}:{d['mount']}"
        pct = d["pct"]
        if two_line:
            io = ""
            if d["read_kbps"] is not None or d["write_kbps"] is not None:
                io = f"▲{fmt_short_rate(d['read_kbps'])} ▼{fmt_short_rate(d['write_kbps'])}  "
            right = io + fmt_gb(d["total_gb"])
            if len(name) + len(right) + 1 > iw:  # the name matters more than the IO rates
                right = fmt_gb(d["total_gb"])
            _lr(cv, row, ix, iw, name[: max(4, iw - len(right) - 1)], right, "bold")
            row += 1
            if row < iy + ih:
                used_txt = f"Used: {pct:3.0f}%" if pct is not None else "Used:  n/a"
                used_sz = fmt_gb(d["used_gb"])
                cv.put(row, ix, used_txt)
                mw = max(3, iw - len(used_txt) - len(used_sz) - 2)
                draw_meter(cv, row, ix + len(used_txt) + 1, mw, pct, GRAD["used"])
                cv.put(row, ix + iw - len(used_sz), used_sz)
                row += 1
        else:
            pct_txt = f"{pct:4.0f}%" if pct is not None else "  n/a"
            mw = max(3, min(12, iw - len(pct_txt) - 10))
            cv.put(row, ix, name[: max(4, iw - mw - len(pct_txt) - 2)], "bold")
            draw_meter(cv, row, ix + iw - mw - len(pct_txt), mw, pct, GRAD["used"])
            cv.put(row, ix + iw - len(pct_txt), pct_txt, "default")
            row += 1


# ---------------------------------------------------------------------------
# ³net
# ---------------------------------------------------------------------------


def net_options(ms: list[dict[str, Any]], ui: UIState) -> list[tuple[str, str]]:
    """(key, label) choices for the net box: all phones, then each phone and each of its interfaces."""
    opts: list[tuple[str, str]] = [] if ui.focus else [(ALL_NET, "all phones")]
    for m in _scope(ms, ui):
        if not m["online"]:
            continue
        opts.append((m["id"], m["id"] + " (all)"))
        for i in m["ifaces"]:
            opts.append((f"{m['id']}:{i['name']}", f"{m['id']}:{i['name']}"))
    return opts or [(ALL_NET, "all phones")]


def draw_net_box(cv: Canvas, y: int, x: int, h: int, w: int, model: TopModel, ms: list[dict[str, Any]], ui: UIState) -> None:
    cv.box(y, x, h, w, "net", style="border_net", num=BOX_NUM["net"])
    opts = net_options(ms, ui)
    keys = [k for k, _ in opts]
    if ui.net_sel not in keys:
        ui.net_sel = keys[0]
    label = dict(opts)[ui.net_sel][: max(6, w - 40)]
    lx = max(x + 8, x + w - len(label) - 10)
    if w >= 60:  # btop's net toggles, left of the interface selector
        tx = lx - len("sync") - len("auto") - len("zero") - 6
        tx = cv.label(y, tx, "sync", "bold" if ui.net_sync else "dim", hot="y")
        tx = cv.label(y, tx, "auto", "bold" if ui.net_auto else "dim", hot="a")
        cv.label(y, tx, "zero", "default", hot="z")
    nx = cv.put(y, lx, "┐", "border_net")
    nx = cv.put(y, nx, "<b", "hotkey")
    nx = cv.put(y, nx, f" {label} ", "bold")
    nx = cv.put(y, nx, "n>", "hotkey")
    cv.put(y, nx, "┌", "border_net")
    ix, iw, iy, ih = x + 1, w - 2, y + 1, h - 2
    if ih <= 0:
        return
    pair = model.net.get(ui.net_sel)
    if pair is None or not pair[0].values:
        cv.put(iy, ix + 1, "network rate not reported", "dim", max_w=iw)
        return
    down, up = pair
    info_w = 26 if iw >= 56 else 0
    gw = iw - info_w
    half = max(1, ih // 2)

    def scale(series: Series) -> float:
        visible = list(series.values)[-gw:]
        return max(visible + [1.0]) if ui.net_auto else max(series.peak, 1.0)

    d_scale, u_scale = scale(down), scale(up)
    if ui.net_sync:
        d_scale = u_scale = max(d_scale, u_scale)
    draw_graph(cv, iy, ix, half, gw, down.values, d_scale, styles=GRAD["down"])
    draw_graph(cv, iy + half, ix, ih - half, gw, up.values, u_scale, styles=GRAD["up"], downward=True)
    cv.put(iy, ix, fmt_short_rate(d_scale), "dim")
    if ih - half >= 2:
        cv.put(iy + ih - 1, ix, fmt_short_rate(u_scale), "dim")
    tot = model.net_total(ui.net_sel)
    if info_w:
        lines = [
            ("download", "", "title"),
            ("▼ " + fmt_rate(down.values[-1]), "", "default"),
            ("▼ Top:", fmt_rate(down.peak), "default"),
            ("▼ Total:", fmt_mb(tot[0]) if tot else "n/a", "default"),
            ("▲ " + fmt_rate(up.values[-1]), "", "default"),
            ("▲ Top:", fmt_rate(up.peak), "default"),
            ("▲ Total:", fmt_mb(tot[1]) if tot else "n/a", "default"),
            ("upload", "", "title"),
        ]
        if ih < len(lines):
            lines = [ln for ln in lines if ln[2] != "title"][:ih]
        top = iy + max(0, (ih - len(lines)) // 2)
        bx = ix + gw + 1
        for i, (left, right, style) in enumerate(lines):
            _lr(cv, top + i, bx, info_w - 2, left, right, style, style)
    else:
        _lr(cv, iy + ih - 1, ix + 5, gw - 6, "▼" + fmt_rate(down.values[-1]), "▲" + fmt_rate(up.values[-1]), "down3", "up3")


# ---------------------------------------------------------------------------
# ⁴proc
# ---------------------------------------------------------------------------


def proc_rows(ms: list[dict[str, Any]], ui: UIState) -> list[dict[str, Any]]:
    """Process rows of the phones in scope, filtered and sorted like btop."""
    rows: list[dict[str, Any]] = []
    for m in _scope(ms, ui):
        cores = max(1, m["cores"])
        for p in m["processes"]:
            cpu = max(0.0, _safe_num(p.get("cpu_pct"), 0.0))
            rows.append(
                {
                    "node": m["id"],
                    "pid": _safe_int(p.get("pid"), 0),
                    "program": _clean_term_text(p.get("name", "?"), 32),
                    "command": _clean_term_text(p.get("command") or p.get("name") or "", 200),
                    "threads": _safe_int(p.get("threads"), 0) if p.get("threads") is not None else None,
                    "user": _clean_term_text(p.get("user") or "", 16),
                    "mem_mb": _num_or_none(p.get("mem_mb"), 0, 1e9),
                    "mem_pct": max(0.0, _safe_num(p.get("mem_pct"), 0.0)),
                    "cpu": cpu if ui.per_core else cpu / cores,
                }
            )
    q = ui.proc_filter.strip().lower()
    if q:
        rows = [r for r in rows if q in f"{r['node']} {r['program']} {r['command']} {r['user']} {r['pid']}".lower()]
    keys: dict[str, Callable[[dict[str, Any]], Any]] = {
        "cpu": lambda r: (r["cpu"], r["mem_pct"]),
        "mem": lambda r: (r["mem_mb"] if r["mem_mb"] is not None else r["mem_pct"], r["cpu"]),
        "threads": lambda r: (r["threads"] or 0, r["cpu"]),
        "pid": lambda r: r["pid"],
        "program": lambda r: r["program"].lower(),
        "user": lambda r: r["user"].lower(),
        "node": lambda r: r["node"],
    }
    numeric = ui.proc_sort in {"cpu", "mem", "threads"}
    rows.sort(key=keys.get(ui.proc_sort, keys["cpu"]), reverse=numeric != ui.proc_reverse)
    if ui.proc_tree:  # group by phone, keeping the chosen order inside each group
        order: dict[str, int] = {}
        for r in rows:
            order.setdefault(r["node"], len(order))
        rows.sort(key=lambda r: order[r["node"]])
    return rows


def _service_rows(ms: list[dict[str, Any]], ui: UIState) -> list[tuple[str, ...]]:
    out = []
    for m in _scope(ms, ui):
        for s in m["services"]:
            out.append(
                (
                    m["id"],
                    _clean_term_text(s.get("name", "?"), 28),
                    _clean_term_text(s.get("status", "?"), 14),
                    _clean_term_text(str(s.get("adapter", "")), 14),
                    str(_safe_int(s.get("restarts"), 0)),
                    _format_uptime(_safe_int(s.get("uptime_sec"), 0)),
                )
            )
    q = ui.proc_filter.strip().lower()
    return [r for r in out if not q or q in " ".join(r).lower()]


def _job_rows(jobs: list[dict[str, Any]], ui: UIState) -> list[tuple[str, ...]]:
    out = []
    for nj in jobs:
        nid = _clean_term_text(nj.get("node_id", ""), 20)
        if ui.focus and nid != ui.focus:
            continue
        for j in nj.get("active") or []:
            if not isinstance(j, dict):
                continue
            text_lines = str(j.get("last_output") or j.get("command") or "").strip().splitlines()
            out.append((nid, _clean_term_text(j.get("job_id", "?"), 24), f"{_safe_int(j.get('running_sec'), 0)}s",
                        _clean_term_text(text_lines[-1] if text_lines else "", 200)))
    return out


def draw_proc_box(
    cv: Canvas, y: int, x: int, h: int, w: int, ms: list[dict[str, Any]], jobs: list[dict[str, Any]], ui: UIState
) -> None:
    title = "proc" if ui.proc_view == "procs" else ui.proc_view
    cv.box(y, x, h, w, title, style="border_proc", num=BOX_NUM["proc"])
    tx = x + 2 + len(BOX_NUM["proc"]) + len(title)
    if ui.proc_filter:
        tx = cv.label(y, tx, ui.proc_filter[: max(6, w // 4)], "warn")
    else:
        tx = cv.label(y, tx, "filter", "default", hot="f")
    if ui.proc_view == "procs":
        flags = [("per-core", "c", ui.per_core), ("reverse", "r", ui.proc_reverse), ("tree", "e", ui.proc_tree)]
        sort_lbl = f"← {ui.proc_sort} →"
        need = sum(len(t) + 2 for t, _, _ in flags) + len(sort_lbl) + 2
        rx = x + w - need - 2
        if rx > tx + 1:
            for text, hot, on in flags:
                rx = cv.label(y, rx, text, "bold" if on else "dim", hot=hot)
            cv.label(y, rx, sort_lbl, "default")
    ix, iw, iy, ih = x + 1, w - 2, y + 1, h - 2
    if ih <= 1:
        return
    multi = len(_scope(ms, ui)) > 1
    if ui.proc_view == "services":
        rows_s = _service_rows(ms, ui)
        cv.put(iy, ix, f"{'Node:':<12} {'Service:':<22} {'Status:':<14} {'Adapter:':<14} {'Rst:':>4} {'Up:':>7}", "bold", max_w=iw)
        if not rows_s:
            cv.put(iy + 1, ix, "no managed services reported (deploy one: pc apps deploy <name>)", "dim", max_w=iw)
        for i, (nid, name, st, ad, rs, up) in enumerate(rows_s[: ih - 1]):
            style = "ok" if st == "running" else ("warn" if st in {"thermal_paused", "restarting", "starting"} else "bad")
            left = f"{nid[:12]:<12} {name[:22]:<22} "
            cv.put(iy + 1 + i, ix, left, "default", max_w=iw)
            cv.put(iy + 1 + i, ix + len(left), f"{st:<14} {ad:<14} {rs:>4} {up:>7}", style, max_w=max(0, iw - len(left)))
        return
    if ui.proc_view == "jobs":
        rows_j = _job_rows(jobs, ui)
        cv.put(iy, ix, f"{'Node:':<12} {'Job:':<22} {'Time:':>6}  Output:", "bold", max_w=iw)
        if not rows_j:
            cv.put(iy + 1, ix, "no running jobs (press x to run one, or `pc run <command>`)", "dim", max_w=iw)
        for i, (nid, jid, secs, out_line) in enumerate(rows_j[: ih - 1]):
            cv.put(iy + 1 + i, ix, f"{nid[:12]:<12} {jid[:22]:<22} {secs:>6}  {out_line}", "default", max_w=iw)
        return
    rows = proc_rows(ms, ui)
    # Columns drop out from the right-hand side as the box narrows (like btop)
    cols: list[tuple[str, int, str]] = []
    if multi and not ui.proc_tree:
        cols.append(("node", 10, "<"))
    cols += [("pid", 7, ">"), ("program", 15, "<")]
    tail = [("threads", 8, ">"), ("user", 9, "<"), ("mem", 6, ">"), ("cpu", 6, ">")]
    while len(tail) > 2 and sum(c[1] + 1 for c in cols + tail) + 20 > iw:
        tail.pop(0)  # keep Command at least 20 wide: drop Threads, then User
    cmd_w = iw - sum(c[1] + 1 for c in cols + tail)
    if cmd_w >= 10:
        cols.append(("command", cmd_w - 1, "<"))
    cols += tail
    titles = {"node": "Node:", "pid": "Pid:", "program": "Program:", "command": "Command:", "threads": "Threads:",
              "user": "User:", "mem": "MemB", "cpu": "Cpu%"}
    hx = ix
    for key, cw, align in cols:
        cv.put(iy, hx, f"{titles[key][:cw]:{align}{cw}}", "hotkey" if key == ui.proc_sort else "bold")
        hx += cw + 1
    if not rows:
        msg = "no processes match the filter" if ui.proc_filter else "no process list reported (needs `ps` on the phone)"
        cv.put(iy + 1, ix, msg, "dim", max_w=iw)
        return
    body_h = ih - 1
    display: list[Any] = []
    last_node = None
    for r in rows:
        if ui.proc_tree and r["node"] != last_node:
            display.append(r["node"])
            last_node = r["node"]
        display.append(r)
    proc_idx = [i for i, d in enumerate(display) if isinstance(d, dict)]
    ui.proc_sel = max(0, min(ui.proc_sel, len(proc_idx) - 1))
    sel_line = proc_idx[ui.proc_sel]
    start = max(0, min(sel_line - body_h // 2, len(display) - body_h))
    for row_i, item in enumerate(display[start:start + body_h]):
        cy = iy + 1 + row_i
        if isinstance(item, str):
            count = sum(1 for d in rows if d["node"] == item)
            cv.put(cy, ix, f"▼ {item}  ({count} processes)", "accent", max_w=iw)
            continue
        selected = (start + row_i) == sel_line
        if selected:
            cv.fill(cy, ix, iw, " ", "sel")
        hx = ix
        for key, cw, align in cols:
            if key == "cpu":
                val, style = f"{item['cpu']:.1f}", _level_style(item["cpu"], 30.0, 70.0)
            elif key == "mem":
                val = fmt_short_mem(item["mem_mb"]) if item["mem_mb"] is not None else f"{item['mem_pct']:.1f}%"
                style = "default"
            elif key == "threads":
                val, style = ("" if item["threads"] is None else str(item["threads"])), "default"
            elif key == "program":
                val, style = ("  " if ui.proc_tree else "") + item["program"], "default"
            else:
                val, style = str(item[key]), ("dim" if key in {"user", "command"} else "default")
            cv.put(cy, hx, f"{val[:cw]:{align}{cw}}", "sel" if selected else style)  # btop: whole row white on dark red
            hx += cw + 1


# ---------------------------------------------------------------------------
# Help / overlays / bottom line
# ---------------------------------------------------------------------------

HELP_LINES = [
    ("Tab  Shift+Tab", "focus one phone (or all phones) in every box"),
    ("1 2 3 4", "show / hide the cpu, mem, net and proc boxes"),
    ("↑ ↓  PgUp PgDn", "select a process"),
    ("← →", "change the process sort column"),
    ("r", "reverse the sort order"),
    ("f", "filter processes (Esc clears)"),
    ("e", "tree: group processes by phone"),
    ("c", "per-core cpu% (100% = one core) or share of the phone"),
    ("v", "proc box: processes, services, jobs"),
    ("b  n", "previous / next network interface"),
    ("a  y  z", "net: auto scale, sync scale, zero Top and Total"),
    ("p  P", "next / previous layout preset"),
    ("+  -", "slower / faster updates (100 ms steps)"),
    ("x", "run a command (focused phone, or auto-route)"),
    ("X", "run a command on all ready phones"),
    ("C", "cancel the focused phone's running job"),
    ("s", "SSH to the focused phone"),
    ("t  T", "cycle transport mode / probe USB + Wi-Fi"),
    ("Space", "pause / resume updates"),
    ("m  ?  F1", "this menu        Esc  close it / clear the filter"),
    ("q", "quit"),
]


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
    cv.box(y, x, height, width, title, style="border_proc")
    for i, (k, v) in enumerate(rows[: height - 2]):
        if v:
            cv.put(y + 1 + i, x + 2, k.ljust(key_w), "hotkey", max_w=width - 4)
            cv.put(y + 1 + i, x + 4 + key_w, v, "default", max_w=width - 6 - key_w)
        else:
            cv.put(y + 1 + i, x + 2, k, "default", max_w=width - 4)


_RADIO_CACHE: dict[str, Any] = {"sig": None, "text": ""}


def radio_summary() -> str:
    """Short state of the USB radios shared by `pc serial-bridge` on this machine ("" when there are none).

    Re-read only when the bridge list or its status file changes, so a frame costs two stat() calls.
    """
    try:
        from . import serial_bridge as sb
    except ImportError:
        return ""
    sig = []
    for path in (sb.default_state_file(), sb.default_status_file()):
        try:
            st = path.stat()
            sig.append((st.st_mtime_ns, st.st_size))
        except OSError:
            sig.append(None)
    if sig == _RADIO_CACHE["sig"]:
        return str(_RADIO_CACHE["text"])
    try:
        bridges = sb.load_bridges()
    except (OSError, ValueError):
        bridges = []
    text = ""
    if bridges:
        live = sb.read_status()
        parts = []
        for b in bridges:
            st = live["bridges"].get(b.name) or {}
            if not live["running"]:
                state = "not served"
            elif not st.get("plugged"):
                state = "unplugged"
            elif st.get("client"):
                state = "in use"
            else:
                state = "ready"
            parts.append(f"{b.name} {state}")
        text = "radios: " + ", ".join(parts)
    _RADIO_CACHE.update(sig=sig, text=text)
    return text


ATTENTION_EVERY_SEC = 30.0


def refresh_attention(ui: UIState, controller: Any, summary: dict[str, Any]) -> None:
    """Count what the dashboard's Needs attention list shows (checked every 30 s, not every frame)."""
    try:
        from .attention import gather, summary_line

        nodes = [n for n in (summary.get("nodes") or []) if n.get("role") != "master"]
        items = gather(controller, nodes=nodes)
    except Exception:  # pc top keeps running without the count
        return
    ui.attention = summary_line(items)
    ui.attention_bad = any(i["severity"] == "bad" for i in items)


def draw_bottom_line(cv: Canvas, ui: UIState) -> None:
    """Prompt, or key hints drawn into the bottom border like btop's border labels."""
    y = cv.h - 1
    if ui.prompt:
        cv.fill(y, 0, cv.w, " ", "default")
        x = cv.put(y, 1, ui.prompt, "hotkey")
        cv.put(y, x, ui.prompt_text + "▏", "bold", max_w=cv.w - x - 1)
        return
    hint = "? help  Tab phone  q quit"
    if cv.w > len(hint) + 12:
        cv.label(y, cv.w - len(hint) - 4, hint, "dim")
    room = cv.w - len(hint) - 12
    x = 2
    if ui.attention and room > 16:
        text = f"⚠ {ui.attention}: dashboard → Overview"
        if len(text) > room:
            text = f"⚠ {ui.attention}"[:room]
        cv.label(y, x, text, "bad" if ui.attention_bad else "warn")
        x += len(text) + 4
        room -= len(text) + 4
    radios = radio_summary()
    if radios and room > 16:
        if len(radios) > room:
            radios = radios[: room - 1] + "…"
        tone = "warn" if ("unplugged" in radios or "not served" in radios) else "dim"
        cv.label(y, x, radios, tone)


# ---------------------------------------------------------------------------
# Screen layout
# ---------------------------------------------------------------------------


def render_screen(model: TopModel, ui: UIState, width: int, height: int) -> Canvas:
    """Draw one full frame. Pure: reads the model, never touches the terminal."""
    cv = Canvas(width, height)
    with model.lock:
        summary = dict(model.summary)
        jobs = list(model.jobs)
        error = model.error
        updated = model.updated_at
        ms = [node_metrics(n) for n in (summary.get("nodes") or []) if isinstance(n, dict)]
        if ui.focus and ui.focus not in {m["id"] for m in ms}:
            ui.focus = ""
        if width < MIN_W or height < MIN_H:
            comb = combined_metrics(ms)
            cpu = f"cpu {comb['cpu']:.0f}%" if comb["cpu"] is not None else "cpu -"
            for i, line in enumerate([f"pc top needs {MIN_W}x{MIN_H}", f"(now {width}x{height})",
                                      f"{comb['online_count']}/{comb['total_count']} up {cpu}"][:height]):
                cv.put(i, 0, line, "warn" if i == 0 else "default")
            return cv
        if not summary:
            cv.box(0, 0, height, width, "cpu", num=BOX_NUM["cpu"])
            cv.put(2, 3, "Waiting for the first health sample from your phones...", "dim")
            draw_bottom_line(cv, ui)
            return cv
        boxes = ui.boxes or {"proc"}
        wide = width >= 80 and height >= 22
        cpu_h = 0
        if "cpu" in boxes:
            scope = _scope(ms, ui)
            # borders (2) + inner panel borders (2) + CPU line + load line, then per phone a header and its core rows
            needed = sum((1 if len(scope) > 1 else 0) + (math.ceil(len(m["per_core"]) / 3) if m["per_core"] else (1 if m["online"] else 0))
                         for m in scope) + 6
            cpu_h = height if boxes == {"cpu"} else max(6, min(needed, int(height * (0.42 if wide else 0.34))))
            draw_cpu_box(cv, 0, cpu_h, width, model, ms, ui, updated, error)
        rest_y, rest_h = cpu_h, height - cpu_h
        if rest_h >= 4:
            left = [b for b in ("mem", "net") if b in boxes]
            has_proc = "proc" in boxes
            if wide:
                left_w = (width if not has_proc else max(40, int(width * 0.47))) if left else 0
                if left:
                    mem_h = rest_h if ("net" not in left or "mem" not in left) else max(6, int(rest_h * 0.56))
                    if "mem" in left:
                        mem_w = left_w // 2 if left_w >= 60 else left_w
                        draw_mem_box(cv, rest_y, 0, mem_h, mem_w, ms, ui)
                        if mem_w < left_w:
                            draw_disks_box(cv, rest_y, mem_w, mem_h, left_w - mem_w, ms, ui)
                    if "net" in left:
                        ny = rest_y + (mem_h if "mem" in left else 0)
                        nh = rest_h - (mem_h if "mem" in left else 0)
                        if nh >= 3:
                            draw_net_box(cv, ny, 0, nh, left_w, model, ms, ui)
                if has_proc and width - left_w >= 20:
                    draw_proc_box(cv, rest_y, left_w, rest_h, width - left_w, ms, jobs, ui)
            else:  # narrow or short terminal: stacked boxes
                stack_y = rest_y
                if "mem" in boxes and rest_h >= 10:
                    mh = min(8, max(4, rest_h // 3))
                    half = width // 2 if width >= 60 else width
                    draw_mem_box(cv, stack_y, 0, mh, half, ms, ui)
                    if half < width:
                        draw_disks_box(cv, stack_y, half, mh, width - half, ms, ui)
                    stack_y += mh
                if "net" in boxes and height - stack_y >= 9:
                    nh = min(6, (height - stack_y) // 3)
                    draw_net_box(cv, stack_y, 0, nh, width, model, ms, ui)
                    stack_y += nh
                if "proc" in boxes and height - stack_y >= 4:
                    draw_proc_box(cv, stack_y, 0, height - stack_y, width, ms, jobs, ui)
        draw_bottom_line(cv, ui)
        if ui.show_help:
            draw_overlay(cv, "menu · pc top keys (Esc closes)", HELP_LINES)
        elif ui.banner:
            draw_overlay(cv, "result (Esc closes)", ui.banner[: max(1, height - 6)])
    return cv


def cycle_focus(model: TopModel, ui: UIState, step: int) -> None:
    with model.lock:
        ids = [""] + [_clean_term_text(n.get("id", "?"), 24) or "?" for n in (model.summary.get("nodes") or []) if isinstance(n, dict)]
    pos = ids.index(ui.focus) if ui.focus in ids else 0
    ui.focus = ids[(pos + step) % len(ids)]
    ui.proc_sel = 0


def cycle_net(model: TopModel, ui: UIState, step: int) -> None:
    with model.lock:
        ms = [node_metrics(n) for n in (model.summary.get("nodes") or []) if isinstance(n, dict)]
    keys = [k for k, _ in net_options(ms, ui)]
    pos = keys.index(ui.net_sel) if ui.net_sel in keys else 0
    ui.net_sel = keys[(pos + step) % len(keys)]


def handle_key(key: Any, ui: UIState, model: TopModel, keys: Any = None) -> str:
    """Apply a navigation/view key. Returns "quit", "handled", or "" for action keys the caller runs."""

    def k(name: str) -> Any:
        return getattr(keys, name, f"<{name}>")

    if key in ("q", "Q", "\x03"):
        return "quit"
    if key in ("?", "h", "H", "m", "M", k("KEY_F1")):
        ui.show_help = not ui.show_help
        return "handled"
    if key == "\x1b":
        if ui.show_help or ui.banner:
            ui.show_help, ui.banner = False, []
        else:
            ui.proc_filter = ""
        return "handled"
    if ui.show_help:
        return "handled"
    if key in ("1", "2", "3", "4"):
        name = BOXES[int(key) - 1]
        ui.boxes = ui.boxes ^ {name} or {name}
    elif key == "\t":
        cycle_focus(model, ui, 1)
    elif key == k("KEY_BTAB"):
        cycle_focus(model, ui, -1)
    elif key in (k("KEY_UP"), "k"):
        ui.proc_sel = max(0, ui.proc_sel - 1)
    elif key in (k("KEY_DOWN"), "j"):
        ui.proc_sel += 1
    elif key == k("KEY_PPAGE"):
        ui.proc_sel = max(0, ui.proc_sel - 10)
    elif key == k("KEY_NPAGE"):
        ui.proc_sel += 10
    elif key == k("KEY_HOME"):
        ui.proc_sel = 0
    elif key in (k("KEY_LEFT"), k("KEY_RIGHT")):
        step = -1 if key == k("KEY_LEFT") else 1
        ui.proc_sort = PROC_SORTS[(PROC_SORTS.index(ui.proc_sort) + step) % len(PROC_SORTS)]
    elif key == "r":
        ui.proc_reverse = not ui.proc_reverse
    elif key == "e":
        ui.proc_tree = not ui.proc_tree
    elif key == "c":
        ui.per_core = not ui.per_core
    elif key == "v":
        ui.proc_view = PROC_VIEWS[(PROC_VIEWS.index(ui.proc_view) + 1) % len(PROC_VIEWS)]
    elif key == "b":
        cycle_net(model, ui, -1)
    elif key == "n":
        cycle_net(model, ui, 1)
    elif key in ("p", "P"):
        cur = preset_label(ui)
        idx = int(cur) if cur.isdigit() else -1
        idx = (idx + (1 if key == "p" else -1)) % len(PRESETS)
        ui.boxes = set(PRESETS[idx])
    elif key == "a":
        ui.net_auto = not ui.net_auto
    elif key == "y":
        ui.net_sync = not ui.net_sync
    elif key == "z":
        model.zero_net()
    elif key == " ":
        ui.paused = not ui.paused
    elif key == "+":  # btop: + / - change the update interval by 100 ms
        ui.interval = min(MAX_INTERVAL, round(ui.interval + 0.1, 1))
    elif key == "-":
        ui.interval = max(MIN_INTERVAL, round(ui.interval - 0.1, 1))
    else:
        return ""
    return "handled"


# ---------------------------------------------------------------------------
# Plain-text snapshot (`pc top --once`)
# ---------------------------------------------------------------------------

_ANSI_8 = {"black": 0, "red": 1, "green": 2, "yellow": 3, "blue": 4, "magenta": 5, "cyan": 6, "white": 7}


def _ansi(style: str) -> str:
    fg, _name, bold, bg = THEME.get(style, THEME["default"])
    parts = ["1"] if bold else []
    parts.append(f"38;5;{fg}")
    if bg is not None:
        parts.append(f"48;5;{bg}")
    return "\033[" + ";".join(parts) + "m"


_ANSI = {name: _ansi(name) for name in THEME}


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
            wait = max(0.05, self.ui.interval - (time.monotonic() - started))
            self.wake.wait(wait)
            self.wake.clear()


def _init_colors(curses: Any) -> dict[str, int]:
    """Curses attributes for every THEME style (256 colours, or the closest of the basic 8)."""
    attrs = {name: (curses.A_BOLD if bold else 0) for name, (_f, _n, bold, _b) in THEME.items()}
    attrs["dim"] |= curses.A_DIM
    attrs["hotkey"] |= curses.A_UNDERLINE
    attrs["sel"] = curses.A_REVERSE | curses.A_BOLD
    if not curses.has_colors():
        return attrs
    try:
        curses.start_color()
        curses.use_default_colors()
        default_bg = -1
    except curses.error:
        default_bg = curses.COLOR_BLACK
    rich = getattr(curses, "COLORS", 8) >= 256
    max_pairs = getattr(curses, "COLOR_PAIRS", 64)
    pair = 1
    for name, (fg256, name8, bold, bg256) in THEME.items():
        if pair >= max_pairs:
            break
        fg = fg256 if rich else _ANSI_8[name8]
        bg = (bg256 if rich else curses.COLOR_RED) if bg256 is not None else default_bg
        try:
            curses.init_pair(pair, fg, bg)
        except curses.error:
            continue
        attrs[name] = curses.color_pair(pair) | (curses.A_BOLD if bold else 0)
        if name == "meter_empty" and not rich:
            attrs[name] |= curses.A_DIM
        pair += 1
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
    ui = UIState(interval=max(MIN_INTERVAL, min(MAX_INTERVAL, float(refresh_sec))))

    checked = {"at": 0.0}

    def fetch() -> tuple[dict[str, Any], list[dict[str, Any]]]:
        if callable(getattr(controller, "cluster_summary_and_jobs", None)):
            summary, jobs = controller.cluster_summary_and_jobs()
        else:
            summary, jobs = controller.cluster_summary(), controller.get_all_jobs()
        if time.monotonic() - checked["at"] >= ATTENTION_EVERY_SEC:
            checked["at"] = time.monotonic()
            refresh_attention(ui, controller, summary)
        return summary, jobs

    poller = Poller(fetch, model, ui)
    poller.start()

    def _prompt(stdscr: Any, label: str, attrs: dict[str, int], live_filter: bool = False) -> str:
        ui.prompt, ui.prompt_text = label, (ui.proc_filter if live_filter else "")
        try:
            while True:
                h, w = stdscr.getmaxyx()
                if live_filter:
                    ui.proc_filter = ui.prompt_text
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
            _paint(stdscr, curses, render_screen(model, ui, w, h), attrs)
            try:
                key = stdscr.get_wch()
            except curses.error:
                continue
            if key == curses.KEY_RESIZE:
                continue
            res = handle_key(key, ui, model, curses)
            if res == "quit":
                return 0
            if res == "handled":
                if key in (" ", "-", "z"):
                    poller.wake.set()
                continue
            with model.lock:
                jobs = list(model.jobs)
            focus = ui.focus
            if key == "f":
                ui.proc_filter = _prompt(stdscr, "filter> ", attrs, live_filter=True)
            elif key in ("x", "X"):
                target = "all" if key == "X" else (focus or "auto")
                label = {"all": "Run on all ready phones> ", "auto": "Auto-route> "}.get(target, f"Run on {target}> ")
                cmd = _prompt(stdscr, label, attrs)
                if cmd:
                    ui.banner = [f"Running: {_clean_term_text(cmd, 120)} ..."]
                    hh, ww = stdscr.getmaxyx()
                    _paint(stdscr, curses, render_screen(model, ui, ww, hh), attrs)
                    try:
                        ui.banner = _run_command(controller, target, cmd, "top")
                    except Exception as exc:
                        ui.banner = [f"Command failed: {_clean_term_text(exc, 200)}"]
                    poller.wake.set()
            elif key == "C":
                if not focus:
                    ui.banner = ["Focus a phone first (Tab) to cancel its job."]
                    continue
                node_jobs = next((n for n in jobs if n.get("node_id") == focus), {})
                active = [j for j in (node_jobs.get("active") or []) if isinstance(j, dict)]
                if not active:
                    ui.banner = [f"No running job on {focus}."]
                    continue
                jid = str(active[0].get("job_id") or "")
                try:
                    res2 = controller.cancel_node_job(focus, jid)
                    ui.banner = [f"Cancel {jid} on {focus}: " + ("done" if res2.get("cancelled") else _clean_term_text(res2.get("error", "failed"), 120))]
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
                if not focus:
                    ui.banner = ["Focus a phone first (Tab) to open SSH."]
                    continue
                try:
                    with controller.config_lock:
                        node_cfg = controller.config.get_node(focus)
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
