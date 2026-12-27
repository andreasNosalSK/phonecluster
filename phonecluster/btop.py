"""btop for the whole phone cluster (`pc btop`, also `pc top`): one screen, laid out and coloured like btop.

    ╭─┐¹cpu┌──┐menu┌┐preset 0┌┐all phones┌────┐clock┌──────┐BAT▼ 60% ■■■■ phone┌- 2000ms +┌─╮
    │ total CPU, braille graph            ╭─┐5/6 phones · 40 cores┌────────────┐2.1 GHz┌╮   │
    ├───────total─▲▼─busiest phone────────┤CPU ■■■■■■■■■■■■■■■■■  19% ⣀⣀⣠⣀⣀  41°C        │   │
    │ busiest phone, hanging down         │phone-a   30%│C2 ⣀⣀⣠⣤  28%│C5 ⣀⣀⣀⣀   9%        │   │
    ╰─────────────────────────────────────╰──────────────────────────────────────────────╯───╯
    ╭─┐²mem┌────────┬─┐disks┌────┐io┌─╮╭─┐⁴proc┌┐filter┌────┐per-core┌┐reverse┌┐tree┌┐← cpu →┌─╮
    ├─Used:──6.4 GiB┼─phone-a:/data───┤│ Node:  Pid: Program:  Command:   User:  MemB      Cpu% ↑│
    ╭─┐³net┌──────┐sync┌┐auto┌┐zero┌┐←b all phones n→┌╮│ ...                                  █│
    │ download / upload graphs with rate, top and total ││ ...                                  ↓│
    ╰───────────────────────────────────────────────────╯╰┘↑ select ↓└┘info ↵└┘view└─────┘1/90└╯

Everything is cluster-wide by default: every core of every phone, memory and disks summed with a
per-phone breakdown, network for all phones or one interface, and the processes of all phones with a
node column. Tab focuses a single phone. Older workers that do not report per-core CPU, mounts,
interfaces or process details show "not reported" for that part.

`render_screen()` draws into a `Canvas` (one character + style per cell), so layouts are testable without
a terminal. `Terminal` paints only the cells that changed, in 24-bit, 256 or 16 colours or none, and with
braille, plain block or ASCII characters, whichever the terminal can show; it always puts the terminal
back on exit. A background thread polls the cluster so the UI never freezes on a slow phone. Stdlib only.
"""

from __future__ import annotations

import atexit
import codecs
import collections
import functools
import io
import locale
import logging
import math
import os
import re
import select
import signal
import subprocess
import sys
import threading
import time
import unicodedata
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from .tui import _clean_term_text, _format_uptime, _safe_int, _safe_num

CLUSTER_KEY = "__cluster__"
ALL_NET = "__all__"
METER_CHAR = "■"
MIN_W, MIN_H = 36, 10
HISTORY_LEN = 600  # a braille cell shows two samples
MIN_INTERVAL, MAX_INTERVAL = 0.1, 10.0  # seconds, like btop's 100 ms .. 10 s
IDLE_SEC = 10.0  # new data, a resize and a finished action wake the screen; without them nothing on it changes
BOXES = ("cpu", "mem", "net", "proc")
BOX_NUM = {"cpu": "¹", "mem": "²", "net": "³", "proc": "⁴"}
PROC_VIEWS = ("procs", "services", "jobs")
PRESETS: tuple[tuple[str, ...], ...] = (BOXES, ("cpu", "proc"), ("cpu", "mem", "net"))
PROC_SORTS = ("cpu", "mem", "threads", "pid", "program", "user", "node")

# ---------------------------------------------------------------------------
# Colours
# ---------------------------------------------------------------------------

# The colours of btop's default theme: style -> (text colour, 16-colour name, bold, background)
THEME: dict[str, tuple[str, str, bool, str | None]] = {
    "default": ("#cccccc", "white", False, None),
    "bold": ("#cccccc", "white", True, None),
    "title": ("#eeeeee", "bright white", True, None),
    "text": ("#eeeeee", "bright white", False, None),
    "hotkey": ("#b54040", "bright red", True, None),
    "dim": ("#808080", "bright black", False, None),
    "inactive": ("#404040", "bright black", False, None),
    "graph_text": ("#606060", "bright black", False, None),
    "meter_empty": ("#404040", "bright black", False, None),
    "div": ("#303030", "bright black", False, None),
    "border": ("#606060", "white", False, None),
    "border_cpu": ("#556d59", "green", False, None),
    "border_mem": ("#6c6c4b", "yellow", False, None),
    "border_net": ("#5c588d", "blue", False, None),
    "border_proc": ("#805252", "red", False, None),
    "sel": ("#eeeeee", "bright white", True, "#6a2f2f"),
    "proc_misc": ("#80d0a3", "green", False, None),
    "accent": ("#eeeeee", "bright white", True, None),
    "ok": ("#77ca9b", "green", False, None),
    "warn": ("#cbc06c", "yellow", False, None),
    "bad": ("#dc4c4c", "bright red", False, None),
}
# Three-step gradients; a style such as "cpu:73" is the colour 73% along one
GRADIENTS: dict[str, tuple[str, str, str]] = {
    "cpu": ("#77ca9b", "#cbc06c", "#dc4c4c"),
    "temp": ("#4897d4", "#5474e8", "#ff40b6"),
    "used": ("#592b26", "#d9626d", "#ff4769"),
    "avail": ("#4e3f0e", "#ffd77a", "#ffb814"),
    "cached": ("#163350", "#74e6fc", "#26c5ff"),
    "free": ("#384f21", "#b5e685", "#dcff85"),
    "down": ("#291f75", "#4f43a3", "#b0a9de"),
    "up": ("#620665", "#7d4180", "#dcafde"),
    "proc": ("#80d0a3", "#dcd179", "#d45454"),
}
_GRAD_16 = {
    "cpu": ("green", "yellow", "bright red"), "proc": ("green", "yellow", "bright red"),
    "temp": ("cyan", "blue", "magenta"), "used": ("red", "red", "bright red"),
    "avail": ("yellow", "yellow", "bright yellow"), "cached": ("blue", "cyan", "bright cyan"),
    "free": ("green", "green", "bright green"), "down": ("blue", "blue", "bright blue"),
    "up": ("magenta", "magenta", "bright magenta"),
}
_NAMES_16 = ("black", "red", "green", "yellow", "blue", "magenta", "cyan", "white")
FADE_TO = (0x40, 0x40, 0x40)  # processes far from the selected one fade towards this, like btop
BACKGROUND = (0, 0, 0)  # btop paints its own black background, so a light terminal stays readable


def _rgb(hexed: str) -> tuple[int, int, int]:
    return int(hexed[1:3], 16), int(hexed[3:5], 16), int(hexed[5:7], 16)


def _mix(a: tuple[int, int, int], b: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    return (round(a[0] + (b[0] - a[0]) * t), round(a[1] + (b[1] - a[1]) * t), round(a[2] + (b[2] - a[2]) * t))


@functools.lru_cache(maxsize=8192)
def style_colors(style: str) -> tuple[tuple[int, int, int], str, bool, tuple[int, int, int] | None]:
    """(text rgb, 16-colour name, bold, background rgb) of "name", "gradient:percent" or either plus "~fade"."""
    base, _, fade = style.partition("~")
    name, _, pos = base.partition(":")
    if pos:
        lo, mid, hi = (_rgb(c) for c in GRADIENTS[name])
        pct = max(0, min(100, int(pos)))
        rgb = _mix(lo, mid, pct / 50) if pct <= 50 else _mix(mid, hi, (pct - 50) / 50)
        name16, bold, bg = _GRAD_16[name][0 if pct < 50 else (1 if pct < 80 else 2)], False, None
    else:
        hexed, name16, bold, bg_hex = THEME[name]
        rgb, bg = _rgb(hexed), (_rgb(bg_hex) if bg_hex else None)
    if fade:
        amount = max(0, min(100, int(fade)))
        rgb = _mix(rgb, FADE_TO, amount / 100)
        name16 = "bright black" if amount > 75 else name16
    return rgb, name16, bold, bg


# Dark tints whose nearest palette entry is a plain grey: keep the tint instead
_TINTS_256 = {(0x55, 0x6D, 0x59): 65, (0x6C, 0x6C, 0x4B): 101, (0x5C, 0x58, 0x8D): 61, (0x80, 0x52, 0x52): 95,
              (0x6A, 0x2F, 0x2F): 88, (0xB5, 0x40, 0x40): 167}


def _to_256(rgb: tuple[int, int, int]) -> int:
    """The nearest colour of the xterm-256 palette (its 6x6x6 cube or its grey ramp)."""
    if rgb in _TINTS_256:
        return _TINTS_256[rgb]
    steps = (0, 95, 135, 175, 215, 255)
    cube = [min(range(6), key=lambda i: abs(steps[i] - c)) for c in rgb]
    grey = max(0, min(23, round((sum(rgb) / 3 - 8) / 10)))
    by_cube = sum((steps[i] - c) ** 2 for i, c in zip(cube, rgb))
    by_grey = sum((8 + 10 * grey - c) ** 2 for c in rgb)
    return 232 + grey if by_grey < by_cube else 16 + 36 * cube[0] + 6 * cube[1] + cube[2]


def _code_16(name: str) -> int:
    bright = name.startswith("bright ")
    return (90 if bright else 30) + _NAMES_16.index(name.removeprefix("bright "))


@functools.lru_cache(maxsize=16384)
def sgr(style: str, mode: str = "256", background: bool = False) -> str:
    """The escape sequence for a style. `mode`: "true" (24-bit), "256", "16" or "mono"."""
    rgb, name16, bold, bg = style_colors(style)
    parts = ["0"]
    if bold:
        parts.append("1")
    if mode == "mono":
        if bg:
            parts.append("7")
        elif style == "hotkey":
            parts.append("4")
        elif name16 == "bright black":
            parts.append("2")
        return "\033[" + ";".join(parts) + "m"
    if background and bg is None:
        bg = BACKGROUND
    if mode == "true":
        parts.append("38;2;%d;%d;%d" % rgb)
        if bg:
            parts.append("48;2;%d;%d;%d" % bg)
    elif mode == "256":
        parts.append(f"38;5;{_to_256(rgb)}")
        if bg is not None:
            parts.append(f"48;5;{_to_256(bg)}")
    else:
        parts.append(str(_code_16(name16)))
        if bg is not None:
            parts.append("41" if any(bg) else "40")
    return "\033[" + ";".join(parts) + "m"


def color_mode(env: dict[str, str] | None = None) -> str:
    """How many colours this terminal shows, from its environment."""
    e = os.environ if env is None else env
    term = e.get("TERM", "").lower()
    if e.get("NO_COLOR") or term in ("", "dumb") or term.startswith("vt"):
        return "mono"
    if e.get("COLORTERM", "").lower() in ("truecolor", "24bit") or term.endswith("-direct") or any(
        t in term for t in ("kitty", "alacritty", "foot", "ghostty", "wezterm")
    ):
        return "true"
    return "256" if "256" in term else "16"


def glyph_mode(env: dict[str, str] | None = None, encoding: str | None = None) -> str:
    """"braille", "tty" (the Linux console has no braille or round corners) or "ascii" (no UTF-8)."""
    e = os.environ if env is None else env
    enc = encoding if encoding is not None else (getattr(sys.stdout, "encoding", "") or locale.getpreferredencoding(False))
    chosen = e.get("LC_ALL") or e.get("LC_CTYPE") or e.get("LANG") or ""
    if chosen == "C.UTF-8" and not e.get("LC_ALL") and e.get("LANG") in ("C", "POSIX"):
        chosen = "C"  # Python itself put C.UTF-8 into LC_CTYPE (PEP 538); the terminal is still set to C
    if "utf" not in enc.lower() or (chosen and "utf" not in chosen.lower()):
        return "ascii"
    return "tty" if e.get("TERM", "") == "linux" else "braille"


def _glyph_table(mode: str) -> dict[int, str]:
    shades = " ..:::###" if mode == "ascii" else " ░░▒▒▒███"
    table = {0x2800 + bits: shades[bin(bits).count("1")] for bits in range(256)}
    table.update(zip(map(ord, "¹²³⁴▲▼↵⚠…▏"), "1234^v<!._" if mode == "ascii" else "1234↑↓◄!._"))
    if mode == "ascii":
        table.update(zip(map(ord, "╭╮╰╯┌┐└┘├┤┬┴┼─│■·↑↓←→█°"), "++++||||++++" "+-|=.^v<>#'"))
    else:
        table.update(zip(map(ord, "╭╮╰╯"), "┌┐└┘"))
    return table


_GLYPHS = {"tty": _glyph_table("tty"), "ascii": _glyph_table("ascii")}


def to_glyphs(text: str, mode: str) -> str:
    """Swap characters the terminal cannot show for simpler ones, one for one so nothing moves."""
    if mode == "braille":
        return text
    text = text.translate(_GLYPHS[mode])
    return text if mode == "tty" else text.encode("ascii", "replace").decode("ascii")


def _shown(text: str, style: str, mode: str, glyphs: str) -> str:
    """Text as this terminal gets it; the empty end of a meter needs its own character without colours."""
    if style == "meter_empty" and (mode == "mono" or glyphs == "ascii"):
        text = "·" * len(text)
    return to_glyphs(text, glyphs)


# ---------------------------------------------------------------------------
# Canvas
# ---------------------------------------------------------------------------


@functools.lru_cache(maxsize=8192, typed=True)  # most of a frame repeats the one before it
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
    """A width x height grid of (char, style) cells, plus the places that react to a mouse click."""

    def __init__(self, width: int, height: int) -> None:
        self.w = max(1, int(width))
        self.h = max(1, int(height))
        self._chars = [[" "] * self.w for _ in range(self.h)]
        self._styles = [["default"] * self.w for _ in range(self.h)]
        self.border_style = "border"  # labels reuse the border colour of the box drawn last
        self.hits: list[tuple[int, int, int, Any]] = []  # (row, first column, end column, key)

    def put(self, y: int, x: int, text: str, style: str = "default", max_w: int | None = None) -> int:
        """Write `text` at (y, x), clipped to the canvas (and `max_w`). Returns the next x."""
        if y < 0 or y >= self.h:
            return x
        clean = _cell_text(text)
        if max_w is not None:
            clean = clean[: max(0, max_w)]
        end = x + len(clean)
        start, stop = max(0, x), min(self.w, end)
        if start < stop:
            self._chars[y][start:stop] = clean[start - x:stop - x]
            self._styles[y][start:stop] = [style] * (stop - start)
        return end

    def dot(self, y: int, x: int, ch: str, style: str) -> None:
        """One known single-width character of a graph or meter, without the checks `put` makes on text."""
        if 0 <= y < self.h and 0 <= x < self.w:
            self._chars[y][x], self._styles[y][x] = ch, style

    def fill(self, y: int, x: int, w: int, ch: str = " ", style: str = "default") -> None:
        self.put(y, x, ch * max(0, w), style)

    def box(
        self, y: int, x: int, h: int, w: int, title: str = "", style: str = "border", num: str = "", hot: str = ""
    ) -> int:
        """Rounded box with its title in the border, `╭─┐¹cpu┌──╮`; `num` is btop's hotkey. Returns the x after the title."""
        self.border_style = style
        if h < 2 or w < 4:
            return x
        self.put(y, x, "╭" + "─" * (w - 2) + "╮", style)
        for row in range(y + 1, y + h - 1):
            self.put(row, x, "│", style)
            self.put(row, x + w - 1, "│", style)
        self.put(y + h - 1, x, "╰" + "─" * (w - 2) + "╯", style)
        return self.label(y, x + 2, (num + title)[: w - 6], "title", hot=hot or num) if title and w > 8 else x + 2

    def label(self, y: int, x: int, text: str, style: str = "title", hot: str = "", key: Any = None, below: bool = False) -> int:
        """Border label `┐text┌` (`┘text└` in a bottom border), its `hot` letters in the hotkey colour.

        A click on it presses `key` (default: `hot`). Returns the next x.
        """
        edge = self.border_style
        start = x
        x = self.put(y, x, "┘" if below else "┐", edge)
        pos = text.find(hot) if hot else -1
        if pos >= 0:
            x = self.put(y, x, text[:pos], style)
            x = self.put(y, x, hot, "hotkey")
            x = self.put(y, x, text[pos + len(hot):], style)
        else:
            x = self.put(y, x, text, style)
        pressed = key if key is not None else (hot.translate({0xB9: "1", 0xB2: "2", 0xB3: "3", 0x2074: "4"}) or None)
        if pressed is not None:
            self.hits.append((y, start, x + 1, pressed))
        return self.put(y, x, "└" if below else "┌", edge)

    def rule(self, y: int, x: int, w: int, left: str, right: str = "", mid: str = "", ls: str = "title", rs: str = "title") -> None:
        """btop's row divider `─root───▲4K ▼1M────1.81 TiB─` between two borders, joined to them with ├ ┤."""
        self.put(y, x, "─" * w, "div")
        right = right if len(right) + 6 <= w else ""
        self.put(y, x + 1, left, ls, max_w=max(1, w - 2 - (len(right) + 1 if right else 0)))
        if right:
            self.put(y, x + w - 1 - len(right), right, rs)
        free = w - 4 - len(left) - len(right)
        if mid and free >= len(mid) + 2:
            self.put(y, x + 2 + len(left) + (free - len(mid)) // 2 + 1, mid, "default")
        for ex, ch in ((x - 1, "├"), (x + w, "┤")):
            if 0 <= ex < self.w and self._chars[y][ex] in "│├┤┼":
                joined = "┼" if (self._chars[y][ex] != ch and self._chars[y][ex] in "├┤┼") else ch
                self.put(y, ex, joined, self._styles[y][ex])

    def hit(self, y: int, x: int) -> Any:
        """What a click at (y, x) presses; None for nothing. Later drawings lie on top of earlier ones."""
        return next((k for hy, a, b, k in reversed(self.hits) if hy == y and a <= x < b), None)

    def text(self) -> str:
        """Plain text (no colors). Empty meter cells become '·' so bars stay readable."""
        return "\n".join(
            "".join("·" if s == "meter_empty" else c for c, s in zip(row_c, row_s)).rstrip()
            for row_c, row_s in zip(self._chars, self._styles)
        )

    def style_at(self, y: int, x: int) -> str:
        return self._styles[y][x]

    def runs(self, y: int, start: int = 0, end: int | None = None) -> Iterable[tuple[int, str, str]]:
        """Yield (x, text, style) runs of equal style for row y (or columns start..end of it)."""
        row_c, row_s = self._chars[y], self._styles[y]
        end = self.w if end is None else end
        for x in range(start + 1, end + 1):
            if x == end or row_s[x] != row_s[start]:
                yield start, "".join(row_c[start:x]), row_s[start]
                start = x


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------


def _pct(used: float, total: float) -> float | None:
    return max(0.0, min(100.0, used / total * 100.0)) if total > 0 else None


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


MEM_PARTS = ("used", "avail", "cached", "free", "swap")


def mem_percent(c: dict[str, Any], part: str) -> float | None:
    """Share of memory (or of swap) for one row of the mem box; None when the phone does not report it."""
    val, total = c["swap_used_mb" if part == "swap" else f"mem_{part}_mb"], c["swap_total_mb" if part == "swap" else "mem_total_mb"]
    return None if val is None else _pct(val, total)


def _temp_of(m: dict[str, Any]) -> float | None:
    return m["cpu_temp_c"] if m["cpu_temp_c"] is not None else m.get("temp_c")


class TopModel:
    """Latest cluster data plus the history behind every graph."""

    def __init__(self, maxlen: int = HISTORY_LEN) -> None:
        self.maxlen = maxlen
        self.lock = threading.Lock()
        self.summary: dict[str, Any] = {}
        self.jobs: list[dict[str, Any]] = []
        self.cpu: dict[str, Series] = {}  # CLUSTER_KEY or node id
        self.cores: dict[str, list[Series]] = {}
        self.extra: dict[tuple[str, ...], Series] = {}  # ("busy" | "temp" | "disk" | "proc" | MEM_PARTS, phone, ...)
        self.net: dict[str, tuple[Series, Series]] = {}  # ALL_NET, "node" or "node:iface" -> (down, up)
        self.net_totals: dict[str, tuple[float, float]] = {}
        self.net_zero: dict[str, tuple[float, float]] = {}  # totals when "zero" was pressed
        self.updated_at: float = 0.0
        self.error: str = ""
        self._metrics: tuple[Any, list[dict[str, Any]]] = (None, [])  # a summary and its `node_metrics`

    def metrics(self) -> list[dict[str, Any]]:
        """`node_metrics` of every phone, worked out once per update: each key press draws from them again."""
        if self._metrics[0] is not self.summary:
            nodes = self.summary.get("nodes") or []
            self._metrics = (self.summary, [node_metrics(n) for n in nodes if isinstance(n, dict)])
        return self._metrics[1]

    def _series(self, key: str) -> Series:
        return self.cpu.setdefault(key, Series(self.maxlen))

    def _net(self, key: str, rx: float, tx: float, totals: tuple[float, float] | None = None) -> None:
        down, up = self.net.setdefault(key, (Series(self.maxlen), Series(self.maxlen)))
        down.add(rx)
        up.add(tx)
        if totals is not None:
            self.net_totals[key] = totals

    def history(self, *key: str) -> list[float]:
        found = self.extra.get(key)
        return list(found.values) if found else []

    def _extras(self, m: dict[str, Any], scope: str, busiest: float | None) -> dict[tuple[str, ...], float]:
        """The latest values of the smaller graphs for one phone, or for the whole cluster."""
        now: dict[tuple[str, ...], float] = {}
        if busiest is not None:
            now[("busy", scope)] = busiest
        temp = _temp_of(m)
        if temp is not None:
            now[("temp", scope)] = temp
        for part in MEM_PARTS:
            pct = mem_percent(m, part)
            if pct is not None:
                now[(part, scope)] = pct
        return now

    def ingest(self, summary: dict[str, Any], jobs: list[dict[str, Any]] | None = None) -> None:
        ms = [node_metrics(n) for n in (summary.get("nodes") or []) if isinstance(n, dict)]
        with self.lock:
            self.summary = summary
            self._metrics = (summary, ms)
            self.jobs = [j for j in (jobs or []) if isinstance(j, dict)]
            self.updated_at = time.time()
            self.error = ""
            comb = combined_metrics(ms)
            extras: dict[tuple[str, ...], float] = {}
            if comb["online_count"]:
                self._series(CLUSTER_KEY).add(comb["cpu"] or 0.0)
                all_tot = (
                    sum(i["rx_total_mb"] for m in ms for i in m["ifaces"]),
                    sum(i["tx_total_mb"] for m in ms for i in m["ifaces"]),
                )
                self._net(ALL_NET, comb["rx_kbps"] or 0.0, comb["tx_kbps"] or 0.0, all_tot if any(m["ifaces"] for m in ms) else None)
                loads = [m["cpu"] for m in ms if m["online"] and m["cpu"] is not None]
                extras.update(self._extras(comb, CLUSTER_KEY, max(loads) if len(loads) > 1 else None))
            seen = {CLUSTER_KEY, ALL_NET}
            for m in ms:
                nid = m["id"]
                seen.add(nid)
                if not m["online"]:
                    continue
                self._series(nid).add(m["cpu"] or 0.0)
                extras.update(self._extras(m, nid, max(m["per_core"]) if m["per_core"] else None))
                if m["per_core"]:
                    buf = self.cores.get(nid)
                    if buf is None or len(buf) != len(m["per_core"]):
                        buf = self.cores[nid] = [Series(self.maxlen) for _ in m["per_core"]]
                    for s, v in zip(buf, m["per_core"]):
                        s.add(v)
                for d in m["disks"]:
                    if d["read_kbps"] is not None or d["write_kbps"] is not None:
                        extras[("disk", nid, d["mount"])] = (d["read_kbps"] or 0.0) + (d["write_kbps"] or 0.0)
                for p in m["processes"][:200]:
                    extras[("proc", nid, str(_safe_int(p.get("pid"), 0)))] = max(0.0, _safe_num(p.get("cpu_pct"), 0.0)) / max(1, m["cores"])
                node_tot = (sum(i["rx_total_mb"] for i in m["ifaces"]), sum(i["tx_total_mb"] for i in m["ifaces"]))
                self._net(nid, m["rx_kbps"] or 0.0, m["tx_kbps"] or 0.0, node_tot if m["ifaces"] else None)
                for i in m["ifaces"]:
                    key = f"{nid}:{i['name']}"
                    seen.add(key)
                    self._net(key, i["rx_kbps"], i["tx_kbps"], (i["rx_total_mb"], i["tx_total_mb"]))
            for ekey, val in extras.items():
                if ekey not in self.extra:
                    self.extra[ekey] = Series(16 if ekey[0] == "proc" else self.maxlen)
                self.extra[ekey].add(val)
            for ekey in [k for k in self.extra if k not in extras and (k[0] == "proc" or k[1] not in seen)]:
                old = self.extra[ekey]  # a process that left the phone's top list used next to nothing
                old.add(0.0)
                if ekey[1] not in seen or not any(old.values):
                    del self.extra[ekey]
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
    show_disks: bool = True
    net_sel: str = ALL_NET  # ALL_NET, "node" or "node:iface" (b / n cycle)
    proc_view: str = "procs"
    proc_sort: str = "cpu"
    proc_reverse: bool = False
    proc_tree: bool = False
    per_core: bool = False
    proc_filter: str = ""
    proc_sel: int = 0
    proc_info: bool = False  # Enter: details of the selected process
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


def _three_digits(num: float) -> str:
    """btop shows three significant digits: 1.81, 35.0, 396."""
    return f"{num:.2f}" if num < 9.995 else (f"{num:.1f}" if num < 99.95 else f"{num:.0f}")


def fmt_mb(mb: float | None) -> str:
    if mb is None:
        return "n/a"
    for unit, size in (("TiB", 1024 * 1024), ("GiB", 1024)):
        if mb >= size:
            return f"{_three_digits(mb / size)} {unit}"
    return f"{mb:.0f} MiB"


def fmt_gb(gb: float) -> str:
    return fmt_mb(gb * 1024)


def fmt_rate(kbps: float | None) -> str:
    if kbps is None:
        return "n/a"
    if kbps >= 1024:
        return f"{_three_digits(kbps / 1024)} MiB/s"
    if kbps >= 1:
        return f"{_three_digits(kbps)} KiB/s"
    return f"{kbps * 1024:.0f} Byte/s"


def fmt_bits(kbps: float) -> str:
    """A rate in bits, `(3.54 Mibps)`, as btop shows next to the bytes."""
    bits = kbps * 8
    for unit, size in (("Gibps", 1024 * 1024), ("Mibps", 1024), ("Kibps", 1)):
        if bits >= size:
            return f"({_three_digits(bits / size)} {unit})"
    return f"({bits * 1024:.0f} bps)"


def fmt_short_rate(kbps: float | None) -> str:
    if kbps is None:
        return "-"
    if kbps >= 1024:
        return f"{kbps / 1024:.0f}M"
    return f"{kbps:.0f}K"


def fmt_short_mem(mb: float) -> str:
    if mb >= 1024 * 1024:
        return f"{mb / 1024 / 1024:.1f}T"
    if mb >= 1024:
        return f"{mb / 1024:.1f}G"
    if mb >= 1:
        return f"{mb:.0f}M"
    return f"{mb * 1024:.0f}K"


def fmt_clock(sec: int) -> str:
    """Uptime like btop: `3d 01:15:49`."""
    days, rest = divmod(max(0, sec), 86400)
    return (f"{days}d " if days else "") + f"{rest // 3600:02d}:{rest % 3600 // 60:02d}:{rest % 60:02d}"


def _short(name: str, width: int) -> str:
    return name if len(name) <= width else name[: max(0, width - 1)] + "…"


def draw_meter(cv: Canvas, y: int, x: int, width: int, pct: float | None, grad: str = "cpu", reverse: bool = False) -> None:
    """btop meter: squares up to pct coloured along a gradient, dark squares after."""
    if width <= 0:
        return
    if pct is None:
        cv.put(y, x, "·" * width, "inactive")
        return
    share = max(0.0, min(100.0, pct)) / 100.0
    filled = max(1 if share > 0 else 0, round(share * width))
    for i in range(width):
        pos = round((i + 1) * 100 / width)
        cv.dot(y, x + i, METER_CHAR, "meter_empty" if i >= filled else f"{grad}:{100 - pos if reverse else pos}")


# Dots of one braille half-cell, filled 0-4 high from the bottom (or hanging from the top)
_UP_L, _UP_R = (0, 0x40, 0x44, 0x46, 0x47), (0, 0x80, 0xA0, 0xB0, 0xB8)
_DOWN_L, _DOWN_R = (0, 0x01, 0x03, 0x07, 0x47), (0, 0x08, 0x18, 0x38, 0xB8)


def braille_cell(left: int, right: int, downward: bool = False) -> str:
    a, b = (_DOWN_L, _DOWN_R) if downward else (_UP_L, _UP_R)
    return chr(0x2800 + a[max(0, min(4, left))] + b[max(0, min(4, right))])


def draw_graph(
    cv: Canvas, y: int, x: int, height: int, width: int, values: Iterable[float], max_val: float = 100.0,
    grad: str = "cpu", downward: bool = False,
) -> None:
    """btop's braille graph: two samples per cell, four dots per row, newest on the right, coloured by height."""
    if height <= 0 or width <= 0:
        return
    vals = list(values)[-width * 2:]
    top, dots = max(max_val, 1e-9), height * 4
    levels = [0] * (width * 2 - len(vals))
    for v in vals:
        share = max(0.0, min(1.0, _safe_num(v, 0.0) / top))
        levels.append(max(1 if share > 0.002 else 0, round(share * dots)))
    for row in range(height):  # row 0 = baseline
        style = f"{grad}:{round(row * 100 / (height - 1)) if height > 1 else 50}"
        cy = y + row if downward else y + height - 1 - row
        for col in range(width):
            left, right = levels[col * 2] - row * 4, levels[col * 2 + 1] - row * 4
            if left > 0 or right > 0:
                cv.dot(cy, x + col, braille_cell(left, right, downward), style)


def draw_mini_graph(cv: Canvas, y: int, x: int, width: int, values: Iterable[float], max_val: float = 100.0, grad: str = "cpu") -> None:
    """One-line braille history: a dim baseline where nothing happened, coloured by value elsewhere."""
    if width <= 0:
        return
    vals = [max(0.0, min(100.0, _safe_num(v, 0.0) * 100 / max(max_val, 1e-9))) for v in list(values)[-width * 2:]]
    vals = [0.0] * (width * 2 - len(vals)) + vals
    for col in range(width):
        a, b = vals[col * 2], vals[col * 2 + 1]
        peak = max(a, b)
        cv.dot(y, x + col, braille_cell(max(1, round(a / 25)), max(1, round(b / 25))), f"{grad}:{round(peak)}" if peak >= 1 else "inactive")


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


def _temp_pos(temp: float) -> int:
    """Place on the temperature gradient: 20 °C is cool, 80 °C the hot end."""
    return round(max(0.0, min(100.0, (temp - 20.0) * 100.0 / 60.0)))


# ---------------------------------------------------------------------------
# ¹cpu
# ---------------------------------------------------------------------------


def _core_cells(scope: list[dict[str, Any]], model: TopModel) -> list[tuple[str, Any]]:
    """What the cpu panel lists: each phone, then its cores."""
    out: list[tuple[str, Any]] = []
    for m in scope:
        if len(scope) > 1:  # with one phone focused, the CPU line above already is that phone
            out.append(("node", m))
        if not m["online"]:
            continue
        if not m["per_core"]:
            out.append(("note", "per-core usage not reported"))
            continue
        hist = model.cores.get(m["id"]) or []
        out += [("core", (i, hist[i].values if i < len(hist) else [v], v)) for i, v in enumerate(m["per_core"])]
    return out


def _core_columns(count: int, rows: int, inner_w: int) -> int:
    """Fewest columns that hold `count` cells in `rows` rows; 0 when they cannot fit."""
    if rows <= 0:
        return 0
    cols = max(1, math.ceil(count / rows))
    return cols if (inner_w + 1) // cols >= 13 or cols == 1 and inner_w >= 12 else 0


def _draw_core_cell(cv: Canvas, y: int, x: int, w: int, kind: str, payload: Any) -> None:
    if kind == "note":
        cv.put(y, x, _short(payload, w), "dim")
        return
    if kind == "core":
        idx, series, val = payload
        cv.put(y, x, "C", "bold")
        cv.put(y, x + 1, str(idx), "default")
        gw = w - 9
        draw_mini_graph(cv, y, x + 4, gw, series)
        cv.put(y, x + w - 5, f"{val:4.0f}", f"cpu:{round(val)}")
        cv.put(y, x + w - 1, "%")
        return
    m = payload
    temp = _temp_of(m)
    if not m["online"]:
        cv.put(y, x, _short(m["id"], w - 8), "title")
        cv.put(y, x + w - 7, "offline", "bad")
        return
    tail = f"{m['cpu']:.0f}%" if m["cpu"] is not None else "n/a"
    temp_txt = f"{temp:.0f}°C" if temp is not None and w >= 18 else ""
    cv.put(y, x, _short(m["id"], w - len(tail) - 1 - (len(temp_txt) + 1 if temp_txt else 0)), "title")
    cv.put(y, x + w - len(tail), tail, f"cpu:{round(m['cpu'] or 0)}")
    if temp_txt:
        cv.put(y, x + w - len(tail) - len(temp_txt) - 1, temp_txt, f"temp:{_temp_pos(temp or 0.0)}")


def _draw_phone_line(cv: Canvas, y: int, x: int, w: int, m: dict[str, Any], name_w: int) -> None:
    """One phone per line when the cores do not all fit: meter, a bar per core (two per cell), usage, temperature."""
    cv.put(y, x, _short(m["id"], name_w), "title")
    if not m["online"]:
        cv.put(y, x + w - 7, "offline", "bad")
        return
    temp = _temp_of(m)
    x2 = x + w - 6  # " 100°C" column, blank without a sensor
    if temp is not None:
        cv.put(y, x2, f"{temp:4.0f}", f"temp:{_temp_pos(temp)}")
        cv.put(y, x2 + 4, "°C")
    cv.put(y, x2 - 5, f"{m['cpu']:4.0f}" if m["cpu"] is not None else " n/a", f"cpu:{round(m['cpu'] or 0)}")
    cv.put(y, x2 - 1, "%")
    room = w - name_w - 1 - 11
    bars = min(math.ceil(len(m["per_core"]) / 2), max(0, room - 5))
    draw_meter(cv, y, x + name_w + 1, room - (bars + 1 if bars else 0), m["cpu"])
    if bars:
        draw_mini_graph(cv, y, x2 - 5 - bars, bars, (m["per_core"] + [0.0] * (len(m["per_core"]) % 2))[: bars * 2])


def _packed_phones(scope: list[dict[str, Any]], avail: int, inner_w: int) -> list[str]:
    """Not even one line per phone: pack "name cpu%" for every phone into the lines we have."""
    cells = [f"{m['id'][:10]} " + (f"{m['cpu']:.0f}%" if m["cpu"] is not None else ("off" if not m["online"] else "-")) for m in scope]
    packed: list[str] = []
    line = ""
    for idx, cell in enumerate(cells):
        rest = len(cells) - idx
        if line and len(line) + len(cell) + 2 > inner_w:
            if len(packed) + 1 >= avail:  # last line: say how many phones did not fit
                return packed + [f"{line}  +{rest}" if len(line) + len(str(rest)) + 3 <= inner_w else line]
            packed.append(line)
            line = ""
        line = f"{line}  {cell}" if line else cell
    return (packed + [line] if line else packed)[:max(0, avail)]


def preset_label(ui: UIState) -> str:
    """Index of the btop-style preset matching the visible boxes, or "*" for a custom mix."""
    for idx, preset in enumerate(PRESETS):
        if set(preset) == ui.boxes:
            return str(idx)
    return "*"


def _cpu_panel_width(w: int) -> int:
    return max(44, int(w * 0.435)) if w >= 70 else w - 2


def _draw_cpu_border(
    cv: Canvas, y: int, x: int, w: int, scope: list[dict[str, Any]], comb: dict[str, Any], ui: UIState, updated: float, error: str
) -> None:
    """Top border like btop: menu, preset, phone, clock (centred), battery meter, "- 2000ms +"."""
    if w >= 70:
        x = cv.label(y, x + 2, "menu", hot="m")
        x = cv.label(y, x, f"preset {preset_label(ui)}", hot="p")
    x = cv.label(y, x, _short(ui.focus or "all phones", max(8, w // 5)), key="\t")
    if error:
        rtxt, rstyle = "! " + error[: max(10, w // 3)], "bad"
    elif ui.paused:
        rtxt, rstyle = "paused", "warn"
    else:
        rtxt, rstyle = f"{ui.interval * 1000:.0f}ms", "title"
    rx = max(x, w - len(rtxt) - 8)
    clock = time.strftime("%H:%M:%S", time.localtime(updated or time.time()))
    cx = (w - len(clock)) // 2 - 1
    if cx <= x:
        cx = x
    if cx + len(clock) + 2 <= rx:
        x = cv.label(y, cx, clock)
    low = min((m for m in scope if m["online"] and m["battery_pct"] is not None), key=lambda m: m["battery_pct"], default=None)
    if low:
        status = low["battery_status"].lower()
        arrow = "▲" if status.startswith("charg") else ("▼" if status.startswith("discharg") else " ")
        txt = f"BAT{arrow} {low['battery_pct']}%"
        name = f" {low['id']}" if len(scope) > 1 else ""
        for meter_w, tail in ((10, name), (10, ""), (5, ""), (0, "")):
            need = len(txt) + (meter_w + 1 if meter_w else 0) + len(tail) + 2
            if rx - need >= x:
                bx = cv.put(y, rx - need, "┐", "border_cpu")
                bx = cv.put(y, bx, txt, "title")
                if meter_w:
                    cv.put(y, bx, " ")
                    draw_meter(cv, y, bx + 1, meter_w, float(low["battery_pct"]), reverse=True)
                    bx += meter_w + 1
                cv.put(y, cv.put(y, bx, tail, "title"), "┌", "border_cpu")
                break
    nx = cv.put(y, rx, "┐", "border_cpu")
    cv.hits.append((y, nx, nx + 2, "-"))
    nx = cv.put(y, nx, "- ", "hotkey")
    nx = cv.put(y, nx, rtxt, rstyle)
    cv.hits.append((y, nx, nx + 2, "+"))
    cv.put(y, cv.put(y, nx, " +", "hotkey"), "┌", "border_cpu")


def draw_cpu_box(
    cv: Canvas, y: int, h: int, w: int, model: TopModel, ms: list[dict[str, Any]], ui: UIState,
    updated: float, error: str,
) -> None:
    x = cv.box(y, 0, h, w, "cpu", style="border_cpu", num=BOX_NUM["cpu"])
    scope = _scope(ms, ui)
    comb = combined_metrics(scope)
    _draw_cpu_border(cv, y, x, w, scope, comb, ui, updated, error)
    iy, ih = y + 1, h - 2
    if ih <= 0:
        return
    key = ui.focus or CLUSTER_KEY
    panel_w = _cpu_panel_width(w)
    show_graph = w - panel_w - 3 >= 16
    px = w - panel_w - 1
    inner_w = panel_w - 2
    cells = _core_cells(scope, model)
    max_rows = ih - 2 - 1  # inside the panel, below the CPU line
    with_load = 1 if max_rows >= 3 else 0
    rows = max_rows - with_load
    cols = _core_columns(len(cells), rows, inner_w)
    if not cols and with_load and len(scope) == max_rows:  # a line for every phone matters more than the load
        with_load, rows = 0, max_rows
    packed: list[str] = []
    if cols:
        used = math.ceil(len(cells) / cols)
    elif len(scope) <= rows:
        used = len(scope)
    else:
        cells = [("node", m) for m in scope]
        cols = _core_columns(len(cells), rows, inner_w)
        packed = [] if cols else _packed_phones(scope, rows, inner_w)
        used = math.ceil(len(cells) / cols) if cols else len(packed)
    # The panel is as tall as its content and sits in the middle, like btop's
    ph = min(ih, used + 3 + with_load)
    py = iy + (ih - ph) // 2
    if show_graph:
        gw = px - 1
        lower = model.history("busy", key)
        up_h = ih if not lower or ih < 4 else math.ceil((ih - 1) / 2)
        series = model.cpu.get(key)
        draw_graph(cv, iy, 1, up_h, gw, series.values if series else [])
        if up_h < ih:
            draw_graph(cv, iy + up_h + 1, 1, ih - up_h - 1, gw, lower, downward=True)
            my = iy + up_h
            cv.rule(my, 1, gw, "")
            text = " ▲▼ ".join(("total", "busiest core" if len(scope) == 1 else "busiest phone")).replace(" ", "─", 1).replace("▼ ", "▼─")
            cv.put(my, 1 + max(0, (gw - len(text)) // 2), text, "default", max_w=gw)
        if comb["uptime_sec"]:
            cv.put(iy + ih - 1, 2, f"up {fmt_clock(comb['uptime_sec'])}", "graph_text", max_w=gw - 1)
    if ph < 3:
        return
    for row in range(py, py + ph):  # the graph stops at the panel
        cv.fill(row, px, panel_w)
    title = scope[0]["cpu_model"] if (len(scope) == 1 and scope[0]["cpu_model"]) else (
        f"{comb['online_count']}/{comb['total_count']} phones · {comb['cores']} cores")
    freq = f"{comb['cpu_freq_mhz'] / 1000:.1f} GHz" if comb["cpu_freq_mhz"] else ""
    cv.box(py, px, ph, panel_w, _short(title, panel_w - len(freq) - 9), style="div")
    if freq:
        cv.label(py, px + panel_w - len(freq) - 3, freq)
    if show_graph and up_h < ih and py < iy + up_h < py + ph - 1:
        cv.put(iy + up_h, px, "┤", "div")
    cv.border_style = "border_cpu"
    ix, row = px + 1, py + 1
    temp = comb["cpu_temp_c"]
    tail_w = 6 + (12 if temp is not None and inner_w >= 40 else (6 if temp is not None else 0))
    cv.put(row, ix, "CPU ", "bold")
    draw_meter(cv, row, ix + 4, inner_w - 4 - tail_w, comb["cpu"])
    tx = ix + inner_w - tail_w
    tx = cv.put(row, tx, f"{comb['cpu']:5.0f}" if comb["cpu"] is not None else "  n/a", f"cpu:{round(comb['cpu'] or 0)}")
    tx = cv.put(row, tx, "%" if comb["cpu"] is not None else " ")
    if temp is not None:
        if tail_w > 12:
            draw_mini_graph(cv, row, tx + 1, 5, [t - 20 for t in model.history("temp", key)], 60.0, "temp")
            tx += 6
        tx = cv.put(row, tx, f"{temp:4.0f}", f"temp:{_temp_pos(temp)}")
        cv.put(row, tx, "°C")
    row += 1
    if cols:
        cell_w = (inner_w + 1) // cols - 1
        for i, (kind, payload) in enumerate(cells):
            col, line = divmod(i, used)
            cx = ix + col * (cell_w + 1)
            width = cell_w if col < cols - 1 else ix + inner_w - cx
            if col:
                cv.put(row + line, cx - 1, "│", "div")
            _draw_core_cell(cv, row + line, cx, width, kind, payload)
        for line in range(len(cells) % used or used, used) if used else ():  # the last column may be short
            cv.put(row + line, ix + (cols - 1) * (cell_w + 1) - 1, "│" if cols > 1 else " ", "div" if cols > 1 else "default")
    elif len(scope) <= rows:
        name_w = min(max(len(m["id"]) for m in scope), max(6, inner_w - 24))
        for i, m in enumerate(scope):
            _draw_phone_line(cv, row + i, ix, inner_w, m, name_w)
    else:
        for i, line_txt in enumerate(packed):
            cv.put(row + i, ix, line_txt, "default", max_w=inner_w)
    if with_load:
        load = "Load avg: " + " ".join(f"{v:.2f}" for v in comb["load"])
        cv.put(py + ph - 2, ix + max(0, inner_w - len(load)), load, "default", max_w=inner_w)


# ---------------------------------------------------------------------------
# ²mem + disks
# ---------------------------------------------------------------------------

MEM_ROWS = (("Used:", "used", "used"), ("Available:", "avail", "avail"), ("Cached:", "cached", "cached"),
            ("Free:", "free", "free"), ("Swap:", "swap", "used"))


def draw_mem_box(cv: Canvas, y: int, x: int, h: int, w: int, model: TopModel, ms: list[dict[str, Any]], ui: UIState) -> None:
    """btop's mem box: memory on the left with a graph per kind, the phones' disks on the right."""
    cv.box(y, x, h, w, "mem", style="border_mem", num=BOX_NUM["mem"])
    disks = ui.show_disks and w >= 34
    mem_w = (w - 3) // 2 if disks else w - 2
    if disks:
        dx = x + 1 + mem_w
        cv.put(y, dx, "┬", "border_mem")
        cv.put(y + h - 1, dx, "┴", "border_mem")
        for row in range(y + 1, y + h - 1):
            cv.put(row, dx, "│", "div")
        cv.label(y, dx + 2, "disks", hot="d")
        if w - mem_w > 18:
            cv.label(y, x + w - 6, "io")
        _draw_disks(cv, y + 1, dx + 1, h - 2, w - mem_w - 3, model, ms, ui)
    else:
        cv.label(y, x + 9, "disks", "dim", hot="d")
    ix, iy, ih = x + 1, y + 1, h - 2
    c = combined_metrics(_scope(ms, ui))
    key = ui.focus or CLUSTER_KEY
    if ih <= 0:
        return
    _lr(cv, iy, ix + 1, mem_w - 1 - (mem_w > 16), "Total:", fmt_mb(c["mem_total_mb"]) if c["mem_total_mb"] else "n/a", "title", "title")
    items = []
    for label, part, grad in MEM_ROWS:
        pct = mem_percent(c, part)
        value = fmt_mb(c["swap_used_mb" if part == "swap" else f"mem_{part}_mb"])
        if part == "swap":
            value = f"{value} / {fmt_mb(c['swap_total_mb'])}" if c["swap_total_mb"] else "none"
        items.append((label, part, grad, value, pct))
    room = ih - 1
    per, extra = divmod(room, len(items))
    if per < 2:  # one line each: label, meter, value
        for i, (label, part, grad, value, pct) in enumerate(items[:room]):
            value = value.split(" / ")[0]
            row = iy + 1 + i
            narrow = mem_w < 30
            lab = label[0] if narrow else label
            val_w = max(len(it[3].split(" / ")[0]) for it in items)
            lw = 2 if narrow else 11
            cv.put(row, ix + 1, lab, "default")
            draw_meter(cv, row, ix + 1 + lw, mem_w - lw - val_w - 3, pct, grad)
            cv.put(row, ix + mem_w - 1 - len(value), value, "default")
        return
    row = iy + 1
    for i, (label, part, grad, value, pct) in enumerate(items):
        gh = per - 1 + (1 if i < extra else 0)
        cv.rule(row, ix, mem_w, label, value if len(label) + len(value) + 4 <= mem_w else value.split(" / ")[0], ls="default", rs="default")
        draw_graph(cv, row + 1, ix + 6, gh, mem_w - 6, model.history(part, key), 100.0, grad)
        cv.put(row + 1, ix + 1, f"{pct:3.0f}%" if pct is not None else "n/a", "default")
        row += gh + 1


def _draw_disks(cv: Canvas, iy: int, ix: int, ih: int, iw: int, model: TopModel, ms: list[dict[str, Any]], ui: UIState) -> None:
    scope = _scope(ms, ui)
    entries = [(m["id"], d) for m in scope for d in m["disks"]]
    if not entries:
        cv.put(iy, ix + 1, "no disks reported", "dim", max_w=iw - 1)
        return
    has_io = any(d["read_kbps"] is not None or d["write_kbps"] is not None for _n, d in entries)
    lines = 3 if has_io and len(entries) * 3 <= ih else (2 if len(entries) * 2 <= ih else 1)
    shown = entries if len(entries) * lines <= ih else entries[: max(0, ih - 1)]
    longest = max(len(d["mount"]) + (0 if len(scope) == 1 else len(nid) + 1) for nid, d in entries)
    row = iy
    for nid, d in shown:
        name = d["mount"] if len(scope) == 1 else f"{nid}:{d['mount']}"
        pct = d["pct"]
        if lines == 1:
            pct_txt = f"{pct:3.0f}%" if pct is not None else "n/a"
            mw = max(3, min(12, iw // 3, iw - longest - 8))
            cv.put(row, ix + 1, _short(name, iw - mw - 8), "title")
            draw_meter(cv, row, ix + iw - mw - 6, mw, pct, "used")
            cv.put(row, ix + iw - 5, pct_txt)
            row += 1
            continue
        io = ""
        if d["read_kbps"] is not None or d["write_kbps"] is not None:
            io = f"▲{fmt_short_rate(d['read_kbps'])} ▼{fmt_short_rate(d['write_kbps'])}"
        total = fmt_gb(d["total_gb"])
        cv.rule(row, ix, iw, _short(name, iw - len(total) - 4), total, io)
        row += 1
        if lines == 3:
            hist = model.history("disk", nid, d["mount"])
            cv.put(row, ix + 1, "IO", "default")
            draw_mini_graph(cv, row, ix + 4, iw - 5, hist, max(hist[-iw * 2:] + [1024.0]), "avail")
            row += 1
        used_txt = f"Used: {pct:3.0f}%" if pct is not None else "Used:  n/a"
        used_sz = fmt_gb(d["used_gb"])
        cv.put(row, ix + 1, used_txt)
        draw_meter(cv, row, ix + 2 + len(used_txt), iw - len(used_txt) - len(used_sz) - 4, pct, "used")
        cv.put(row, ix + iw - len(used_sz) - 1, used_sz)
        row += 1
    if len(shown) < len(entries):
        cv.put(row, ix + 1, f"+{len(entries) - len(shown)} more" + (" (Tab: one phone)" if iw > 30 else ""), "dim", max_w=iw - 1)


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
    after = cv.box(y, x, h, w, "net", style="border_net", num=BOX_NUM["net"])
    opts = net_options(ms, ui)
    keys = [k for k, _ in opts]
    if ui.net_sel not in keys:
        ui.net_sel = keys[0]
    label = _short(dict(opts)[ui.net_sel], max(6, w - 20))
    lx = max(after, x + w - len(label) - 9)
    tx = lx
    for text, hot, on in (("zero", "z", False), ("auto", "a", ui.net_auto), ("sync", "y", ui.net_sync)):  # right to left
        if tx - len(text) - 2 >= after:
            tx -= len(text) + 2
            cv.label(y, tx, text, "title" if on or hot == "z" else "dim", hot=hot)
    nx = cv.put(y, lx, "┐", "border_net")
    cv.hits += [(y, nx, nx + 3, "b"), (y, nx + 4 + len(label), nx + 6 + len(label), "n")]
    nx = cv.put(y, nx, "←b", "hotkey")
    nx = cv.put(y, nx, f" {label} ", "title")
    cv.put(y, cv.put(y, nx, "n→", "hotkey"), "┌", "border_net")
    ix, iw, iy, ih = x + 1, w - 2, y + 1, h - 2
    if ih <= 0:
        return
    pair = model.net.get(ui.net_sel)
    if pair is None or not pair[0].values:
        cv.put(iy, ix + 1, "network rate not reported", "dim", max_w=iw)
        return
    down, up = pair
    info_w = (27 if iw >= 46 else (19 if iw >= 32 else 0)) if ih >= 4 else 0
    gw = iw - info_w
    half = max(1, math.ceil(ih / 2))

    def scale(series: Series) -> float:
        visible = list(series.values)[-gw * 2:]
        return max(visible + [10.0]) if ui.net_auto else max(series.peak, 10.0)

    d_scale, u_scale = scale(down), scale(up)
    if ui.net_sync:
        d_scale = u_scale = max(d_scale, u_scale)
    draw_graph(cv, iy, ix, half, gw, down.values, d_scale, "down")
    draw_graph(cv, iy + half, ix, ih - half, gw, up.values, u_scale, "up", downward=True)
    cv.put(iy, ix, fmt_short_rate(d_scale), "graph_text")
    if ih - half >= 2:
        cv.put(iy + ih - 1, ix, fmt_short_rate(u_scale), "graph_text")
    if not info_w:
        _lr(cv, iy + ih - 1, ix + 5, gw - 6, "▼" + fmt_rate(down.values[-1]), "▲" + fmt_rate(up.values[-1]), "down:100", "up:100")
        return
    tot = model.net_total(ui.net_sel)
    wide = info_w >= 27

    def lines(arrow: str, series: Series, total: float | None) -> list[tuple[str, str]]:
        now = series.values[-1]
        return [(f"{arrow} {fmt_rate(now)}", fmt_bits(now) if wide else ""), (f"{arrow} Top:", fmt_bits(series.peak) if wide else fmt_rate(series.peak)),
                (f"{arrow} Total:", fmt_mb(total))]

    bh = min(ih, 9)
    by, bx = iy + (ih - bh) // 2, ix + gw
    for row in range(by, by + bh):
        cv.fill(row, bx, info_w)
    cv.box(by, bx, bh, info_w, "download", style="div")
    cv.label(by + bh - 1, bx + 2, "upload", below=True)
    cv.border_style = "border_net"
    room = bh - 2
    each = min(3, max(1, room // 2))
    for i, (left, right) in enumerate(lines("▼", down, tot[0] if tot else None)[:each]):
        _lr(cv, by + 1 + i, bx + 1, info_w - 2, left, right)
    for i, (left, right) in enumerate(lines("▲", up, tot[1] if tot else None)[:min(each, room - each)]):
        _lr(cv, by + bh - 1 - min(each, room - each) + i, bx + 1, info_w - 2, left, right)


# ---------------------------------------------------------------------------
# ⁴proc
# ---------------------------------------------------------------------------


def _node_proc_rows(m: dict[str, Any], per_core: bool) -> list[dict[str, Any]]:
    """The process rows of one phone, kept with its metrics so that scrolling does not clean them again."""
    rows = m.setdefault("proc_rows", {}).get(per_core)
    if rows is None:
        cores = max(1, m["cores"])
        rows = m["proc_rows"][per_core] = []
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
                    "cpu": cpu if per_core else cpu / cores,
                }
            )
    return rows


def proc_rows(ms: list[dict[str, Any]], ui: UIState) -> list[dict[str, Any]]:
    """Process rows of the phones in scope, filtered and sorted like btop."""
    rows = [r for m in _scope(ms, ui) for r in _node_proc_rows(m, ui.per_core)]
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


def _fade(distance: int, height: int) -> str:
    """btop's process gradient: rows fade the further they are from the selected one."""
    amount = min(90, round(distance * 100 / max(1, height)))
    return f"~{amount}" if amount else ""


def _proc_columns(iw: int, node_w: int) -> list[tuple[str, int, str]]:
    """(key, width, align). Threads, then User, give way so the command keeps at least 20 columns (like btop)."""
    head = [("node", node_w, "<")] if node_w else []
    head += [("pid", 7, ">"), ("program", 16 if iw >= 70 else 12, "<")]
    tail = [("threads", 8, ">"), ("user", 9, "<"), ("mem", 5, ">"), ("graph", 5, "<"), ("cpu", 5, ">")]
    while len(tail) > 3 and sum(c[1] + 1 for c in head + tail) - 1 + 21 > iw:
        tail.pop(0)
    if sum(c[1] + 1 for c in head + tail) - 1 > iw:
        tail = [c for c in tail if c[0] != "graph"]
    cmd_w = iw - sum(c[1] + 1 for c in head + tail)
    if cmd_w >= 10:
        return head + [("command", cmd_w, "<")] + tail
    head[-1] = ("program", max(6, 12 + cmd_w + 1 if iw < 70 else 16 + cmd_w + 1), "<")
    return head + tail


PROC_TITLES = {"node": "Node:", "pid": "Pid:", "program": "Program:", "command": "Command:", "threads": "Threads:",
               "user": "User:", "mem": "MemB", "graph": "", "cpu": "Cpu%"}


def draw_proc_box(
    cv: Canvas, y: int, x: int, h: int, w: int, model: TopModel, ms: list[dict[str, Any]], jobs: list[dict[str, Any]], ui: UIState
) -> None:
    title = "proc" if ui.proc_view == "procs" else ui.proc_view
    tx = cv.box(y, x, h, w, title, style="border_proc", num=BOX_NUM["proc"])
    if ui.proc_filter:
        tx = cv.label(y, tx, "f " + _short(ui.proc_filter, max(6, w // 4)), "title", hot="f")
    else:
        tx = cv.label(y, tx, "filter", hot="f")
    if ui.proc_view == "procs":
        rx = x + w - 2
        sort_txt = f" {ui.proc_sort} "
        labels = [("tree", "e", ui.proc_tree), ("reverse", "r", ui.proc_reverse), ("per-core", "c", ui.per_core)]
        if rx - len(sort_txt) - 4 >= tx:
            rx -= len(sort_txt) + 4
            sx = cv.put(y, rx, "┐", "border_proc")
            cv.hits += [(y, sx, sx + 2, "<KEY_LEFT>"), (y, sx + 1 + len(sort_txt), sx + 3 + len(sort_txt), "<KEY_RIGHT>")]
            sx = cv.put(y, sx, "←", "hotkey")
            sx = cv.put(y, sx, sort_txt, "title")
            cv.put(y, cv.put(y, sx, "→", "hotkey"), "┌", "border_proc")
        for text, hot, on in labels:
            if rx - len(text) - 2 < tx:
                break
            rx -= len(text) + 2
            cv.label(y, rx, text, "title" if on else "text", hot=hot)
    ix, iw, iy, ih = x + 1, w - 2, y + 1, h - 2
    if ih <= 1:
        return
    body_h = ih - 1
    if ui.proc_view != "procs":
        _draw_proc_table(cv, iy, ix, ih, iw, ms, jobs, ui)
        return
    rows = proc_rows(ms, ui)
    scope = _scope(ms, ui)
    node_w = min(14 if iw >= 70 else 12, max([len(m["id"]) for m in scope] + [5])) if len(scope) > 1 and not ui.proc_tree and iw >= 44 else 0
    cols = _proc_columns(iw - 2, node_w)
    hx = ix
    for key, cw, align in cols:
        cv.put(iy, hx, f"{PROC_TITLES[key][:cw]:{align}{cw}}", "title")
        hx += cw + 1
    if not rows:
        msg = "no processes match the filter" if ui.proc_filter else "no process list reported (needs `ps` on the phone)"
        cv.put(iy + 1, ix + 1, msg, "dim", max_w=iw - 1)
        return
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
    if ui.proc_tree and ui.proc_sel == 0:
        start = 0
    number = {line: n for n, line in enumerate(proc_idx)}
    for row_i, item in enumerate(display[start:start + body_h]):
        cy, line = iy + 1 + row_i, start + row_i
        fade = _fade(abs(line - sel_line), body_h)
        if isinstance(item, str):
            count = sum(1 for d in rows if d["node"] == item)
            cv.put(cy, ix + 1, f"▼ {item}  ({count} processes)", "title" + fade, max_w=iw - 2)
            continue
        selected = line == sel_line
        if selected:
            cv.fill(cy, ix, iw - 1, " ", "sel")
        cv.hits.append((cy, ix, ix + iw - 1, ("row", number[line])))
        hx = ix
        for key, cw, align in cols:
            style = "default" + fade
            if key == "graph":
                hist = model.history("proc", item["node"], str(item["pid"]))
                if not selected:
                    draw_mini_graph(cv, cy, hx, cw, hist, 100.0, "proc")
                else:
                    cv.put(cy, hx, "".join(braille_cell(max(1, round(a / 25)), max(1, round(b / 25))) for a, b in _pairs(hist, cw)), "sel")
                hx += cw + 1
                continue
            if key == "cpu":
                val, style = (f"{item['cpu']:.1f}" if item["cpu"] < 999.95 else f"{item['cpu']:.0f}"), f"proc:{round(min(100, item['cpu'] * 2))}{fade}"
            elif key == "mem":
                val = fmt_short_mem(item["mem_mb"]) if item["mem_mb"] is not None else f"{item['mem_pct']:.1f}%"
                style = f"proc:{round(min(100, item['mem_pct'] * 2))}{fade}"
            elif key == "threads":
                val = "" if item["threads"] is None else str(item["threads"])
                style = f"proc:{min(100, (item['threads'] or 0) // 3)}{fade}"
            elif key == "program":
                val, style = item["program"], "proc_misc" + fade
                if ui.proc_tree:
                    val = (" └─ " if line + 1 == len(display) or isinstance(display[line + 1], str) else " ├─ ") + val
            else:
                val = _short(str(item[key]), cw) if key == "node" else str(item[key])
            cv.put(cy, hx, f"{val[:cw]:{align}{cw}}", "sel" if selected else style)  # btop: the whole row light on dark red
            hx += cw + 1
    bar = ix + iw - 1  # scrollbar in the last column, like btop
    if len(display) > body_h and body_h >= 3:
        cv.put(iy, bar, "↑", "bold")
        cv.put(iy + ih - 1, bar, "↓", "bold")
        cv.put(iy + 1 + round(start * (ih - 3) / (len(display) - body_h)), bar, "█", "bold")
        cv.hits += [(iy, bar, bar + 1, "<KEY_UP>"), (iy + ih - 1, bar, bar + 1, "<KEY_DOWN>")]
    count = f"{ui.proc_sel + 1}/{len(rows)}"
    if w >= len(count) + 8:
        cv.label(y + h - 1, x + w - len(count) - 3, count, below=True)


def _pairs(values: list[float], width: int) -> list[tuple[float, float]]:
    vals = values[-width * 2:]
    vals = [0.0] * (width * 2 - len(vals)) + vals
    return list(zip(vals[::2], vals[1::2]))


def _draw_proc_table(cv: Canvas, iy: int, ix: int, ih: int, iw: int, ms: list[dict[str, Any]], jobs: list[dict[str, Any]], ui: UIState) -> None:
    """The proc box's other views: managed services and running jobs."""
    body_h = ih - 1
    if ui.proc_view == "services":
        rows_s = _service_rows(ms, ui)
        cv.put(iy, ix + 1, f"{'Node:':<12} {'Service:':<22} {'Status:':<14} {'Adapter:':<14} {'Rst:':>4} {'Up:':>7}", "title", max_w=iw - 1)
        if not rows_s:
            cv.put(iy + 1, ix + 1, "no managed services reported (deploy one: pc apps deploy <name>)", "dim", max_w=iw - 1)
        for i, (nid, name, st, ad, rs, up) in enumerate(rows_s[:body_h]):
            fade = _fade(i, body_h)
            tone = "ok" if st == "running" else ("warn" if st in {"thermal_paused", "restarting", "starting"} else "bad")
            hx = ix + 1
            for val, width, style in ((nid, 12, "default" + fade), (name, 22, "proc_misc" + fade), (st, 14, tone), (ad, 14, "default" + fade)):
                cv.put(iy + 1 + i, hx, f"{val[:width]:<{width}}", style, max_w=max(0, ix + iw - hx))
                hx += width + 1
            cv.put(iy + 1 + i, hx, f"{rs:>4} {up:>7}", "default" + fade, max_w=max(0, ix + iw - hx))
        return
    rows_j = _job_rows(jobs, ui)
    cv.put(iy, ix + 1, f"{'Node:':<12} {'Job:':<22} {'Time:':>6}  Output:", "title", max_w=iw - 1)
    if not rows_j:
        cv.put(iy + 1, ix + 1, "no running jobs (press x to run one, or `pc run <command>`)", "dim", max_w=iw - 1)
    for i, (nid, jid, secs, out_line) in enumerate(rows_j[:body_h]):
        fade = _fade(i, body_h)
        cv.put(iy + 1 + i, ix + 1, f"{nid[:12]:<12} {jid[:22]:<22} {secs:>6}  {out_line}", "default" + fade, max_w=iw - 1)


# ---------------------------------------------------------------------------
# Help / overlays / bottom line
# ---------------------------------------------------------------------------

LOGO = ("╔═╗╔═╗  ╔╗ ╔╦╗╔═╗╔═╗", "╠═╝║    ╠╩╗ ║ ║ ║╠═╝", "╩  ╚═╝  ╚═╝ ╩ ╚═╝╩  ")
HELP_LINES = [
    ("Tab  Shift+Tab", "focus one phone (or all phones) in every box"),
    ("1 2 3 4   d", "show / hide the cpu, mem, net and proc boxes, the disks"),
    ("↑ ↓  PgUp PgDn", "select a process (also Home, End, mouse wheel)"),
    ("Enter", "details of the selected process"),
    ("← →", "change the process sort column"),
    ("r  e", "reverse the order / group processes by phone (tree)"),
    ("f  /", "filter processes (Esc clears)"),
    ("c", "cpu% per core (100% = one core) or share of the phone"),
    ("v", "proc box: processes, services, jobs"),
    ("b  n", "previous / next network interface"),
    ("a  y  z", "net: auto scale, sync scale, zero Top and Total"),
    ("p  P", "next / previous layout preset"),
    ("+  -", "slower / faster updates (100 ms steps)"),
    ("Space  u", "pause / resume updates"),
    ("x", "run a command (focused phone, or auto-route)"),
    ("X", "run a command on all ready phones"),
    ("C", "cancel the focused phone's running job"),
    ("s", "SSH to the focused phone"),
    ("t  T", "cycle transport mode / probe USB + Wi-Fi"),
    ("m  ?  F1  Esc", "this menu"),
    ("q", "quit"),
]


def draw_overlay(cv: Canvas, title: str, lines: Iterable[tuple[str, str] | str], logo: bool = False) -> None:
    """Centred box: (key, description) rows for help, or plain text lines for results."""
    rows = [(str(item[0]), str(item[1])) if isinstance(item, tuple) else (str(item), "") for item in lines]
    key_w = max([len(k) for k, v in rows if v] + [0])
    width = min(cv.w - 2, max([len(k) + (key_w - len(k) + 2 if v else 0) + len(v) for k, v in rows] + [len(title) + 6]) + 4)
    top = LOGO if logo and cv.h >= len(rows) + 4 + len(LOGO) and width > len(LOGO[0]) + 2 else ()
    height = min(cv.h - 2, len(rows) + 2)
    y = max(1, (cv.h - height + len(top)) // 2)
    x = max(0, (cv.w - width) // 2)
    cv.hits.clear()  # what lies underneath no longer reacts to clicks
    for i, line in enumerate(top):
        lx = x + (width - len(line)) // 2
        cv.fill(y - len(top) + i, lx - 2, len(line) + 4)
        cv.put(y - len(top) + i, lx, line, f"cpu:{100 - i * 25}")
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


BOTTOM_LABELS = (("↑ select ↓", "", "<KEY_DOWN>"), ("info ↵", "↵", "\n"), ("view", "v", None), ("run", "x", "x"),
                 ("ssh", "s", None), ("? help", "?", None), ("quit", "q", None))


def draw_bottom_line(cv: Canvas, ui: UIState, keys_x: int = 0) -> None:
    """Prompt, or labels in the bottom border: what needs attention, then keys from column `keys_x` like btop."""
    y = cv.h - 1
    if ui.prompt:
        cv.fill(y, 0, cv.w, " ", "default")
        x = cv.put(y, 1, ui.prompt, "hotkey")
        room = cv.w - x - 2
        cv.put(y, x, ui.prompt_text[-room:] + "▏", "bold", max_w=room + 1)
        return
    cv.border_style = cv.style_at(y, 0)
    x, room = 2, cv.w - 34
    if keys_x > 40:
        room = keys_x - 6
    if ui.attention and room > 16:
        text = f"⚠ {ui.attention}: dashboard → Overview"
        if len(text) > room:
            text = f"⚠ {ui.attention}"[:room]
        x = cv.label(y, x, text, "bad" if ui.attention_bad else "warn", below=True)
        room -= len(text) + 4
    radios = radio_summary()
    if radios and room > 16:
        tone = "warn" if ("unplugged" in radios or "not served" in radios) else "dim"
        x = cv.label(y, x, _short(radios, room), tone, below=True)
    if keys_x:
        x = max(x, keys_x + 1)
        cv.border_style = cv.style_at(y, min(cv.w - 1, x))
    # Keep the process count (drawn by the proc box) visible
    end = next((i for i in range(cv.w - 2, x, -1) if cv._chars[y][i] == "┘"), cv.w - 1)
    for text, hot, key in BOTTOM_LABELS:
        if key in ("<KEY_DOWN>", "\n") and ("proc" not in ui.boxes or ui.proc_view != "procs"):
            continue
        if text == "ssh" and not ui.focus:
            continue
        if x + len(text) + 2 > end:
            if text in ("? help", "quit"):
                break
            continue
        if text == "run":
            start = x
            x = cv.label(y, x, "x run", hot="x", below=True)
            cv.hits.append((y, start, x, "x"))
        else:
            x = cv.label(y, x, text, hot=hot, key=key, below=True)


# ---------------------------------------------------------------------------
# Screen layout
# ---------------------------------------------------------------------------


def _cpu_height(model: TopModel, scope: list[dict[str, Any]], width: int, height: int, wide: bool) -> int:
    """btop gives cpu 32% of the height; grow a little when that shows every core (or every phone)."""
    base, limit = math.ceil(height * 0.32), int(height * (0.46 if wide else 0.36))
    inner_w = _cpu_panel_width(width) - 2
    cells = len(_core_cells(scope, model))
    by_core = math.ceil(cells / max(1, (inner_w + 1) // 14)) + 6
    if by_core <= limit:
        return max(6, base, by_core)
    return max(6, base, min(limit, len(scope) + 6))


def _selected_process(ms: list[dict[str, Any]], ui: UIState) -> list[tuple[str, str]]:
    rows = proc_rows(ms, ui)
    if not rows:
        return []
    r = rows[max(0, min(ui.proc_sel, len(rows) - 1))]
    return [("Phone", r["node"]), ("Pid", str(r["pid"])), ("Program", r["program"]), ("Command", r["command"] or "-"),
            ("User", r["user"] or "not reported"), ("Threads", "not reported" if r["threads"] is None else str(r["threads"])),
            ("Memory", (fmt_mb(r["mem_mb"]) + "  " if r["mem_mb"] is not None else "") + f"{r['mem_pct']:.1f}%"),
            ("Cpu", f"{r['cpu']:.1f}% " + ("(100% = one core)" if ui.per_core else "of the phone"))]


def render_screen(model: TopModel, ui: UIState, width: int, height: int) -> Canvas:
    """Draw one full frame. Pure: reads the model, never touches the terminal."""
    cv = Canvas(width, height)
    with model.lock:
        summary = dict(model.summary)
        jobs = list(model.jobs)
        error = model.error
        updated = model.updated_at
        ms = model.metrics()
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
            cv.box(0, 0, height, width, "cpu", style="border_cpu", num=BOX_NUM["cpu"])
            cv.put(2, 3, "Waiting for the first health sample from your phones...", "dim", max_w=width - 5)
            if error:
                cv.put(4, 3, error, "bad", max_w=width - 5)
            draw_bottom_line(cv, ui)
            if ui.show_help:
                draw_overlay(cv, "help", HELP_LINES, logo=True)
            return cv
        boxes = ui.boxes or {"proc"}
        wide = width >= 80 and height >= 22
        keys_x = 0
        cpu_h = 0
        if "cpu" in boxes:
            cpu_h = height if boxes == {"cpu"} else _cpu_height(model, _scope(ms, ui), width, height, wide)
            draw_cpu_box(cv, 0, cpu_h, width, model, ms, ui, updated, error)
        rest_y, rest_h = cpu_h, height - cpu_h
        if rest_h >= 4:
            left = [b for b in ("mem", "net") if b in boxes]
            has_proc = "proc" in boxes
            if wide:
                left_w = (width if not has_proc else round(width * 0.45)) if left else 0
                mem_h = rest_h if left == ["mem"] else (max(7, math.ceil(rest_h * 0.55)) if "mem" in left else 0)
                if "mem" in left:
                    draw_mem_box(cv, rest_y, 0, mem_h, left_w, model, ms, ui)
                if "net" in left:
                    draw_net_box(cv, rest_y + mem_h, 0, rest_h - mem_h, left_w, model, ms, ui)
                if has_proc:
                    keys_x = left_w
                    draw_proc_box(cv, rest_y, left_w, rest_h, width - left_w, model, ms, jobs, ui)
            else:  # narrow or short terminal: stacked boxes
                y = rest_y
                if "mem" in boxes and (rest_h >= 14 or not boxes & {"net", "proc"}):
                    mh = min(8, rest_h // 3) if len(boxes & {"net", "proc"}) else rest_h
                    draw_mem_box(cv, y, 0, mh, width, model, ms, ui)
                    y += mh
                if "net" in boxes and height - y >= (10 if has_proc else 4):
                    nh = min(6, (height - y) // 3) if has_proc else height - y
                    draw_net_box(cv, y, 0, nh, width, model, ms, ui)
                    y += nh
                if has_proc:
                    draw_proc_box(cv, y, 0, height - y, width, model, ms, jobs, ui)
        draw_bottom_line(cv, ui, keys_x)
        if ui.show_help:
            draw_overlay(cv, "help", HELP_LINES, logo=True)
        elif ui.banner:
            draw_overlay(cv, "result (Esc closes)", ui.banner[: max(1, height - 6)])
        elif ui.proc_info and "proc" in boxes and ui.proc_view == "procs":
            draw_overlay(cv, "info (Enter closes)", _selected_process(ms, ui))
    return cv


def cycle_focus(model: TopModel, ui: UIState, step: int) -> None:
    with model.lock:
        ids = [""] + [_clean_term_text(n.get("id", "?"), 24) or "?" for n in (model.summary.get("nodes") or []) if isinstance(n, dict)]
    pos = ids.index(ui.focus) if ui.focus in ids else 0
    ui.focus = ids[(pos + step) % len(ids)]
    ui.proc_sel = 0


def cycle_net(model: TopModel, ui: UIState, step: int) -> None:
    with model.lock:
        ms = model.metrics()
    keys = [k for k, _ in net_options(ms, ui)]
    pos = keys.index(ui.net_sel) if ui.net_sel in keys else 0
    ui.net_sel = keys[(pos + step) % len(keys)]


def handle_key(key: Any, ui: UIState, model: TopModel) -> str:
    """Apply a navigation/view key. Returns "quit", "handled", or "" for action keys the caller runs."""
    if isinstance(key, tuple):  # a click on a process
        ui.proc_info = ui.proc_sel == key[1] and not ui.proc_info  # a click on the selected one shows its details
        ui.proc_sel = key[1]
        return "handled"
    if key in ("q", "Q", "\x03"):
        return "quit"
    if key in ("?", "h", "H", "m", "M", "<KEY_F1>"):
        ui.show_help = not ui.show_help
        return "handled"
    if key == "\x1b":
        if ui.show_help or ui.banner or ui.proc_info:
            ui.show_help, ui.banner, ui.proc_info = False, [], False
        elif ui.proc_filter:
            ui.proc_filter = ""
        else:
            ui.show_help = True
        return "handled"
    if ui.show_help:
        return "handled"
    if key in ("1", "2", "3", "4"):
        name = BOXES[int(key) - 1]
        ui.boxes = ui.boxes ^ {name} or {name}
    elif key == "d":
        ui.show_disks = not ui.show_disks
    elif key == "\t":
        cycle_focus(model, ui, 1)
    elif key == "<KEY_BTAB>":
        cycle_focus(model, ui, -1)
    elif key in ("<KEY_UP>", "k"):
        ui.proc_sel = max(0, ui.proc_sel - 1)
    elif key in ("<KEY_DOWN>", "j"):
        ui.proc_sel += 1
    elif key == "<KEY_PPAGE>":
        ui.proc_sel = max(0, ui.proc_sel - 10)
    elif key == "<KEY_NPAGE>":
        ui.proc_sel += 10
    elif key == "<KEY_HOME>":
        ui.proc_sel = 0
    elif key == "<KEY_END>":
        ui.proc_sel = 10**6  # the next frame limits it to the last process
    elif key in ("\n", "\r"):
        if ui.banner:
            ui.banner = []
        else:
            ui.proc_info = not ui.proc_info
    elif key in ("<KEY_LEFT>", "<KEY_RIGHT>"):
        step = -1 if key == "<KEY_LEFT>" else 1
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
    elif key in (" ", "u"):
        ui.paused = not ui.paused
    elif key == "+":  # btop: + / - change the update interval by 100 ms
        ui.interval = min(MAX_INTERVAL, round(ui.interval + 0.1, 1))
    elif key == "-":
        ui.interval = max(MIN_INTERVAL, round(ui.interval - 0.1, 1))
    else:
        return ""
    return "handled"


# ---------------------------------------------------------------------------
# Snapshot (`pc btop --once`)
# ---------------------------------------------------------------------------


def canvas_to_ansi(cv: Canvas, mode: str = "256", glyphs: str = "braille") -> str:
    out = []
    for y in range(cv.h):
        parts = [f"{sgr(style, mode)}{_shown(text, style, mode, glyphs)}" for _x, text, style in cv.runs(y)]
        out.append("".join(parts) + "\033[0m")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Terminal
# ---------------------------------------------------------------------------


class TerminalError(RuntimeError):
    """This terminal cannot show a full-screen view."""


_KEYS = {
    "[A": "<KEY_UP>", "[B": "<KEY_DOWN>", "[C": "<KEY_RIGHT>", "[D": "<KEY_LEFT>", "[H": "<KEY_HOME>", "[F": "<KEY_END>",
    "[1~": "<KEY_HOME>", "[7~": "<KEY_HOME>", "[4~": "<KEY_END>", "[8~": "<KEY_END>", "[5~": "<KEY_PPAGE>", "[6~": "<KEY_NPAGE>",
    "[Z": "<KEY_BTAB>", "[11~": "<KEY_F1>", "[[A": "<KEY_F1>", "OP": "<KEY_F1>", "OM": "\n",
    "OA": "<KEY_UP>", "OB": "<KEY_DOWN>", "OC": "<KEY_RIGHT>", "OD": "<KEY_LEFT>", "OH": "<KEY_HOME>", "OF": "<KEY_END>",
}
_SEQUENCE = re.compile(r"\x1b(\[<\d+;\d+;\d+[Mm]|\[\[[A-E]|\[[0-9;?]*[ -/]*[@-~]|O[A-Za-z])")
_PARTIAL = re.compile(r"\x1b(\[[0-9;?<\[]*|O)?\Z")


def parse_keys(data: str) -> tuple[list[Any], str]:
    """Split terminal input into keys: characters, "<KEY_…>" names, ("click" | "wheel", x, y[, step]).

    Returns the keys and what is left of a sequence that has not arrived completely.
    """
    keys: list[Any] = []
    i = 0
    while i < len(data):
        if data[i] != "\x1b":
            keys.append(data[i])
            i += 1
            continue
        m = _SEQUENCE.match(data, i)
        if m is None:
            if _PARTIAL.match(data, i):
                return keys, data[i:]
            keys.append("\x1b")
            i += 1
            continue
        body = m[1]
        i = m.end()
        if body.startswith("[<"):
            button, col, row = (int(v) for v in body[2:-1].split(";"))
            if button in (64, 65):
                keys.append(("wheel", col - 1, row - 1, -3 if button == 64 else 3))
            elif button == 0 and body[-1] == "M":
                keys.append(("click", col - 1, row - 1))
        elif body in _KEYS:
            keys.append(_KEYS[body])
    return keys, ""


def _spans(columns: list[int], gap: int = 4) -> list[tuple[int, int]]:
    """Group changed columns into (start, end) pieces; a few unchanged cells cost less than moving the cursor."""
    spans: list[tuple[int, int]] = []
    for x in columns:
        if spans and x - spans[-1][1] < gap:
            spans[-1] = (spans[-1][0], x + 1)
        else:
            spans.append((x, x + 1))
    return spans


class _StderrTail(io.TextIOBase):
    """Stands in for stderr while the screen is ours; keeps the last messages for after the exit."""

    def __init__(self) -> None:
        self.parts: collections.deque[str] = collections.deque(maxlen=40)

    def write(self, text: str) -> int:
        self.parts.append(text)
        return len(text)


class Terminal:
    """Full-screen output and key input. Use as a context manager: the terminal is always put back."""

    ENTER = "\033[?1049h\033[?25l\033[?1000h\033[?1006h"  # own screen, no cursor, mouse clicks
    LEAVE = "\033[0m\033[?1006l\033[?1000l\033[?25h\033[?1049l"

    def __init__(self, mode: str | None = None, glyphs: str | None = None) -> None:
        import termios  # POSIX only; the caller falls back to the classic view

        self._termios = termios
        if os.environ.get("TERM", "") in ("", "dumb"):
            raise TerminalError("this terminal (TERM=%s) has no full-screen mode" % (os.environ.get("TERM") or "unset"))
        self.mode = mode or color_mode()
        self.glyphs = glyphs or glyph_mode()
        self.fd_in, self.fd_out = sys.stdin.fileno(), sys.stdout.fileno()
        self._saved: Any = None
        self._active = False
        self._prev: Canvas | None = None
        self._pending = ""
        self.queue: collections.deque[Any] = collections.deque()  # keys read but not handled yet
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._wake_r, self._wake_w = os.pipe()
        os.set_blocking(self._wake_w, False)
        self._handlers: dict[int, Any] = {}
        self._stderr: Any = None
        self._tail = _StderrTail()
        self._loggers: list[tuple[Any, Any]] = []

    def __enter__(self) -> Terminal:
        try:
            self._saved = self._termios.tcgetattr(self.fd_in)
        except self._termios.error as exc:
            raise TerminalError(str(exc)) from exc
        atexit.register(self.leave)
        if threading.current_thread() is threading.main_thread():
            for name, handler in (("SIGWINCH", self._on_resize), ("SIGTSTP", self._on_suspend), ("SIGTERM", self._on_stop), ("SIGHUP", self._on_stop)):
                if hasattr(signal, name):
                    num = getattr(signal, name)
                    self._handlers[num] = signal.signal(num, handler)
        # Warnings logged by background threads would be printed across the screen
        self._stderr, sys.stderr = sys.stderr, self._tail
        for logger in [logging.getLogger(), *(lg for lg in list(logging.root.manager.loggerDict.values()) if isinstance(lg, logging.Logger))]:
            for handler in logger.handlers:
                if isinstance(handler, logging.StreamHandler) and handler.stream in (self._stderr, sys.stdout):
                    self._loggers.append((handler, handler.setStream(self._tail)))
        self.enter()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.leave()
        for num, handler in self._handlers.items():
            signal.signal(num, handler if handler is not None else signal.SIG_DFL)
        self._handlers.clear()
        atexit.unregister(self.leave)
        for log_handler, stream in self._loggers:
            log_handler.setStream(stream)
        self._loggers.clear()
        sys.stderr = self._stderr
        if self._tail.parts:
            try:
                sys.stderr.write("".join(self._tail.parts))
            except (OSError, ValueError):
                pass

    def enter(self) -> None:
        """Take over the screen (also after `leave()`, e.g. when an SSH session ended)."""
        t = self._termios
        attrs = t.tcgetattr(self.fd_in)
        attrs[0] &= ~(t.IXON | t.ICRNL)
        attrs[3] &= ~(t.ICANON | t.ECHO | t.IEXTEN)  # ISIG stays: Ctrl+C and Ctrl+Z work as usual
        attrs[6][t.VMIN], attrs[6][t.VTIME] = 1, 0
        t.tcsetattr(self.fd_in, t.TCSADRAIN, attrs)
        self._active = True
        self._prev = None
        self._write(self.ENTER)

    def leave(self) -> None:
        """Give the screen back exactly as it was. Safe to call twice."""
        if not self._active:
            return
        self._active = False
        try:
            self._write(self.LEAVE)
        except OSError:
            pass  # the terminal window is gone
        try:
            self._termios.tcsetattr(self.fd_in, self._termios.TCSADRAIN, self._saved)
        except (self._termios.error, OSError):
            pass

    def _on_resize(self, *_a: Any) -> None:
        self.wake()

    def _on_stop(self, num: int, _frame: Any) -> None:
        raise SystemExit(128 + num)  # unwinds through __exit__

    def _on_suspend(self, *_a: Any) -> None:  # Ctrl+Z: the shell gets a normal screen, `fg` comes back
        was_active = self._active
        self.leave()
        os.kill(os.getpid(), signal.SIGSTOP)
        if was_active:
            self.enter()
            self.wake()

    def wake(self) -> None:
        """End a waiting `read_key()` (called from other threads and signal handlers)."""
        try:
            os.write(self._wake_w, b"x")
        except OSError:
            pass  # already full: it wakes up anyway

    def size(self) -> tuple[int, int]:
        try:
            size = os.get_terminal_size(self.fd_out)
        except OSError:
            return 80, 24
        return max(1, size.columns), max(1, size.lines)

    def read_key(self, timeout: float) -> Any:
        """The next key, or None after a `wake()` or when `timeout` seconds are up."""
        if not self.queue:
            self.queue.extend(self._read_keys(timeout))
        return self.queue.popleft() if self.queue else None

    def _read_keys(self, timeout: float) -> list[Any]:
        ready, _, _ = select.select([self.fd_in, self._wake_r], [], [], 0.03 if self._pending else timeout)
        if self._wake_r in ready:
            os.read(self._wake_r, 4096)
        if self.fd_in in ready:
            data = os.read(self.fd_in, 4096)
            if not data:
                raise EOFError("the terminal was closed")
            keys, self._pending = parse_keys(self._pending + self._decoder.decode(data))
            return keys
        if self._pending and not ready:  # nothing follows: it was the Esc key itself
            self._pending = ""
            return ["\x1b"]
        return []

    def _write(self, text: str) -> None:
        data = text.encode("utf-8" if self.glyphs != "ascii" else "ascii", "replace")
        while data:
            try:
                data = data[os.write(self.fd_out, data):]
            except BlockingIOError:
                select.select([], [self.fd_out], [], 1.0)

    def paint(self, cv: Canvas) -> None:
        """Show a frame, sending only the cells that differ from the last one."""
        prev = self._prev if self._prev is not None and (self._prev.w, self._prev.h) == (cv.w, cv.h) else None
        pen = "" if prev else sgr("default", self.mode, True)  # the colours the terminal writes in now
        out = [] if prev else [pen + "\033[2J"]
        for y in range(cv.h):
            spans = [(0, cv.w)]
            if prev:
                chars, styles, old_chars, old_styles = cv._chars[y], cv._styles[y], prev._chars[y], prev._styles[y]
                if chars == old_chars and styles == old_styles:
                    continue
                spans = _spans([x for x in range(cv.w) if chars[x] != old_chars[x] or styles[x] != old_styles[x]])
            for start, end in spans:
                out.append(f"\033[{y + 1};{start + 1}H")
                for _x, text, style in cv.runs(y, start, end):
                    colours = sgr(style, self.mode, True)
                    if colours != pen:
                        out.append(colours)
                        pen = colours
                    out.append(_shown(text, style, self.mode, self.glyphs))
        self._prev = cv
        if out:
            self._write("\033[?2026h\033[?7l" + "".join(out) + "\033[?7h\033[?2026l")  # one tearing-free update


class Poller(threading.Thread):
    """Fetches `cluster_summary()` + jobs in the background at the UI's interval."""

    def __init__(
        self, fetch: Callable[[], tuple[dict[str, Any], list[dict[str, Any]]]], model: TopModel, ui: UIState,
        on_change: Callable[[], None] | None = None,
    ) -> None:
        super().__init__(name="pc-top-poller", daemon=True)
        self.fetch = fetch
        self.model = model
        self.ui = ui
        self.on_change = on_change
        self.wake = threading.Event()
        self.stop_event = threading.Event()

    def run(self) -> None:
        while not self.stop_event.is_set():
            started = time.monotonic()
            if not self.ui.paused or not self.model.summary:
                try:
                    summary, jobs = self.fetch()
                    self.model.ingest(summary, jobs)
                except Exception as exc:  # keep the UI alive; show the error in the header
                    self.model.record_error(f"update failed: {exc}")
                if self.on_change:
                    self.on_change()
            wait = max(0.05, self.ui.interval - (time.monotonic() - started))
            self.wake.wait(wait)
            self.wake.clear()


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


class BtopApp:
    """The interactive view: keys and actions on top of `render_screen()`."""

    def __init__(self, controller: Any, ui: UIState, term: Terminal) -> None:
        self.controller = controller
        self.ui = ui
        self.term = term
        self.model = TopModel()
        self._attention_at = float("-inf")
        self._work = 0
        self.canvas: Canvas | None = None
        self.poller = Poller(self._fetch, self.model, ui, on_change=term.wake)

    def _fetch(self) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        if callable(getattr(self.controller, "cluster_summary_and_jobs", None)):
            summary, jobs = self.controller.cluster_summary_and_jobs()
        else:
            summary, jobs = self.controller.cluster_summary(), self.controller.get_all_jobs()
        if time.monotonic() - self._attention_at >= ATTENTION_EVERY_SEC:
            self._attention_at = time.monotonic()
            refresh_attention(self.ui, self.controller, summary)
        return summary, jobs

    def draw(self) -> None:
        self.canvas = render_screen(self.model, self.ui, *self.term.size())
        self.term.paint(self.canvas)

    def run(self) -> int:
        self.poller.start()
        try:
            while True:
                if not self.term.queue:  # keys that came in together need one new frame, not one each
                    self.draw()
                if self.press(self.term.read_key(IDLE_SEC)):
                    return 0
        except EOFError:
            return 0
        finally:
            self.poller.stop_event.set()
            self.poller.wake.set()

    def press(self, key: Any) -> bool:
        """Handle one key, click or wheel step. True to quit."""
        if isinstance(key, tuple):
            if key[0] == "wheel":
                self.ui.proc_sel = max(0, self.ui.proc_sel + key[3])
                return False
            if self.ui.show_help or self.ui.banner:
                key = "\x1b"
            else:
                key = self.canvas.hit(key[2], key[1]) if self.canvas else None
        if key is None:
            return False
        res = handle_key(key, self.ui, self.model)
        if res == "quit":
            return True
        if res == "handled":
            if key in (" ", "u", "-", "z"):
                self.poller.wake.set()
            return False
        self.action(key)
        return False

    def prompt(self, label: str, live_filter: bool = False) -> str:
        """Read a line in the bottom border. Esc cancels; the filter applies while you type."""
        ui = self.ui
        ui.prompt, ui.prompt_text = label, (ui.proc_filter if live_filter else "")
        try:
            while True:
                if live_filter:
                    ui.proc_filter = ui.prompt_text
                if not self.term.queue:
                    self.draw()
                key = self.term.read_key(IDLE_SEC)
                if key in ("\n", "\r"):
                    return ui.prompt_text.strip()
                if key == "\x1b":
                    return ""
                if key in ("\x7f", "\b"):
                    ui.prompt_text = ui.prompt_text[:-1]
                elif key == "\x15":  # Ctrl+U
                    ui.prompt_text = ""
                elif isinstance(key, str) and len(key) == 1 and key.isprintable() and len(ui.prompt_text) < 400:
                    ui.prompt_text += key
        finally:
            ui.prompt, ui.prompt_text = "", ""

    def background(self, waiting: str, job: Callable[[], list[str]]) -> None:
        """Run something slow without freezing the screen; its result replaces the waiting message."""
        self._work += 1
        ticket = self._work
        self.ui.banner = [waiting]

        def work() -> None:
            try:
                lines = job()
            except Exception as exc:
                lines = [f"Failed: {_clean_term_text(exc, 200)}"]
            if ticket == self._work:  # a newer action owns the message box
                self.ui.banner = lines
            self.poller.wake.set()
            self.term.wake()

        threading.Thread(target=work, name="pc-top-action", daemon=True).start()

    def action(self, key: str) -> None:
        ui, focus = self.ui, self.ui.focus
        if key in ("f", "/"):
            ui.proc_filter = self.prompt("filter> ", live_filter=True)
        elif key in ("x", "X"):
            target = "all" if key == "X" else (focus or "auto")
            label = {"all": "Run on all ready phones> ", "auto": "Auto-route> "}.get(target, f"Run on {target}> ")
            cmd = self.prompt(label)
            if cmd:
                self.background(f"Running: {_clean_term_text(cmd, 120)} ...", lambda: _run_command(self.controller, target, cmd, "top"))
        elif key == "C":
            self._cancel_job(focus)
        elif key == "t":
            self.background("Changing the transport mode ...", self._next_transport)
        elif key == "T":
            self.background("Probing USB and Wi-Fi ...", self._probe)
        elif key in ("s", "S"):
            self._ssh(focus)

    def _cancel_job(self, focus: str) -> None:
        if not focus:
            self.ui.banner = ["Focus a phone first (Tab) to cancel its job."]
            return
        with self.model.lock:
            node_jobs = next((n for n in self.model.jobs if n.get("node_id") == focus), {})
        active = [j for j in (node_jobs.get("active") or []) if isinstance(j, dict)]
        if not active:
            self.ui.banner = [f"No running job on {focus}."]
            return
        jid = str(active[0].get("job_id") or "")

        def cancel() -> list[str]:
            res = self.controller.cancel_node_job(focus, jid)
            return [f"Cancel {jid} on {focus}: " + ("done" if res.get("cancelled") else _clean_term_text(res.get("error", "failed"), 120))]

        self.background(f"Cancelling {jid} on {focus} ...", cancel)

    def _next_transport(self) -> list[str]:
        from .config import VALID_TRANSPORT_MODES

        with self.controller.config_lock:
            cur = self.controller.config.transport.mode
        pos = VALID_TRANSPORT_MODES.index(cur) if cur in VALID_TRANSPORT_MODES else 0
        nxt = VALID_TRANSPORT_MODES[(pos + 1) % len(VALID_TRANSPORT_MODES)]
        st = self.controller.transport.apply_mode(nxt)
        return [f"Transport mode: {nxt} (dual-plane {st.get('dual_plane_nodes', 0)}, failover {st.get('failover_nodes', 0)})"]

    def _probe(self) -> list[str]:
        st = self.controller.transport.probe_all()
        return [f"Probe done: mode {st.get('mode', 'auto')}, dual-plane {st.get('dual_plane_nodes', 0)}, "
                f"failover {st.get('failover_nodes', 0)}, offline {st.get('offline_nodes', 0)}"]

    def _ssh(self, focus: str) -> None:
        from .ssh_host_keys import learned_ssh_options

        if not focus:
            self.ui.banner = ["Focus a phone first (Tab) to open SSH."]
            return
        try:
            with self.controller.config_lock:
                node_cfg = self.controller.config.get_node(focus)
            host, port, _plane = self.controller.transport.control_ssh_endpoint(node_cfg)
        except (KeyError, ValueError) as exc:
            self.ui.banner = [f"SSH failed: {exc}"]
            return
        target = f"{node_cfg.ssh_user}@{host}" if node_cfg.ssh_user else host
        self.term.leave()
        try:
            rc = subprocess.call(["ssh", "-p", str(port), *learned_ssh_options(self.controller, node_cfg), "--", target])
            if rc != 0:
                self.ui.banner = [f"SSH to {node_cfg.id} exited with code {rc}"]
        except OSError as exc:
            self.ui.banner = [f"SSH failed: {exc}"]
        finally:
            self.term.enter()


def run_btop(controller: Any, refresh_sec: float = 2.0, *, mode: str | None = None, glyphs: str | None = None, ui: UIState | None = None) -> int:
    """Interactive btop-style UI. Returns an exit code; raises TerminalError or ImportError when it cannot run here."""
    ui = ui or UIState()
    ui.interval = max(MIN_INTERVAL, min(MAX_INTERVAL, float(refresh_sec)))
    try:
        with Terminal(mode, glyphs) as term:
            return BtopApp(controller, ui, term).run()
    except KeyboardInterrupt:
        return 0
