"""Extra btop-style telemetry for `pc top`: memory detail, mounts + disk IO, per-interface network,
CPU model/frequency/temperature, and a process table.

Every reader is best effort: Android often blocks /proc and /sys files, so each function returns
empty/None values instead of raising. The worker adds these as optional `/health` fields; older
Masters ignore them and `pc top` shows "not reported" when they are missing. Stdlib only.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

MEMINFO_PATH = Path("/proc/meminfo")
MOUNTS_PATH = Path("/proc/mounts")
DISKSTATS_PATH = Path("/proc/diskstats")
NET_DEV_PATH = Path("/proc/net/dev")
CPUINFO_PATH = Path("/proc/cpuinfo")
CPU_SYS_DIR = Path("/sys/devices/system/cpu")
THERMAL_DIR = Path("/sys/class/thermal")
HWMON_DIR = Path("/sys/class/hwmon")
_CPU_HWMON_NAMES = {"coretemp", "k10temp", "zenpower", "cpu_thermal", "cpu-thermal", "soc_thermal", "scpi_sensors"}

# Filesystems that hold user data; pseudo filesystems (proc, tmpfs, overlay, squashfs ...) are skipped.
_REAL_FS = {"ext2", "ext3", "ext4", "f2fs", "xfs", "btrfs", "vfat", "exfat", "ntfs", "ntfs3", "zfs", "sdcardfs", "fuseblk"}
_CPU_THERMAL_RE = re.compile(r"cpu|x86_pkg|soc|tsens|cluster|core|apc|mtktscpu", re.I)
_MAX_MOUNTS = 8
_MAX_IFACES = 8


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def read_memory_detail(meminfo_path: Path = MEMINFO_PATH) -> dict[str, int]:
    """`mem_cached_mb` and `mem_free_mb` (btop's "Cached" and "Free"); zeros when unreadable."""
    vals: dict[str, int] = {}
    for line in _read(meminfo_path).splitlines():
        key, _, rest = line.partition(":")
        parts = rest.split()
        if parts and parts[0].isascii() and parts[0].isdigit():
            vals[key.strip()] = int(parts[0])
    cached = vals.get("Cached", 0) + vals.get("Buffers", 0) + vals.get("SReclaimable", 0)
    return {"mem_cached_mb": cached // 1024, "mem_free_mb": vals.get("MemFree", 0) // 1024}


def _unescape_mount(path: str) -> str:
    return path.replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\")


def read_disk_mounts(
    mounts_path: Path = MOUNTS_PATH, extra_paths: tuple[str, ...] = (), limit: int = _MAX_MOUNTS
) -> list[dict[str, Any]]:
    """Real mounted filesystems with size and usage. One entry per device (the first mount point wins)."""
    seen_dev: set[str] = set()
    out: list[dict[str, Any]] = []
    candidates: list[tuple[str, str, str]] = []
    for line in _read(mounts_path).splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        dev, mnt, fstype = parts[0], _unescape_mount(parts[1]), parts[2]
        if fstype in _REAL_FS and dev.startswith("/"):
            candidates.append((dev, mnt, fstype))
    for p in extra_paths:
        if p:
            candidates.append(("", p, ""))
    for dev, mnt, fstype in candidates:
        key = dev or mnt
        if key in seen_dev:
            continue
        try:
            st = os.statvfs(mnt)
        except OSError:
            continue
        total = st.f_blocks * st.f_frsize
        if total <= 0:
            continue
        free = st.f_bavail * st.f_frsize
        seen_dev.add(key)
        out.append(
            {
                "mount": mnt[:64],
                "device": os.path.basename(os.path.realpath(dev))[:32] if dev else "",
                "fstype": fstype[:16],
                "total_gb": round(total / 1024**3, 2),
                "used_gb": round(max(0, total - free) / 1024**3, 2),
                "free_gb": round(free / 1024**3, 2),
            }
        )
        if len(out) >= limit:
            break
    return out


def _read_diskstats(path: Path = DISKSTATS_PATH) -> dict[str, tuple[int, int]]:
    """device -> (sectors read, sectors written)."""
    out: dict[str, tuple[int, int]] = {}
    for line in _read(path).splitlines():
        parts = line.split()
        if len(parts) >= 10 and parts[5].isdigit() and parts[9].isdigit():
            out[parts[2]] = (int(parts[5]), int(parts[9]))
    return out


class DiskIoSampler:
    """Per-device read/write KB/s from /proc/diskstats deltas (512-byte sectors)."""

    def __init__(self, path: Path = DISKSTATS_PATH) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._prev = _read_diskstats(path)
        self._prev_ts = time.monotonic()
        self._last: dict[str, tuple[float, float]] = {}

    def sample(self) -> dict[str, tuple[float, float]]:
        with self._lock:
            now = time.monotonic()
            curr = _read_diskstats(self._path)
            if not curr:
                return {}
            dt = now - self._prev_ts
            if dt < 0.2:
                return dict(self._last)
            rates: dict[str, tuple[float, float]] = {}
            for dev, (rd, wr) in curr.items():
                prev = self._prev.get(dev)
                if prev is None:
                    continue
                rates[dev] = (
                    round(max(0, rd - prev[0]) * 512 / 1024 / dt, 1),
                    round(max(0, wr - prev[1]) * 512 / 1024 / dt, 1),
                )
            self._prev, self._prev_ts, self._last = curr, now, rates
            return dict(rates)


def _read_iface_bytes(path: Path = NET_DEV_PATH) -> dict[str, tuple[int, int]]:
    out: dict[str, tuple[int, int]] = {}
    for line in _read(path).splitlines()[2:]:
        if ":" not in line:
            continue
        name, rest = line.split(":", 1)
        name = name.strip()
        cols = rest.split()
        if name == "lo" or name.startswith("dummy") or len(cols) < 9:
            continue
        if cols[0].isdigit() and cols[8].isdigit():
            out[name] = (int(cols[0]), int(cols[8]))
    return out


class NetIfaceSampler:
    """Per-interface download/upload KB/s plus byte totals since boot."""

    def __init__(self, path: Path = NET_DEV_PATH) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._prev = _read_iface_bytes(path)
        self._prev_ts = time.monotonic()
        self._last: list[dict[str, Any]] = []

    def sample(self, limit: int = _MAX_IFACES) -> list[dict[str, Any]]:
        with self._lock:
            now = time.monotonic()
            curr = _read_iface_bytes(self._path)
            dt = now - self._prev_ts
            if not curr:
                return []
            if dt < 0.2:
                return [dict(x) for x in self._last]
            rows: list[dict[str, Any]] = []
            for name, (rx, tx) in curr.items():
                prx, ptx = self._prev.get(name, (rx, tx))
                rows.append(
                    {
                        "name": name[:16],
                        "rx_kbps": round(max(0, rx - prx) / 1024 / dt, 1),
                        "tx_kbps": round(max(0, tx - ptx) / 1024 / dt, 1),
                        "rx_total_mb": round(rx / 1024**2, 1),
                        "tx_total_mb": round(tx / 1024**2, 1),
                    }
                )
            # Busiest (by total traffic) first so the interesting interfaces survive the limit
            rows.sort(key=lambda r: (r["rx_total_mb"] + r["tx_total_mb"]), reverse=True)
            self._prev, self._prev_ts, self._last = curr, now, rows[:limit]
            return [dict(x) for x in self._last]


def read_cpu_info(
    cpuinfo_path: Path = CPUINFO_PATH,
    cpu_dir: Path = CPU_SYS_DIR,
    thermal_dir: Path = THERMAL_DIR,
    hwmon_dir: Path = HWMON_DIR,
) -> dict[str, Any]:
    """CPU model name, average current frequency (MHz) and hottest CPU thermal zone (°C)."""
    model = ""
    for line in _read(cpuinfo_path).splitlines():
        key, _, val = line.partition(":")
        key = key.strip().lower()
        if key in {"model name", "hardware", "processor", "cpu model"} and val.strip() and not val.strip().isdigit():
            model = val.strip()
            if key == "model name":
                break
    freqs = []
    try:
        for d in sorted(cpu_dir.glob("cpu[0-9]*/cpufreq/scaling_cur_freq")):
            raw = _read(d).strip()
            if raw.isdigit():
                freqs.append(int(raw) / 1000.0)
    except OSError:
        pass
    temps = []
    try:
        for zone in sorted(thermal_dir.glob("thermal_zone*")):
            ztype = _read(zone / "type").strip()
            raw = _read(zone / "temp").strip().lstrip("-")
            if not raw.isdigit() or not _CPU_THERMAL_RE.search(ztype):
                continue
            val = int(raw) / (1000.0 if int(raw) > 1000 else 1.0)
            if 0 < val < 150:
                temps.append(val)
    except OSError:
        pass
    if not temps:  # PCs and some boards expose the CPU sensor only through hwmon (coretemp, k10temp ...)
        try:
            for mon in sorted(hwmon_dir.glob("hwmon*")):
                if _read(mon / "name").strip() not in _CPU_HWMON_NAMES:
                    continue
                for inp in sorted(mon.glob("temp*_input")):
                    raw = _read(inp).strip()
                    if raw.isdigit() and 0 < int(raw) / 1000.0 < 150:
                        temps.append(int(raw) / 1000.0)
        except OSError:
            pass
    return {
        "cpu_model": model[:48],
        "cpu_freq_mhz": round(sum(freqs) / len(freqs)) if freqs else None,
        "cpu_temp_c": round(max(temps), 1) if temps else None,
    }


def read_process_table(limit: int = 15, timeout_sec: float = 1.5) -> list[dict[str, Any]]:
    """Top processes by CPU with btop's columns: pid, program, command, threads, user, mem, cpu.

    Keys `pid`, `cpu_pct`, `mem_pct`, `name` match the older `top_processes` format. Returns [] when
    `ps` cannot produce the extra columns (older toybox), so callers fall back to the old reader.
    """
    ps_bin = shutil.which("ps")
    if not ps_bin:
        return []
    try:
        raw = subprocess.check_output(
            [ps_bin, "-eo", "pid,pcpu,pmem,rss,nlwp,user,comm,args", "--sort=-pcpu"],
            stderr=subprocess.DEVNULL,
            timeout=timeout_sec,
        ).decode("utf-8", errors="replace")
    except (subprocess.SubprocessError, OSError):
        return []
    rows: list[dict[str, Any]] = []
    for line in raw.splitlines()[1:]:
        parts = line.split(None, 7)
        if len(parts) < 7 or not parts[0].isdigit():
            continue
        name = parts[6].strip()
        if name in {"ps"}:
            continue
        try:
            cpu, mem = float(parts[1]), float(parts[2])
            rss_kb, threads = int(parts[3]), int(parts[4])
        except ValueError:
            continue
        rows.append(
            {
                "pid": int(parts[0]),
                "cpu_pct": round(cpu, 1),
                "mem_pct": round(mem, 1),
                "mem_mb": round(rss_kb / 1024, 1),
                "threads": threads,
                "user": parts[5][:16],
                "name": name[:32],
                "command": (parts[7] if len(parts) > 7 else name)[:120],
            }
        )
    rows.sort(key=lambda r: (r["cpu_pct"], r["mem_pct"]), reverse=True)
    return rows[:limit]
