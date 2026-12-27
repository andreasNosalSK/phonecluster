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
PROC_DIR = Path("/proc")
_CPU_HWMON_NAMES = {"coretemp", "k10temp", "zenpower", "cpu_thermal", "cpu-thermal", "soc_thermal", "scpi_sensors"}

# Filesystems that hold user data; pseudo filesystems (proc, tmpfs, overlay, squashfs ...) are skipped.
_REAL_FS = {"ext2", "ext3", "ext4", "f2fs", "xfs", "btrfs", "vfat", "exfat", "ntfs", "ntfs3", "zfs", "sdcardfs", "fuseblk"}
_CPU_THERMAL_RE = re.compile(r"cpu|x86_pkg|soc|tsens|cluster|core|apc|mtktscpu", re.I)
_MAX_MOUNTS = 8
_MAX_IFACES = 8


def _read(path: Path) -> str:
    try:
        with open(path, "rb", buffering=0) as fh:  # for many tiny files much cheaper than `Path.read_text`
            return fh.read().decode("utf-8", errors="ignore")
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


_CPU_SOURCES_TTL_SEC = 300.0
_cpu_sources_cache: dict[tuple[Path, ...], tuple[float, tuple[str, list[Path], list[Path], list[Path]]]] = {}


def _cpu_sources(
    cpuinfo_path: Path, cpu_dir: Path, thermal_dir: Path, hwmon_dir: Path
) -> tuple[str, list[Path], list[Path], list[Path]]:
    """CPU model name and the frequency, thermal zone and hwmon files to read.

    None of this changes while the system runs, short of a driver or a CPU core coming up late, so it
    is looked up again every few minutes only: a phone can have a hundred thermal zones to tell apart.
    """
    key = (cpuinfo_path, cpu_dir, thermal_dir, hwmon_dir)
    now = time.monotonic()
    cached = _cpu_sources_cache.get(key)
    if cached is not None and now - cached[0] < _CPU_SOURCES_TTL_SEC:
        return cached[1]
    model = ""
    for line in _read(cpuinfo_path).splitlines():
        label, _, val = line.partition(":")
        label = label.strip().lower()
        if label in {"model name", "hardware", "processor", "cpu model"} and val.strip() and not val.strip().isdigit():
            model = val.strip()
            if label == "model name":
                break
    freq_files: list[Path] = []
    zone_files: list[Path] = []
    hwmon_files: list[Path] = []
    try:
        freq_files = sorted(cpu_dir.glob("cpu[0-9]*/cpufreq/scaling_cur_freq"))
    except OSError:
        pass
    try:
        for zone in sorted(thermal_dir.glob("thermal_zone*")):
            # Check the cheap type file first: reading a zone's temp makes the kernel poll that sensor,
            # and phones expose dozens of non-CPU zones (battery, PMIC, skin, modem ...).
            if _CPU_THERMAL_RE.search(_read(zone / "type").strip()):
                zone_files.append(zone / "temp")
    except OSError:
        pass
    try:
        for mon in sorted(hwmon_dir.glob("hwmon*")):
            if _read(mon / "name").strip() in _CPU_HWMON_NAMES:
                hwmon_files.extend(sorted(mon.glob("temp*_input")))
    except OSError:
        pass
    sources = (model, freq_files, zone_files, hwmon_files)
    _cpu_sources_cache[key] = (now, sources)
    return sources


def read_cpu_info(
    cpuinfo_path: Path = CPUINFO_PATH,
    cpu_dir: Path = CPU_SYS_DIR,
    thermal_dir: Path = THERMAL_DIR,
    hwmon_dir: Path = HWMON_DIR,
) -> dict[str, Any]:
    """CPU model name, average current frequency (MHz) and hottest CPU thermal zone (°C)."""
    model, freq_files, zone_files, hwmon_files = _cpu_sources(cpuinfo_path, cpu_dir, thermal_dir, hwmon_dir)
    freqs = []
    for path in freq_files:
        raw = _read(path).strip()
        if raw.isdigit():
            freqs.append(int(raw) / 1000.0)
    temps = []
    for path in zone_files:
        raw = _read(path).strip().lstrip("-")
        if not raw.isdigit():
            continue
        val = int(raw) / (1000.0 if int(raw) > 1000 else 1.0)
        if 0 < val < 150:
            temps.append(val)
    if not temps:  # PCs and some boards expose the CPU sensor only through hwmon (coretemp, k10temp ...)
        for path in hwmon_files:
            raw = _read(path).strip()
            if raw.isdigit() and 0 < int(raw) / 1000.0 < 150:
                temps.append(int(raw) / 1000.0)
    return {
        "cpu_model": model[:48],
        "cpu_freq_mhz": round(sum(freqs) / len(freqs)) if freqs else None,
        "cpu_temp_c": round(max(temps), 1) if temps else None,
    }


_USER_NAMES: dict[int, str] = {}


def _user_name(uid: int) -> str:
    name = _USER_NAMES.get(uid)
    if name is None:
        try:
            import pwd

            name = pwd.getpwuid(uid).pw_name
        except (ImportError, KeyError, OverflowError):
            name = str(uid)
        if len(_USER_NAMES) < 512:
            _USER_NAMES[uid] = name
    return name


# Like ps: control characters (newlines, terminal escapes) in names and command lines print as spaces.
_CTRL_TO_SPACE = bytes(0x20 if (b < 0x20 or b == 0x7F) else b for b in range(256))


def _read_small(path: str) -> bytes:
    fd = os.open(path, os.O_RDONLY)
    try:
        return os.read(fd, 8192)
    finally:
        os.close(fd)


def _read_process_table_proc(limit: int, proc_dir: Path) -> list[dict[str, Any]] | None:
    """`ps -eo pid,pcpu,pmem,rss,nlwp,user,comm,args` computed straight from /proc, without a subprocess.

    The worker samples this every few seconds, and forking + exec'ing `ps` from a 50 MB Python process
    cost more CPU than the sample itself on phone ARM cores. %CPU and %MEM follow procps: lifetime CPU
    time over elapsed time since the process started, and resident memory over MemTotal. Only the
    `limit` busiest rows pay for the owner and command line lookups. Returns None when /proc is not
    usable, so the caller can fall back to `ps`.
    """
    root = str(proc_dir)
    try:
        hertz = os.sysconf("SC_CLK_TCK")
        page_kb = os.sysconf("SC_PAGE_SIZE") // 1024
        try:
            uptime = float(_read_small(f"{root}/uptime").split()[0])
        except PermissionError:  # Android
            uptime = time.clock_gettime(time.CLOCK_BOOTTIME)
        mem_total_kb = 0
        for line in _read_small(f"{root}/meminfo").splitlines():
            if line.startswith(b"MemTotal:"):
                mem_total_kb = int(line.split()[1])
                break
        names = os.listdir(root)
    except (OSError, ValueError, IndexError):
        return None
    if hertz <= 0 or page_kb <= 0:
        return None
    rows: list[tuple[float, float, int, int, int, bytes]] = []
    for entry in names:
        if not entry.isdigit():
            continue
        try:
            raw = _read_small(f"{root}/{entry}/stat")
        except OSError:
            continue  # exited between listdir and open, or hidden by hidepid
        lpar, rpar = raw.find(b"("), raw.rfind(b")")
        if lpar < 0 or rpar < lpar:
            continue
        fields = raw[rpar + 2:].split(None, 22)
        if len(fields) < 22:
            continue
        try:
            total_ticks = int(fields[11]) + int(fields[12])
            threads = int(fields[17])
            start_ticks = int(fields[19])
            rss_kb = int(fields[21]) * page_kb
        except ValueError:
            continue
        elapsed = uptime - start_ticks / hertz
        cpu = (total_ticks / hertz) * 100.0 / elapsed if elapsed > 0 else 0.0
        mem = rss_kb * 100.0 / mem_total_kb if mem_total_kb > 0 else 0.0
        rows.append((round(cpu, 1), round(mem, 1), int(entry), rss_kb, threads, raw[lpar + 1:rpar]))
    if not rows:
        return None
    rows.sort(key=lambda r: (r[0], r[1]), reverse=True)
    out: list[dict[str, Any]] = []
    for cpu, mem, pid, rss_kb, threads, raw_comm in rows:
        comm = raw_comm.translate(_CTRL_TO_SPACE).decode("utf-8", errors="replace")
        if comm == "ps":
            continue
        try:
            uid = os.stat(f"{root}/{pid}").st_uid
            cmdline = _read_small(f"{root}/{pid}/cmdline")
        except OSError:
            continue  # exited while we were reading
        args = cmdline.rstrip(b"\0").translate(_CTRL_TO_SPACE).decode("utf-8", errors="replace").strip()
        out.append(
            {
                "pid": pid,
                "cpu_pct": cpu,
                "mem_pct": mem,
                "mem_mb": round(rss_kb / 1024, 1),
                "threads": threads,
                "user": _user_name(uid)[:16],
                "name": comm[:32],
                "command": (args or f"[{comm}]")[:120],
            }
        )
        if len(out) >= limit:
            break
    return out


def read_process_table(limit: int = 15, timeout_sec: float = 1.5, proc_dir: Path = PROC_DIR) -> list[dict[str, Any]]:
    """Top processes by CPU with btop's columns: pid, program, command, threads, user, mem, cpu.

    Keys `pid`, `cpu_pct`, `mem_pct`, `name` match the older `top_processes` format. Reads /proc
    directly when it can and only runs `ps` where /proc is unavailable. Returns [] when `ps` cannot
    produce the extra columns (older toybox), so callers fall back to the old reader.
    """
    from_proc = _read_process_table_proc(limit, proc_dir)
    if from_proc is not None:
        return from_proc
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
