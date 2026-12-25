"""What a container host (above all a Raspberry Pi) gets wrong by default, read from /proc and /sys.

Each worker reports these facts with its health, so `pc doctor` on the Master can explain them for every device.
Nothing here changes a setting: the fixes need root and a reboot, so they stay with the owner.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

_ROOT = Path("/")


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").replace("\x00", "").strip()
    except OSError:
        return ""


def memory_limits_enforced(root: Path = _ROOT) -> bool | None:
    """False when the kernel ignores container memory limits (Raspberry Pi OS ships that way). None: unknown."""
    v2 = _read(root / "sys/fs/cgroup/cgroup.controllers")
    if v2:
        return "memory" in v2.split()
    for line in _read(root / "proc/cgroups").splitlines():
        cols = line.split()
        if len(cols) == 4 and cols[0] == "memory":
            return cols[3] == "1"
    return None


def undervoltage(root: Path = _ROOT) -> bool | None:
    """True when the Pi's firmware reports a weak power supply since boot. None: not a Pi, or not readable."""
    for name in sorted((root / "sys/class/hwmon").glob("hwmon*/name")):
        if _read(name) == "rpi_volt":
            alarm = _read(name.parent / "in0_lcrit_alarm")
            return alarm == "1" if alarm in {"0", "1"} else None
    return None


def on_sd_card(path: Path | str, root: Path = _ROOT) -> bool | None:
    """Does `path` live on an SD card? None when its disk cannot be told (btrfs, overlay, ...)."""
    probe = Path(path)
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    try:
        dev = os.stat(probe).st_dev
        disk = os.path.realpath(root / f"sys/dev/block/{os.major(dev)}:{os.minor(dev)}")
    except OSError:
        return None
    if not os.path.isdir(disk):
        return None
    match = re.search(r"/(mmcblk\d+)(?:/|$)", disk)
    if match is None:
        return False
    # eMMC (phones, Compute Modules) also shows up as mmcblk, but reports type MMC.
    kind = _read(Path(disk[: match.end(1)]) / "device/type")
    return kind == "SD" if kind else None


def file_watchers(root: Path = _ROOT) -> int | None:
    """How many programs of one user may watch files at once. All containers of Docker share root's number."""
    raw = _read(root / "proc/sys/fs/inotify/max_user_instances")
    return int(raw) if raw.isdigit() else None


def read_host_facts(data_root: Path | str | None = None, root: Path = _ROOT) -> dict[str, Any]:
    """The facts behind `host_advice`. Reads a handful of small files, so it can run with every health check."""
    facts: dict[str, Any] = {
        "model": _read(root / "proc/device-tree/model")[:80],
        "page_kb": int(os.sysconf("SC_PAGE_SIZE")) // 1024,
        "memory_limits": memory_limits_enforced(root),
        "undervoltage": undervoltage(root),
        "file_watchers": file_watchers(root),
        "sd_card": on_sd_card(data_root, root) if data_root else None,
    }
    return {k: v for k, v in facts.items() if v not in (None, "")}


def host_advice(facts: Any) -> list[tuple[str, str, str, str]]:
    """`(topic, status, what is wrong, how to fix it)` for one device's facts. Empty when all is well."""
    if not isinstance(facts, dict):
        return []
    is_pi = "raspberry pi" in str(facts.get("model") or "").lower()
    out: list[tuple[str, str, str, str]] = []
    if facts.get("undervoltage") is True:
        out.append((
            "Power Supply", "warn", "The power supply is too weak: the voltage has dropped since the last start",
            "Use the official 27 W USB-C supply (Pi 5), and give USB disks their own power.",
        ))
    if facts.get("memory_limits") is False:
        out.append((
            "Memory Limits", "warn", "The kernel ignores memory limits, so one app can use up all memory",
            "Add `cgroup_enable=memory cgroup_memory=1` to the end of the single line in /boot/firmware/cmdline.txt, then reboot."
            if is_pi else "Start the kernel with `cgroup_enable=memory`, then reboot.",
        ))
    watchers = facts.get("file_watchers")
    if isinstance(watchers, int) and not isinstance(watchers, bool) and watchers < 256:
        out.append((
            "File Watchers", "info", f"Only {watchers} programs may watch files at once; with many apps some fail to start (EMFILE, inotify)",
            "echo fs.inotify.max_user_instances=1024 | sudo tee /etc/sysctl.d/60-phonecluster-watchers.conf && sudo sysctl --system",
        ))
    page_kb = facts.get("page_kb")
    if isinstance(page_kb, int) and not isinstance(page_kb, bool) and page_kb > 4:
        out.append((
            "Memory Pages", "info", f"The kernel uses {page_kb} KB memory pages; a few apps only start with 4 KB ones",
            "If an app stops with 'Unsupported system page size', add `kernel=kernel8.img` to /boot/firmware/config.txt and reboot."
            if is_pi else "If an app stops with 'Unsupported system page size', start a kernel with 4 KB pages.",
        ))
    if is_pi and facts.get("sd_card") is True:
        out.append((
            "App Storage", "info", "App data is on the SD card, which databases and cameras wear out",
            "Start the Pi from an SSD (USB 3 or NVMe) before you rely on it, and keep `pc apps backup` running.",
        ))
    return out
