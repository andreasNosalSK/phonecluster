"""Master MicroSD Wear Guard (tmpfs runtime, mount inspection, log rotation caps) & offline app digest audit.

Zero third-party dependencies (Python 3.9+ stdlib only). Designed for 24/7 Raspberry Pi /
SBC / phone Master nodes running on MicroSD or eMMC flash storage.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any

DEFAULT_MAX_LOG_FILE_BYTES = 5 * 1024 * 1024   # 5 MiB per active log file
DEFAULT_MAX_LOG_TOTAL_BYTES = 25 * 1024 * 1024  # 25 MiB total log directory cap
DEFAULT_MAX_LOG_BACKUPS = 3
DEFAULT_MIN_FREE_MB = 256.0
DEFAULT_WARN_FREE_MB = 512.0

_TMPFS_TYPES = frozenset({"tmpfs", "ramfs", "devtmpfs"})
_FLASH_WEAR_FS_TYPES = frozenset({"ext4", "ext3", "ext2", "f2fs", "btrfs", "vfat", "exfat", "xfs"})
_MOUNT_OCTAL_RE = re.compile(r"\\([0-7]{3})")
_BACKUP_LOG_RE = re.compile(r"^(.+\.(?:log|out|err))\.([1-9][0-9]*)$")
_ACTIVE_LOG_SUFFIXES = (".log", ".out", ".err")
_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
_PINNED_VERSION_TAG_RE = re.compile(r"^v?\d+\.\d+(?:\.\d+)?(?:[._-][A-Za-z0-9._-]+)?$")


def _unescape_mount_field(raw: str) -> str:
    return _MOUNT_OCTAL_RE.sub(lambda m: chr(int(m.group(1), 8)), raw)


def _nearest_existing_ancestor(path: Path) -> Path:
    cur = path
    while True:
        if cur.exists():
            return cur
        parent = cur.parent
        if parent == cur:
            return cur
        cur = parent


def _normalized_abs_path(path: Path) -> str:
    """Resolve existing ancestor components without failing when the leaf does not exist yet."""
    expanded = path.expanduser()
    if expanded.exists() and not expanded.is_symlink():
        try:
            return str(expanded.resolve())
        except OSError:
            pass
    parts: list[str] = []
    cur = expanded
    while not cur.exists():
        parts.append(cur.name)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    try:
        base = cur.resolve() if cur.exists() else cur
    except OSError:
        base = cur
    for part in reversed(parts):
        if part:
            base = base / part
    return os.path.abspath(str(base))


def inspect_filesystem_mount(
    path: str | Path,
    *,
    proc_mounts: Path = Path("/proc/mounts"),
) -> dict[str, Any]:
    """Inspect mountpoint, fstype, mount options (`noatime`/`relatime`), and free space for `path`."""
    target = Path(path).expanduser()
    abs_str = _normalized_abs_path(target)
    probe = _nearest_existing_ancestor(Path(abs_str))

    best_mp = "/"
    best_dev = ""
    best_fs = "unknown"
    best_opts: list[str] = []
    best_len = -1

    try:
        mount_file = Path(proc_mounts)
        if mount_file.is_file():
            for raw_line in mount_file.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                fields = line.split()
                if len(fields) < 4:
                    continue
                dev = _unescape_mount_field(fields[0])
                mp = _unescape_mount_field(fields[1])
                fstype = fields[2]
                opts = [o.strip() for o in fields[3].split(",") if o.strip()]
                mp_norm = "/" if mp == "/" else mp.rstrip("/")
                matched = (
                    mp_norm == "/"
                    or abs_str == mp_norm
                    or abs_str.startswith(mp_norm + "/")
                )
                if matched and len(mp_norm) >= best_len:
                    best_len = len(mp_norm)
                    best_mp = mp_norm
                    best_dev = dev
                    best_fs = fstype
                    best_opts = opts
    except OSError:
        pass

    opt_set = set(best_opts)
    total_mb = 0.0
    free_mb = 0.0
    used_mb = 0.0
    used_pct = 0.0
    try:
        usage = shutil.disk_usage(probe)
        total_mb = round(usage.total / (1024 * 1024), 1)
        free_mb = round(usage.free / (1024 * 1024), 1)
        used_mb = round(usage.used / (1024 * 1024), 1)
        used_pct = round((usage.used / usage.total) * 100.0, 1) if usage.total > 0 else 0.0
    except OSError:
        pass

    return {
        "path": str(target),
        "resolved_path": abs_str,
        "mountpoint": best_mp,
        "device": best_dev,
        "fstype": best_fs,
        "on_tmpfs": best_fs in _TMPFS_TYPES,
        "noatime": "noatime" in opt_set,
        "relatime": "relatime" in opt_set,
        "nodiratime": "nodiratime" in opt_set,
        "read_only": "ro" in opt_set,
        "options": sorted(opt_set),
        "free_mb": free_mb,
        "total_mb": total_mb,
        "used_mb": used_mb,
        "used_pct": used_pct,
    }


def _check_not_symlink_path(path: Path) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing symlinked directory path: {path}")
    # Also refuse if the immediate parent is a symlink when it's a runtime target leaf
    if path.parent.is_symlink():
        # Allow standard Linux `/var/run -> /run`, refuse user-controlled leaf symlinks
        try:
            if str(path.parent) not in {"/var/run"}:
                raise ValueError(f"Refusing symlinked parent directory: {path.parent}")
        except OSError as exc:
            raise ValueError(f"Cannot inspect parent directory {path.parent}: {exc}") from exc


def _prepare_private_runtime_dir(path: Path) -> Path:
    """Create/verify a private 0700 non-symlink directory owned by the current user."""
    _check_not_symlink_path(path)
    if path.exists():
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"Runtime path exists and is not a regular directory: {path}")
        if os.name != "nt" and hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise PermissionError(f"Runtime directory {path} is owned by another user (uid={st.st_uid})")
    else:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
    st_after = path.lstat()
    if stat.S_ISLNK(st_after.st_mode) or not stat.S_ISDIR(st_after.st_mode):
        raise ValueError(f"Refusing non-directory/symlink runtime path: {path}")
    if os.name != "nt":
        if hasattr(os, "getuid") and st_after.st_uid != os.getuid():
            raise PermissionError(f"Runtime directory {path} is owned by another user (uid={st_after.st_uid})")
        os.chmod(path, 0o700)
    if not os.access(path, os.R_OK | os.W_OK | os.X_OK):
        raise PermissionError(f"Runtime directory {path} is not writable")
    return path


def resolve_ephemeral_runtime_dir(
    *,
    prefer_tmpfs: bool = True,
    fallback_dir: Path | None = None,
    proc_mounts: Path = Path("/proc/mounts"),
) -> dict[str, Any]:
    """Resolve and secure a 0700 ephemeral runtime directory, preferring tmpfs over MicroSD.

    Candidate order when ``prefer_tmpfs=True``:
      1. ``/run/phonecluster`` (when mounted on tmpfs and writable by the current user)
      2. ``$XDG_RUNTIME_DIR/phonecluster`` (when on tmpfs and writable)
      3. ``fallback_dir`` (or ``~/.cache/phonecluster/run``)

    Strictly refuses symlinks and enforces ``0700`` permissions.
    """
    refused_symlinks: list[str] = []
    fallback = (
        Path(fallback_dir).expanduser()
        if fallback_dir is not None
        else Path.home() / ".cache" / "phonecluster" / "run"
    )
    # Fail immediately if caller explicitly passed a symlink fallback_dir
    if fallback.is_symlink():
        raise ValueError(f"Refusing symlinked runtime fallback directory: {fallback}")

    if prefer_tmpfs:
        candidates: list[Path] = [Path("/run/phonecluster")]
        xdg_raw = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        if xdg_raw:
            xdg_path = Path(xdg_raw)
            if xdg_path.is_absolute():
                if xdg_path.is_symlink():
                    refused_symlinks.append(str(xdg_path))
                else:
                    candidates.append(xdg_path / "phonecluster")

        for cand in candidates:
            if cand.is_symlink():
                refused_symlinks.append(str(cand))
                continue
            fs_probe = inspect_filesystem_mount(cand, proc_mounts=proc_mounts)
            if not fs_probe["on_tmpfs"]:
                continue
            try:
                prepared = _prepare_private_runtime_dir(cand)
            except ValueError:
                refused_symlinks.append(str(cand))
                continue
            except OSError:
                continue
            fs_info = inspect_filesystem_mount(prepared, proc_mounts=proc_mounts)
            return {
                "path": str(prepared),
                "on_tmpfs": bool(fs_info["on_tmpfs"]),
                "fstype": fs_info["fstype"],
                "mountpoint": fs_info["mountpoint"],
                "free_mb": fs_info["free_mb"],
                "fallback_used": False,
                "refused_symlinks": refused_symlinks,
            }

    prepared_fb = _prepare_private_runtime_dir(fallback)
    fb_fs = inspect_filesystem_mount(prepared_fb, proc_mounts=proc_mounts)
    return {
        "path": str(prepared_fb),
        "on_tmpfs": bool(fb_fs["on_tmpfs"]),
        "fstype": fb_fs["fstype"],
        "mountpoint": fb_fs["mountpoint"],
        "free_mb": fb_fs["free_mb"],
        "fallback_used": True,
        "refused_symlinks": refused_symlinks,
    }


def _atomic_write_file(dest: Path, data: bytes, mode: int = 0o600) -> None:
    if dest.is_symlink() or dest.parent.is_symlink():
        raise ValueError(f"Refusing to write through symlink: {dest}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            if hasattr(os, "fchmod"):
                with contextlib.suppress(OSError):
                    os.fchmod(fh.fileno(), mode)
            fh.write(data)
            fh.flush()
            with contextlib.suppress(OSError):
                os.fsync(fh.fileno())
        if dest.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink: {dest}")
        os.replace(tmp_path, dest)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _read_tail_bytes(path: Path, max_bytes: int) -> bytes:
    if max_bytes <= 0:
        return b""
    with path.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        start = max(0, size - max_bytes)
        fh.seek(start)
        return fh.read(max_bytes)


def _is_log_entry(name: str) -> tuple[bool, bool, str, int]:
    """Return `(is_log, is_backup, base_name, backup_index)` for a directory entry filename."""
    if name.startswith("."):
        return False, False, "", 0
    m = _BACKUP_LOG_RE.fullmatch(name)
    if m:
        return True, True, m.group(1), int(m.group(2))
    if any(name.endswith(sfx) for sfx in _ACTIVE_LOG_SUFFIXES):
        return True, False, name, 0
    return False, False, "", 0


def enforce_log_rotation_caps(
    log_dir: str | Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_LOG_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_LOG_TOTAL_BYTES,
    max_backups: int = DEFAULT_MAX_LOG_BACKUPS,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Audit and optionally rotate/truncate oversized log files to protect MicroSD flash storage."""
    if max_file_bytes < 1024:
        raise ValueError("max_file_bytes must be >= 1024")
    if max_total_bytes < max_file_bytes:
        raise ValueError("max_total_bytes must be >= max_file_bytes")
    if max_backups < 0:
        raise ValueError("max_backups must be >= 0")

    target = Path(log_dir).expanduser()
    if target.is_symlink():
        raise ValueError(f"Refusing symlinked log directory: {target}")
    if not target.exists():
        return {
            "log_dir": str(target),
            "dry_run": bool(dry_run),
            "max_file_bytes": int(max_file_bytes),
            "max_total_bytes": int(max_total_bytes),
            "max_backups": int(max_backups),
            "files_scanned": 0,
            "total_bytes_before": 0,
            "total_bytes_after": 0,
            "bytes_reclaimed": 0,
            "oversized_files": [],
            "rotated_files": [],
            "pruned_files": [],
            "truncated_files": [],
            "skipped_symlinks": [],
        }
    if not target.is_dir():
        raise ValueError(f"log_dir is not a directory: {target}")

    skipped_symlinks: list[str] = []
    active_files: list[Path] = []
    backup_files: list[tuple[Path, str, int]] = []
    sizes_before: dict[Path, int] = {}

    for entry in sorted(target.iterdir(), key=lambda p: p.name):
        if entry.is_symlink():
            skipped_symlinks.append(str(entry))
            continue
        if not entry.is_file():
            continue
        is_log, is_bak, base_name, bak_idx = _is_log_entry(entry.name)
        if not is_log:
            continue
        try:
            sz = entry.stat().st_size
        except OSError:
            continue
        sizes_before[entry] = sz
        if is_bak:
            backup_files.append((entry, base_name, bak_idx))
        else:
            active_files.append(entry)

    total_before = sum(sizes_before.values())
    oversized_files: list[dict[str, Any]] = []
    rotated_files: list[dict[str, Any]] = []
    pruned_files: list[dict[str, Any]] = []
    truncated_files: list[dict[str, Any]] = []

    # Track virtual sizes for dry_run simulation or live state
    sim_sizes: dict[Path, int] = dict(sizes_before)

    # 1. Prune backups exceeding max_backups
    for bak_path, _base, idx in sorted(backup_files, key=lambda x: x[2], reverse=True):
        if idx > max_backups:
            old_sz = sim_sizes.pop(bak_path, 0)
            if not dry_run:
                with contextlib.suppress(OSError):
                    bak_path.unlink(missing_ok=True)
            pruned_files.append({"path": str(bak_path), "bytes_freed": old_sz, "reason": "exceeds_max_backups"})

    # 2. Rotate or cap oversized active log files
    for log_path in active_files:
        cur_sz = sim_sizes.get(log_path, 0)
        if cur_sz <= max_file_bytes:
            continue
        oversized_files.append({"path": str(log_path), "size_bytes": cur_sz, "limit_bytes": max_file_bytes})
        if max_backups > 0:
            # Shift backups: .(max_backups-1) -> .max_backups, ..., .1 -> .2
            oldest = target / f"{log_path.name}.{max_backups}"
            if oldest in sim_sizes or (not dry_run and oldest.exists() and not oldest.is_symlink()):
                freed = sim_sizes.pop(oldest, oldest.stat().st_size if oldest.exists() and not oldest.is_symlink() else 0)
                if not dry_run and not oldest.is_symlink():
                    with contextlib.suppress(OSError):
                        oldest.unlink(missing_ok=True)
                pruned_files.append({"path": str(oldest), "bytes_freed": freed, "reason": "rotation_shift"})

            for i in range(max_backups - 1, 0, -1):
                src = target / f"{log_path.name}.{i}"
                dst = target / f"{log_path.name}.{i + 1}"
                if src in sim_sizes:
                    sim_sizes[dst] = sim_sizes.pop(src)
                    if not dry_run and src.is_file() and not src.is_symlink() and not dst.is_symlink():
                        os.replace(src, dst)

            bak1 = target / f"{log_path.name}.1"
            kept_tail_len = min(cur_sz, max_file_bytes)
            if not dry_run:
                tail = _read_tail_bytes(log_path, kept_tail_len)
                _atomic_write_file(bak1, tail, mode=0o600)
                # Copy-truncate in place to preserve inode for open daemon loggers
                with log_path.open("r+b") as fh:
                    fh.seek(0)
                    fh.truncate(0)
            sim_sizes[bak1] = kept_tail_len
            sim_sizes[log_path] = 0
            rotated_files.append(
                {
                    "path": str(log_path),
                    "backup_path": str(bak1),
                    "previous_bytes": cur_sz,
                    "backup_bytes": kept_tail_len,
                }
            )
        else:
            # No backups allowed: keep last max_file_bytes in place
            keep_len = max_file_bytes
            if not dry_run:
                tail = _read_tail_bytes(log_path, keep_len)
                with log_path.open("r+b") as fh:
                    fh.seek(0)
                    fh.write(tail)
                    fh.truncate(len(tail))
            sim_sizes[log_path] = keep_len
            truncated_files.append(
                {
                    "path": str(log_path),
                    "previous_bytes": cur_sz,
                    "new_bytes": keep_len,
                    "reason": "max_file_bytes",
                }
            )

    # 3. Enforce max_total_bytes: prune oldest numbered backups first, then cap active logs
    def _total_now() -> int:
        return sum(sim_sizes.values())

    if _total_now() > max_total_bytes:
        # Sort backup entries by highest index then oldest mtime
        rem_backups: list[tuple[int, float, Path]] = []
        for p in list(sim_sizes.keys()):
            _il, is_bak, _bn, idx = _is_log_entry(p.name)
            if is_bak:
                try:
                    mt = p.stat().st_mtime if p.exists() else 0.0
                except OSError:
                    mt = 0.0
                rem_backups.append((-idx, mt, p))
        rem_backups.sort()
        for _neg_idx, _mt, bpath in rem_backups:
            if _total_now() <= max_total_bytes:
                break
            freed = sim_sizes.pop(bpath, 0)
            if not dry_run and bpath.exists() and not bpath.is_symlink():
                with contextlib.suppress(OSError):
                    bpath.unlink(missing_ok=True)
            pruned_files.append({"path": str(bpath), "bytes_freed": freed, "reason": "max_total_bytes"})

    if _total_now() > max_total_bytes:
        # Still above total cap: truncate largest remaining active log files to fit budget
        rem_active = sorted(
            [(sz, p) for p, sz in sim_sizes.items() if sz > 0],
            key=lambda item: item[0],
            reverse=True,
        )
        for cur_sz, apath in rem_active:
            excess = _total_now() - max_total_bytes
            if excess <= 0:
                break
            new_sz = max(0, cur_sz - excess)
            if not dry_run and apath.is_file() and not apath.is_symlink():
                tail = _read_tail_bytes(apath, new_sz) if new_sz > 0 else b""
                with apath.open("r+b") as fh:
                    fh.seek(0)
                    if tail:
                        fh.write(tail)
                    fh.truncate(len(tail))
            sim_sizes[apath] = new_sz
            truncated_files.append(
                {
                    "path": str(apath),
                    "previous_bytes": cur_sz,
                    "new_bytes": new_sz,
                    "reason": "max_total_bytes",
                }
            )

    total_after = _total_now()
    return {
        "log_dir": str(target),
        "dry_run": bool(dry_run),
        "max_file_bytes": int(max_file_bytes),
        "max_total_bytes": int(max_total_bytes),
        "max_backups": int(max_backups),
        "files_scanned": len(sizes_before),
        "total_bytes_before": int(total_before),
        "total_bytes_after": int(total_after),
        "bytes_reclaimed": max(0, int(total_before - total_after)),
        "oversized_files": oversized_files,
        "rotated_files": rotated_files,
        "pruned_files": pruned_files,
        "truncated_files": truncated_files,
        "skipped_symlinks": skipped_symlinks,
    }


def _detect_audit_runtime_path(
    runtime_dir: str | Path | None,
    proc_mounts: Path,
) -> Path:
    if runtime_dir is not None:
        return Path(runtime_dir).expanduser()
    run_pc = Path("/run/phonecluster")
    if run_pc.exists() and not run_pc.is_symlink() and os.access(run_pc, os.W_OK | os.X_OK):
        return run_pc
    xdg_raw = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg_raw:
        xdg_p = Path(xdg_raw)
        if xdg_p.is_absolute() and not xdg_p.is_symlink() and xdg_p.is_dir():
            cand = xdg_p / "phonecluster"
            if inspect_filesystem_mount(cand, proc_mounts=proc_mounts)["on_tmpfs"]:
                return cand
    if Path("/run").is_dir() and os.access("/run", os.W_OK | os.X_OK):
        if inspect_filesystem_mount(run_pc, proc_mounts=proc_mounts)["on_tmpfs"]:
            return run_pc
    return Path.home() / ".cache" / "phonecluster" / "run"


def _sum_log_bytes(dirs: list[Path]) -> int:
    total = 0
    seen: set[Path] = set()
    for d in dirs:
        if not d.exists() or d.is_symlink() or not d.is_dir():
            continue
        try:
            rd = d.resolve()
        except OSError:
            continue
        if rd in seen:
            continue
        seen.add(rd)
        try:
            for entry in d.iterdir():
                if entry.is_symlink() or not entry.is_file():
                    continue
                is_log, _is_bak, _bn, _idx = _is_log_entry(entry.name)
                if is_log:
                    with contextlib.suppress(OSError):
                        total += entry.stat().st_size
        except OSError:
            continue
    return total


def run_storage_audit(
    *,
    config_path: str | Path | None = None,
    state_dir: str | Path | None = None,
    runtime_dir: str | Path | None = None,
    proc_mounts: Path = Path("/proc/mounts"),
    min_free_mb: float = DEFAULT_MIN_FREE_MB,
    warn_free_mb: float = DEFAULT_WARN_FREE_MB,
    max_log_bytes: int = DEFAULT_MAX_LOG_TOTAL_BYTES,
) -> dict[str, Any]:
    """Run a read-only Master MicroSD Wear Guard audit (tmpfs runtime, mount options, free space, log size)."""
    rt_path = _detect_audit_runtime_path(runtime_dir, proc_mounts)
    rt_fs = inspect_filesystem_mount(rt_path, proc_mounts=proc_mounts)
    on_tmpfs = bool(rt_fs["on_tmpfs"])

    explicit_state = state_dir is not None
    if state_dir is not None:
        st_path = Path(state_dir).expanduser()
    elif config_path is not None:
        st_path = Path(config_path).expanduser().parent
    else:
        st_path = Path.home() / ".phonecluster"

    state_fs = inspect_filesystem_mount(st_path, proc_mounts=proc_mounts)

    log_dirs = [st_path, st_path / "logs"]
    if not explicit_state:
        log_dirs.append(Path.home() / ".phonecluster" / "logs")
    log_bytes = _sum_log_bytes(log_dirs)

    free_mb = float(state_fs["free_mb"])
    used_pct = float(state_fs["used_pct"])
    free_space_ok = (free_mb >= min_free_mb) and (used_pct < 95.0) and not bool(state_fs["read_only"])

    status = "ok"
    recommendations: list[str] = []

    if state_fs["read_only"]:
        status = "fail"
        recommendations.append(
            f"State filesystem {state_fs['mountpoint']} ({state_fs['fstype']}) is mounted read-only; check dmesg/fsck."
        )
    if free_mb < min_free_mb or used_pct >= 95.0:
        status = "fail"
        recommendations.append(
            f"Critical low disk space on {state_fs['mountpoint']}: {free_mb:.1f} MB free ({used_pct:.1f}% used). "
            "Prune old backups/logs immediately."
        )
    elif free_mb < warn_free_mb or used_pct >= 88.0:
        if status == "ok":
            status = "warn"
        recommendations.append(
            f"Low disk headroom on {state_fs['mountpoint']}: {free_mb:.1f} MB free ({used_pct:.1f}% used)."
        )

    if not on_tmpfs:
        if status == "ok":
            status = "warn"
        recommendations.append(
            f"Ephemeral runtime dir ({rt_path}) is on '{rt_fs['fstype']}', not tmpfs; "
            "configure RuntimeDirectory=phonecluster (/run/phonecluster) or tmpfs $XDG_RUNTIME_DIR to cut MicroSD wear."
        )

    if state_fs["fstype"] in _FLASH_WEAR_FS_TYPES and not state_fs["noatime"] and not state_fs["relatime"]:
        if status == "ok":
            status = "warn"
        recommendations.append(
            f"Mount {state_fs['mountpoint']} ({state_fs['fstype']}) lacks 'noatime'/'relatime'; "
            "add 'noatime' in /etc/fstab to reduce MicroSD write amplification."
        )

    if log_bytes > max_log_bytes:
        if status == "ok":
            status = "warn"
        recommendations.append(
            f"Log footprint is {log_bytes / (1024 * 1024):.1f} MB (cap {max_log_bytes / (1024 * 1024):.1f} MB); "
            "run log rotation caps (`enforce_log_rotation_caps`)."
        )

    return {
        "status": status,
        "runtime_dir": str(rt_path),
        "runtime_dir_fs": rt_fs,
        "on_tmpfs": on_tmpfs,
        "state_dir": str(st_path),
        "state_dir_fs": state_fs,
        "free_space_ok": free_space_ok,
        "free_mb": free_mb,
        "used_pct": used_pct,
        "log_bytes": int(log_bytes),
        "log_mb": round(log_bytes / (1024 * 1024), 2),
        "max_log_bytes": int(max_log_bytes),
        "recommendations": recommendations,
    }


def _classify_docker_image(image: str) -> tuple[str, str, str]:
    """Classify a Docker image ref into `(classification, severity, recommendation)`."""
    ref = str(image or "").strip()
    if not ref:
        return "untagged", "warn", "Empty Docker image reference."
    if _DIGEST_RE.search(ref):
        return "pinned_digest", "ok", ""
    # Strip any trailing digest-like fragment if malformed
    if "@" in ref:
        return "untagged", "warn", f"Image '{ref}' has an invalid digest format; use @sha256:<64-hex>."
    last_slash = ref.rfind("/")
    tag_colon = ref.find(":", last_slash + 1)
    if tag_colon == -1:
        return (
            "untagged",
            "warn",
            f"Image '{ref}' has no explicit tag (implicitly mutable :latest); pin a semver tag or @sha256 digest.",
        )
    tag = ref[tag_colon + 1 :].strip()
    if not tag:
        return "untagged", "warn", f"Image '{ref}' has an empty tag; pin a semver tag or @sha256 digest."
    if tag.lower() == "latest":
        return (
            "mutable_latest",
            "warn",
            f"Image '{ref}' uses mutable ':latest'; pin a release tag (e.g. :v1.2.3) or immutable @sha256 digest.",
        )
    if _PINNED_VERSION_TAG_RE.fullmatch(tag):
        return (
            "pinned_version",
            "ok",
            f"Image '{ref}' pins version tag ':{tag}'; optionally append @sha256:<digest> for full immutability.",
        )
    return (
        "floating_tag",
        "warn",
        f"Image '{ref}' uses floating/channel tag ':{tag}'; consider pinning an explicit semver tag or @sha256 digest.",
    )


def check_app_image_digests(
    apps_dir: str | Path | None = None,
    *,
    strict: bool = False,
) -> dict[str, Any]:
    """Offline-safe audit of all Tier 3 Docker image references in ``apps/*.json``.

    Flags mutable ``:latest``, untagged, and floating major/channel tags versus pinned
    semver tags and immutable ``@sha256:`` digests without requiring network access.
    """
    from .apps import default_apps_dir

    directory = Path(apps_dir).expanduser() if apps_dir is not None else default_apps_dir()
    findings: list[dict[str, Any]] = []
    parse_errors: list[dict[str, str]] = []
    counts = {
        "pinned_digest": 0,
        "pinned_version": 0,
        "floating_tag": 0,
        "mutable_latest": 0,
        "untagged": 0,
    }

    try:
        if directory.is_symlink():
            raise ValueError("Catalog directory is a symlink")
        manifests = sorted(
            p for p in directory.iterdir()
            if p.suffix == ".json" and not p.is_symlink() and p.is_file()
        )
        if not manifests:
            raise ValueError("No catalog manifests found")
    except (OSError, ValueError) as exc:
        manifests = []
        parse_errors.append({"file": str(directory), "error": str(exc)})

    for manifest_path in manifests:
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            parse_errors.append({"file": manifest_path.name, "error": str(exc)})
            continue
        if not isinstance(data, dict):
            parse_errors.append({"file": manifest_path.name, "error": "Manifest must be a JSON object"})
            continue
        app_name = str(data.get("name") or manifest_path.stem)
        adapters = data.get("adapters")
        if not isinstance(adapters, dict) or "tier3_docker" not in adapters:
            continue
        tier3 = adapters["tier3_docker"]
        image = tier3.get("image") if isinstance(tier3, dict) else None
        if not isinstance(image, str) or not image.strip():
            parse_errors.append({"file": manifest_path.name, "error": "Tier 3 adapter needs an image reference"})
            continue
        img_str = image.strip()
        classification, severity, rec = _classify_docker_image(img_str)
        counts[classification] += 1
        findings.append(
            {
                "app": app_name,
                "file": manifest_path.name,
                "image": img_str,
                "classification": classification,
                "severity": severity,
                "recommendation": rec,
            }
        )

    total_images = sum(counts.values())
    has_unpinned = (counts["mutable_latest"] + counts["untagged"] + counts["floating_tag"]) > 0
    exit_code = 1 if (parse_errors or (strict and has_unpinned)) else 0

    return {
        "apps_dir": str(directory),
        "total_images": total_images,
        "pinned_digest": counts["pinned_digest"],
        "pinned_version": counts["pinned_version"],
        "floating_tag": counts["floating_tag"],
        "mutable_latest": counts["mutable_latest"],
        "untagged": counts["untagged"],
        "parse_errors": parse_errors,
        "findings": findings,
        "exit_code": exit_code,
    }
