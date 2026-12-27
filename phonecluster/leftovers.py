"""Removes what a process was still writing when it was killed or the power went.

Files are written under a temporary name (`.<name>.<8 random characters>.tmp`) and then renamed, so a crash never
damages the file itself. The temporary one stays behind, though, and nothing ever writes to that name again. For a
backup it can be hundreds of megabytes, and it is never a whole backup.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import stat
import tempfile
import time
from pathlib import Path

LOG = logging.getLogger("phonecluster.leftovers")

HALF_WRITTEN = re.compile(r"\..+\.[a-z0-9_]{8}\.tmp")
HALF_BACKUP = re.compile(r"\.snap-.+\.tar\.gz(\.pcenc)?\.[a-z0-9_]{8}\.tmp")
JOB_SCRIPT_MARK = ".pcjob"  # in the name of every script that a job runs from a temporary file
JOB_SCRIPT = re.compile(r"pc_.+_[a-z0-9_]{8}\.pcjob\.[A-Za-z0-9]{1,10}")

RESTORE_MARK = ".pcrestore.tmp"  # in the name of every file that a restore writes next to the app's own files
HALF_RESTORE = re.compile(r"\..*\.[a-z0-9_]{8}\.pcrestore\.tmp")
RESTORE_FOLDER = re.compile(r"\.restore-[A-Za-z0-9._-]+-[a-z0-9_]{8}")  # next to the app's data
TEMP_FOLDER = re.compile(r"pc-(wrest|restore-test|backup-verify|offsite)-[a-z0-9_]{8}")  # they hold unpacked backups

MIN_AGE_SEC = 3600.0  # younger ones may still be written, also by another process
JOB_SCRIPT_MIN_AGE_SEC = 2 * 86400.0  # a job runs for a day at most
TEMP_FOLDER_MIN_AGE_SEC = 86400.0  # an upload of one backup can take hours
FIRST_SWEEP_SEC = MIN_AGE_SEC + 300.0  # after the start: by then the leftovers of the last run are old enough
SWEEP_EVERY_SEC = 86400.0


def sweep(folder: Path | str, names: re.Pattern[str] = HALF_WRITTEN, *, min_age_sec: float | None = MIN_AGE_SEC) -> int:
    """Delete the files directly in `folder` whose whole name matches. Returns the number of bytes freed.

    `min_age_sec=None` is for a caller that holds the lock of everybody who writes there.
    """
    freed = 0
    try:
        if os.path.islink(folder):
            return 0
        with os.scandir(folder) as entries:
            found = [e for e in entries if names.fullmatch(e.name)]
    except OSError:
        return 0
    for entry in found:
        try:
            st = entry.stat(follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode) or (min_age_sec is not None and time.time() - st.st_mtime < min_age_sec):
                continue
            os.unlink(entry.path)
        except OSError:
            continue
        freed += st.st_size
        LOG.info("Removed %s (%d bytes), left behind when a write was cut short", entry.path, st.st_size)
    return freed


def sweep_folders(folder: Path | str, names: re.Pattern[str], *, min_age_sec: float | None) -> int:
    """Delete the folders directly in `folder` whose whole name matches and which are this user's. Returns how many."""
    try:
        if os.path.islink(folder):
            return 0
        with os.scandir(folder) as entries:
            found = [e for e in entries if names.fullmatch(e.name)]
    except OSError:
        return 0
    count = 0
    for entry in found:
        try:
            st = entry.stat(follow_symlinks=False)
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid()
                    or (min_age_sec is not None and time.time() - st.st_mtime < min_age_sec)):
                continue
            shutil.rmtree(entry.path)  # does not follow links
        except OSError as exc:
            LOG.warning("Could not remove %s, left behind by a restore that was cut short: %s", entry.path, exc)
            continue
        count += 1
        LOG.info("Removed %s, left behind when the work on a backup was cut short", entry.path)
    return count


def sweep_temp_folders() -> int:
    """Unpacked backups in the system's temporary folders, which are not emptied everywhere (Termux)."""
    return sum(sweep_folders(d, TEMP_FOLDER, min_age_sec=TEMP_FOLDER_MIN_AGE_SEC)
               for d in dict.fromkeys((tempfile.gettempdir(), "/dev/shm")))


def sweep_tree(root: Path | str, names: re.Pattern[str]) -> int:
    """Delete matching files anywhere below `root`, for a caller that knows that nobody writes such files now."""
    if os.path.islink(root):
        return 0
    return sum(sweep(folder, names, min_age_sec=None) for folder, _dirs, _files in os.walk(root))


class DailySweep:
    """Says when to look for leftovers: a good hour after the start, then once a day."""

    def __init__(self) -> None:
        self._next = time.monotonic() + FIRST_SWEEP_SEC

    def due(self) -> bool:
        now = time.monotonic()
        if now < self._next:
            return False
        self._next = now + SWEEP_EVERY_SEC
        return True
