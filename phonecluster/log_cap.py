"""Keeps the log file that a daemon was started with (`... >> worker.log 2>&1`) from growing without end.

The boot scripts on phones send the output of a daemon that runs for months to one file. When that file is
larger than `MAX_BYTES`, it is renamed to `<name>.1` (replacing the previous one) and the daemon goes on in a
new file. Nothing is copied, so there is no moment at which a line or the file can be lost: after a crash or a
power cut the lines are in `<name>` or in `<name>.1`.

Under systemd the output goes to the journal, which has its own limit, and nothing here happens.
"""

from __future__ import annotations

import logging
import os
import stat
import sys

MAX_BYTES = 5 * 1024 * 1024


def _own_log_path(fd: int) -> str:
    """Path of the regular file `fd` appends to, or "" if it is anything else."""
    try:
        import fcntl

        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_APPEND:
            return ""
        path = os.readlink(f"/proc/self/fd/{fd}")
        return path if os.path.samestat(os.lstat(path), st) else ""
    except (ImportError, OSError, ValueError):
        return ""


def rotate(path: str, fds: list[int]) -> bool:
    """Move the log at `path` aside and let `fds` continue in a new file. False if that is not possible."""
    old = f"{path}.1"
    st = os.stat(path)
    os.replace(path, old)
    try:
        new = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except OSError:
        os.replace(old, path)
        return False
    try:
        os.fchmod(new, stat.S_IMODE(st.st_mode))
        for fd in fds:
            os.dup2(new, fd)
    finally:
        os.close(new)
    if st.st_size > 2 * MAX_BYTES:
        _keep_end(old)  # it grew before there was a limit
    return True


def _keep_end(path: str) -> None:
    from pathlib import Path

    from .state_vault import _atomic_write_bytes

    with open(path, "rb") as fh:
        fh.seek(-MAX_BYTES, os.SEEK_END)
        fh.readline()  # the rest of a line
        end = fh.read()
    _atomic_write_bytes(Path(path), end, mode=stat.S_IMODE(os.stat(path).st_mode))


class LogCap(logging.Handler):
    """Looks at the size of the log after each line, so an idle daemon needs no timer for it."""

    def __init__(self) -> None:
        super().__init__()
        self._files: dict[str, list[int]] = {}
        for fd in (1, 2):
            if path := _own_log_path(fd):
                self._files.setdefault(path, []).append(fd)

    def emit(self, record: logging.LogRecord) -> None:
        for path, fds in list(self._files.items()):
            try:
                if os.fstat(fds[0]).st_size <= MAX_BYTES:
                    continue
                if _own_log_path(fds[0]) != path or not rotate(path, fds):
                    del self._files[path]  # somebody else moved or removed it: leave it to them
            except (OSError, ValueError) as exc:
                self._files.pop(path, None)
                print(f"Could not limit the size of {path}: {exc}", file=sys.stderr)


def cap_own_log() -> None:
    """Limit the size of the file(s) this process writes its output to, if any."""
    cap = LogCap()
    if cap._files:
        root = logging.getLogger()
        if not root.handlers:  # Python prints warnings itself only while there is no handler at all
            root.addHandler(logging.StreamHandler())
        root.addHandler(cap)
