"""A saved summary of the app catalog, so that `pc apps list` and `pc apps search` start quickly.

Reading and checking more than a thousand profile files takes longer than everything else such a command
does. The summary holds the few fields those commands print. It is used only while every profile file and
every PhoneCluster code file is exactly the one it was made from (inode, size, change times); otherwise
the catalog is read as always and the summary is written again.

It lives in the user's cache folder, so it also works when PhoneCluster itself is installed read-only.
Deleting it is harmless. Nothing here is used to deploy an app. Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

# What the browsing commands need (`app_browser`: filter_profiles, category_summary, tag_counts, render_profile_rows).
FIELDS = ("name", "type", "mode", "category", "tags", "description", "hardware_notes", "services", "preferred_tiers",
          "min_ram_mb", "ports", "thermal_pausable", "source")
# A file changed this recently could change again without a visible difference in its times.
SETTLE_SEC = 3.0


def index_path() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "phonecluster" / "catalog-index.json"


def _fingerprint(*folders: tuple[Path, str]) -> tuple[str, float]:
    """A value that differs after any change to a file with that ending in one of `folders`, and when the last was."""
    newest = 0.0
    parts: list[str] = []
    for folder, suffix in folders:
        parts.append(f"{folder}\n")
        try:
            with os.scandir(folder) as it:
                entries = [e for e in it if e.name.endswith(suffix)]
        except FileNotFoundError:
            continue  # most installs have no folder for custom profiles
        rows = []
        for entry in entries:
            st = entry.stat()
            newest = max(newest, st.st_ctime)
            rows.append(f"{entry.name}\0{st.st_dev} {st.st_ino} {st.st_size} {st.st_mtime_ns} {st.st_ctime_ns}\n")
        parts.extend(sorted(rows))
    return hashlib.sha256("".join(parts).encode("utf-8", "surrogateescape")).hexdigest(), newest


def _read(key: str) -> list[dict[str, Any]] | None:
    try:
        data = json.loads(index_path().read_bytes())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("key") != key or not isinstance(data.get("profiles"), list):
        return None
    return data["profiles"]


def _write(key: str, profiles: list[dict[str, Any]]) -> None:
    path = index_path()
    try:
        if Path.home().stat().st_uid != os.geteuid():
            return  # `sudo pc` with the user's HOME must not leave root's files there
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".catalog-index.", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"key": key, "profiles": profiles}, separators=(",", ":")))
            os.replace(tmp, path)
        except BaseException:
            os.unlink(tmp)
            raise
    except OSError:
        pass  # without a summary the next command only takes longer


def browse_profiles(apps_dir: Path | None = None) -> list[dict[str, Any]]:
    """The profiles of `AppCatalog().list_profiles()`, sorted by name, each with only the `FIELDS` it has."""
    code_dir = Path(__file__).resolve().parent
    apps_dir = apps_dir or code_dir.parent / "apps"
    if not apps_dir.is_dir():  # installed as a wheel
        from .apps import default_apps_dir

        apps_dir = default_apps_dir()
    apps_dir = apps_dir.resolve()
    custom_dir = (apps_dir / "custom").resolve()
    started = time.time()
    try:
        key, newest = _fingerprint((apps_dir, ".json"), (custom_dir, ".json"), (code_dir, ".py"))
    except OSError:
        key, newest = "", 0.0
    if key:
        saved = _read(key)
        if saved is not None:
            return saved

    from . import apps

    profiles = apps.AppCatalog(apps_dir=apps_dir, custom_dir=custom_dir).list_profiles(read_only=True)
    rows = [{k: p[k] for k in FIELDS if k in p} for p in profiles]
    # With a profile that cannot be used, the catalog is read every time, so that its warning is not lost.
    unusable = any(clean is None for _sig, clean, _error in apps._PROFILE_CACHE.values())
    if key and not unusable and newest < started - SETTLE_SEC:
        _write(key, rows)
    return rows
