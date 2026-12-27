"""Copy this project for a test, without what other tests or the owner of the folder keep in it."""

from __future__ import annotations

import shutil
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
# *.pcjob.* are scripts of jobs that other tests run at this moment: they vanish while they are copied.
LEFT_OUT = (".git", ".claude", "__pycache__", "logs", "build", "*.egg-info", "cluster.json", "*.pcjob.*",
            "*.zip", "phonecluster-performance-kit-v2", "gh")


def copy_project(target: Path) -> None:
    shutil.copytree(REPO, target, ignore=shutil.ignore_patterns(*LEFT_OUT))
