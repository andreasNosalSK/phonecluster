"""A signed code update writes only the files that differ, and ends in the same state as before."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from phonecluster.auth import ReplayCache
from phonecluster.state_vault import build_signed_update_manifest, verify_and_apply_update_manifest

_TOKEN = "worker_secret_token_abc123"


class TestUnchangedFiles(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.repo, self.state = self.root / "worker", self.root / "state"
        self.prev = self.state / "backups" / "prev-code" / "phonecluster"

    def _update(self, version: int, files: dict[str, str]) -> dict:
        src = self.root / f"v{version}" / "phonecluster"
        src.mkdir(parents=True)
        for name, text in files.items():
            (src / name).write_text(text, encoding="utf-8")
        manifest = build_signed_update_manifest(src.parent, version=f"v1.0.{version}", commit_sha=f"{version}" * 40,
                                                node_token=_TOKEN)
        self.fsyncs = 0

        def count(_fd: int) -> None:
            self.fsyncs += 1

        with mock.patch.object(os, "fsync", side_effect=count):
            return verify_and_apply_update_manifest(manifest, node_token=_TOKEN, repo_root=self.repo, state_dir=self.state,
                                                    replay_cache=ReplayCache(ttl_sec=600.0))

    def _read(self, folder: Path) -> dict[str, str]:
        return {p.name: p.read_text(encoding="utf-8") for p in folder.iterdir()}

    def test_only_changed_files_are_written(self) -> None:
        same = {f"m{i}.py": f"x = {i}\n" for i in range(20)}
        self._update(1, {**same, "a.py": "1\n"})
        self._update(2, {**same, "a.py": "2\n"})
        inode = (self.repo / "phonecluster" / "m1.py").stat().st_ino
        res = self._update(3, {**same, "a.py": "3\n"})
        self.assertEqual(self._read(self.repo / "phonecluster"), {**same, "a.py": "3\n"})
        self.assertEqual(self._read(self.prev), {**same, "a.py": "2\n"})
        self.assertEqual((self.repo / "phonecluster" / "m1.py").stat().st_ino, inode)
        self.assertEqual(len(res["files_applied"]), 21)
        self.assertEqual(self.fsyncs, 4)  # staged, previous and new copy of one file, and the version record

    def test_previous_code_is_kept_complete(self) -> None:
        for version, text in ((1, "1\n"), (2, "2\n"), (3, "2\n")):
            self._update(version, {"a.py": text, "b.py": f"{version}\n"})
        self.assertEqual(self._read(self.prev), {"a.py": "2\n", "b.py": "2\n"})

    def test_damaged_file_and_wrong_permissions_are_repaired(self) -> None:
        self._update(1, {"a.py": "1\n", "b.py": "1\n"})
        code = self.repo / "phonecluster"
        (code / "a.py").write_text("0\n", encoding="utf-8")
        (code / "b.py").chmod(0o666)
        self._update(2, {"a.py": "1\n", "b.py": "1\n"})
        self.assertEqual((code / "a.py").read_text(encoding="utf-8"), "1\n")
        self.assertEqual((code / "b.py").stat().st_mode & 0o777, 0o644)

    def test_symlink_is_refused_even_if_its_contents_match(self) -> None:
        self._update(1, {"a.py": "1\n"})
        code = self.repo / "phonecluster"
        (code / "a.py").rename(self.root / "elsewhere.py")
        (code / "a.py").symlink_to(self.root / "elsewhere.py")
        with self.assertRaisesRegex(ValueError, "symlink"):
            self._update(2, {"a.py": "1\n"})


if __name__ == "__main__":
    unittest.main()
