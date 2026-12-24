"""Large backups are checked and restored without holding every file in memory, with the same checks."""

from __future__ import annotations

import gzip
import json
import random
import sqlite3
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

from phonecluster.app_backups import _scan_complete_archive, verify_archive_by_restore
from phonecluster.state_vault import _build_tar_gz, read_and_verify_snapshot_bytes, scan_snapshot_bytes

_COMPLETE = {"app_collection": {"db": {"complete": True, "reasons": {}, "omitted_files": 0, "skipped_directories": 0}}}
_META = "appdata/db/meta.json"
_DATA = "appdata/db/docker-data/"


def _archive(files: dict[str, bytes], **manifest) -> bytes:
    return _build_tar_gz({_META: b'{"name": "db"}', **{_DATA + k: v for k, v in files.items()}}, {**_COMPLETE, **manifest})[0]


def _peak(fn) -> int:
    tracemalloc.start()
    try:
        fn()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


class TestScan(unittest.TestCase):
    def test_same_verdict_as_reading_everything(self) -> None:
        raw = _archive({"a": b"x" * 700_000, "empty": b"", "sub/b": random.Random(3).randbytes(300_000)})
        tar = gzip.decompress(raw)
        cases = {
            "good": raw,
            "changed byte": gzip.compress(tar.replace(b"x" * 700_000, b"x" * 699_999 + b"y")),
            "cut tar": gzip.compress(tar[:len(tar) // 2]),
            "cut gzip": raw[:len(raw) // 2],
            "no manifest": gzip.compress(tar.replace(b"manifest.json", b"manifesT.json")),
            "renamed file": gzip.compress(tar.replace(b"sub/b", b"sub/c")),
        }
        for name, data in cases.items():
            with self.subTest(name):
                results = []
                for check in (read_and_verify_snapshot_bytes, scan_snapshot_bytes):
                    try:
                        results.append(check(data)[0])
                    except Exception as exc:
                        results.append((type(exc), str(exc)))
                self.assertEqual(results[0], results[1])
                self.assertEqual(isinstance(results[1], dict), name == "good")

    def test_returns_only_the_requested_files(self) -> None:
        raw = _archive({"a": b"1", "b": b"2"})
        self.assertEqual(scan_snapshot_bytes(raw)[1], {})
        self.assertEqual(scan_snapshot_bytes(raw, keep=lambda rel: rel.endswith("/b"))[1], {_DATA + "b": b"2"})
        self.assertEqual(_scan_complete_archive(raw, "db")[1], {_META: b'{"name": "db"}'})

    def test_size_limit_counts_files_that_are_not_kept(self) -> None:
        with self.assertRaisesRegex(ValueError, "maximum allowed extraction size"):
            scan_snapshot_bytes(_archive({"a": b"1" * 9000}), max_total_bytes=8000)

    def test_memory_does_not_grow_with_the_app(self) -> None:
        raw = _archive({f"f{i}": bytes(4_000_000) for i in range(6)})
        self.assertGreater(_peak(lambda: read_and_verify_snapshot_bytes(raw)), 24_000_000)
        self.assertLess(_peak(lambda: scan_snapshot_bytes(raw)), 4_000_000)
        self.assertLess(_peak(lambda: verify_archive_by_restore(raw, "db", stateful=True)), 4_000_000)


class TestRestoreCheck(unittest.TestCase):
    def test_nothing_stays_behind_after_a_damaged_archive(self) -> None:
        tar = gzip.decompress(_archive({"a": b"x" * 5000}))
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                verify_archive_by_restore(gzip.compress(tar.replace(b"x" * 5000, b"z" * 5000)), "db",
                                          stateful=True, work_dir=Path(td))
            self.assertEqual(list(Path(td).iterdir()), [])

    def test_files_of_other_apps_are_checked_but_not_written(self) -> None:
        raw, _m = _build_tar_gz({_META: b'{"name": "db"}', _DATA + "a": b"1", "worker/services.json": b"{}"}, dict(_COMPLETE))
        seen: list[set[str]] = []

        def look(root: Path, _meta: dict) -> dict:
            seen.append({p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()})
            return {"result": "passed", "detail": ""}

        result = verify_archive_by_restore(raw, "db", stateful=True, container_check=look)
        self.assertEqual(seen, [{"meta.json", "docker-data/a"}])
        self.assertIn("all 3 files match the manifest", result["checks"][1])

    def test_copy_of_a_database_in_use_passes(self) -> None:
        # Checking a database merges and deletes its -wal and -shm files, which are in the backup too.
        with tempfile.TemporaryDirectory() as td:
            con = sqlite3.connect(str(Path(td) / "x.db"))
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("CREATE TABLE t (v)")
            con.commit()
            files = {p.name: p.read_bytes() for p in Path(td).iterdir()}
            con.close()
        self.assertIn("x.db-wal", files)
        result = verify_archive_by_restore(_archive(files), "db", stateful=True)
        self.assertEqual(result["sqlite_checked"], ["docker-data/x.db"])
        self.assertEqual(result["files_restored"], len(files) + 1)

    def test_unreadable_settings_are_refused(self) -> None:
        for meta in (b"\xff", b"[]", json.dumps({"name": "other"}).encode()):
            raw, _m = _build_tar_gz({_META: meta, _DATA + "a": b"1"}, dict(_COMPLETE))
            with self.subTest(meta), self.assertRaises(ValueError):
                verify_archive_by_restore(raw, "db", stateful=True)

    def test_write_error_fails_the_check(self) -> None:
        with mock.patch("phonecluster.app_backups.open", side_effect=OSError("No space left"), create=True):
            with self.assertRaises(OSError):
                verify_archive_by_restore(_archive({"a": b"1"}), "db", stateful=True)


if __name__ == "__main__":
    unittest.main()
