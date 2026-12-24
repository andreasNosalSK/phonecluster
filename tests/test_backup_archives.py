"""Snapshot archives: the format stays readable, unsafe archives stay refused, and work is not repeated."""

from __future__ import annotations

import base64
import gzip
import io
import os
import random
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import state_vault
from phonecluster.app_backups import verify_archive_by_restore
from phonecluster.state_vault import (
    _build_tar_gz,
    _write_tar_gz_atomically,
    create_worker_state_snapshot,
    prune_old_snapshots,
    read_and_verify_snapshot_bytes,
)

# Written by the version before compression level 6 and in-memory building.
_OLD_ARCHIVE = base64.b64decode(
    "H4sIAE7lK2sC/+3V3Y6cIBQAYK/nKSZe7w8/DuomfRZzgEOXjooRpslmM+++6GRtutukVzVp9nwXOhwYQPDIAKN3GNPDjxjG4t9g"
    "mWJsvbPPd1YrWfCT5KJW4sRVwTg7cVkcWbGDS0ww56kUX9Pr4XgsYZo6E/oeTfJhLJ+OSzTHrd5+55IJw9RjwhxL8wXv3uNh8Cmh"
    "7ZzvMeZKttXMCPmtWmKv1y0Yz36acnPr5zxemP3tT2v1NV/XliWOZn6Zcre5zkEf1+HKZYg808uYclhsofhryvlRLCR4tPrRBnPG"
    "+X4tmjA6//3Bjz43LWXj0DQgoQHBBTqrRcWdrMBai9w54MwCaNMa1SiBWsjKOm5bWckWjK3Lu0+DDZhgzaGlfwUcnas4cGOM1Mo0"
    "de5B2raxVaMUV67GWgFYIxGkaazWlXZCnxpj29bIcluGaJ5xgO4nzvG2M/wWHmGKzyF1flmftXgfervOq0whQd9dxmW/Zowxr7V+"
    "SesiCXa4Hn7b/7+u1w75n78AH/K/4qKi/N/DGXH6xg8F+Zr+9Anb+/xn/PQh/7kSjPJ/l/O/HGHIR/py1l8pHQghhBBCCCGEEEII"
    "IYQQQggh5L/1BpizqpwAKAAA"
)
_COMPLETE = {"app_collection": {"db": {"complete": True, "reasons": {}, "omitted_files": 0, "skipped_directories": 0}}}


class _Supervisor:
    services_file = thermal_file = Path("/nonexistent/phonecluster")

    def __init__(self, data: bytes) -> None:
        self.data = data

    def list_services(self):
        return [{"name": "db"}]

    def collect_app_backup_entries(self, name, *, max_bytes, report):
        report.update(complete=True, reasons={}, omitted_files=0, skipped_directories=0)
        return {f"appdata/{name}/meta.json": b'{"name": "db"}', f"appdata/{name}/docker-data/f": self.data}, False, ""


def _tar(*members: tuple[tarfile.TarInfo, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for info, data in members:
            if info.isreg():
                info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class TestArchiveFormat(unittest.TestCase):
    def test_archive_from_an_earlier_version_still_restores(self) -> None:
        manifest, entries, _plain = read_and_verify_snapshot_bytes(_OLD_ARCHIVE)
        self.assertEqual(manifest["snapshot_id"], "snap-old")
        self.assertEqual(entries["appdata/db/docker-data/config.ini"], b"keep=1\n")
        self.assertTrue(verify_archive_by_restore(_OLD_ARCHIVE, "db", stateful=True)["ok"])

    def test_round_trip(self) -> None:
        entries = {"appdata/db/meta.json": b'{"name":"db"}', "appdata/db/docker-data/empty": b"",
                   "appdata/db/docker-data/big": random.Random(1).randbytes(300_000)}
        raw, manifest = _build_tar_gz(entries, dict(_COMPLETE))
        got_manifest, got, _plain = read_and_verify_snapshot_bytes(raw)
        self.assertEqual((got_manifest, got), (manifest, entries))
        self.assertEqual(verify_archive_by_restore(raw, "db", stateful=True)["files_restored"], 3)

    def test_restore_check_notices_a_file_that_reads_back_differently(self) -> None:
        raw, _manifest = _build_tar_gz({"appdata/db/meta.json": b'{"name":"db"}', "appdata/db/docker-data/f": b"x"},
                                       dict(_COMPLETE))
        with mock.patch("phonecluster.app_backups.sha256_file", return_value="0" * 64), \
             self.assertRaisesRegex(ValueError, "does not read back correctly"):
            verify_archive_by_restore(raw, "db", stateful=True)

    def test_unsafe_archives_are_refused(self) -> None:
        good = tarfile.TarInfo("a")
        link = tarfile.TarInfo("b")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        hard = tarfile.TarInfo("b")
        hard.type, hard.linkname = tarfile.LNKTYPE, "a"
        fifo = tarfile.TarInfo("b")
        fifo.type = tarfile.FIFOTYPE
        cases = {
            "Unsafe tar member type": [_tar((good, b"1"), (bad, b"")) for bad in (link, hard, fifo)],
            "Path traversal": [_tar((good, b"1"), (tarfile.TarInfo("x/../../y"), b"1"))],
            "Unsafe relative path": [_tar((tarfile.TarInfo("/abs"), b"1"))],
            "Duplicate tar member": [_tar((good, b"1"), (tarfile.TarInfo("a"), b"1"))],
            "too many entries": [_tar(*((tarfile.TarInfo(f"f{i}"), b"") for i in range(5001)))],
            "missing manifest.json": [_tar((good, b"1"))],
        }
        for message, archives in cases.items():
            for raw in archives:
                with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                    read_and_verify_snapshot_bytes(raw)

    def test_size_limit_changed_content_and_truncation_are_refused(self) -> None:
        raw, _manifest = _build_tar_gz({"a": b"x" * 5000, "b": b"y" * 5000}, {})
        with self.assertRaisesRegex(ValueError, "maximum allowed extraction size"):
            read_and_verify_snapshot_bytes(raw, max_total_bytes=6000)
        tar = gzip.decompress(raw)
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch for 'b'"):
            read_and_verify_snapshot_bytes(gzip.compress(tar.replace(b"y" * 5000, b"z" * 5000)))
        with self.assertRaises((tarfile.TarError, EOFError)):
            read_and_verify_snapshot_bytes(gzip.compress(tar[:len(tar) // 2]))
        with self.assertRaises((tarfile.TarError, EOFError)):
            read_and_verify_snapshot_bytes(raw[:len(raw) // 2])


class TestArchiveWork(unittest.TestCase):
    def test_reading_goes_through_the_archive_once(self) -> None:
        raw, _manifest = _build_tar_gz({f"f{i}": random.Random(i).randbytes(100_000) for i in range(8)}, {})
        read = [0]

        class Counting(io.BytesIO):
            def read(self, *a):
                data = super().read(*a)
                read[0] += len(data)
                return data

        with mock.patch.object(state_vault, "io", SimpleNamespace(BytesIO=Counting)):
            read_and_verify_snapshot_bytes(raw)
        self.assertLess(read[0], len(raw) * 1.5)

    def _snapshot(self, data: bytes) -> dict:
        return create_worker_state_snapshot(snapshot_id="snap-test", node_id="w1", supervisor=_Supervisor(data),
                                            backup_dir=None, store_local=False, return_archive_b64=True)

    def test_a_copy_only_for_the_master_never_touches_the_phones_storage(self) -> None:
        with mock.patch.object(tempfile, "mkstemp", side_effect=AssertionError("wrote a file")), \
             mock.patch.object(tempfile, "mkdtemp", side_effect=AssertionError("made a directory")), \
             mock.patch.object(os, "fsync", side_effect=AssertionError("fsync")):
            res = self._snapshot(b"hello")
        raw = base64.b64decode(res["archive_b64"])
        manifest, entries, _plain = read_and_verify_snapshot_bytes(raw)
        self.assertEqual(manifest, res["manifest"])
        self.assertEqual(entries["appdata/db/docker-data/f"], b"hello")
        self.assertEqual((res["archive_sha256"], res["size_bytes"]), (state_vault.sha256_bytes(raw), len(raw)))
        self.assertEqual((res["archive_path"], res["stored_local"], res["encrypted"]), ("", False, False))

    def test_best_compression_is_tried_before_giving_up_on_the_transfer_limit(self) -> None:
        levels: list[int] = []
        real = state_vault._SnapshotWriter

        def spy(**kw):
            levels.append(kw["level"])
            return real(**kw)

        with mock.patch.object(state_vault, "_SnapshotWriter", side_effect=spy):
            self._snapshot(b"hello")
            self.assertEqual(levels, [6])
            with mock.patch.object(state_vault, "MAX_REMOTE_ARCHIVE_BYTES", 10), \
                 self.assertRaisesRegex(ValueError, "transfer limit"):
                self._snapshot(b"hello")
            self.assertEqual(levels, [6, 6, 9])
            with mock.patch.object(state_vault, "MAX_REMOTE_ARCHIVE_BYTES", 200_000), \
                 self.assertRaisesRegex(ValueError, "transfer limit"):
                self._snapshot(random.Random(5).randbytes(1_000_000))  # far too large for level 9 to help
        self.assertEqual(levels, [6, 6, 9, 6])

    def test_pruning_opens_only_archives_it_might_delete(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for i in range(6):
                path = root / f"snap-2026010{i}T000000Z-a-to-b-master.tar.gz"
                _write_tar_gz_atomically(path, {"x": b"1"}, {"from_ref": "v1" if i == 1 else "v0", "to_ref": "v2"})
                os.utime(path, (1000 + i, 1000 + i))
            opened: list[str] = []
            real = tarfile.open

            def spy(name=None, *a, **kw):
                opened.append(Path(name).name)
                return real(name, *a, **kw)

            with mock.patch.object(tarfile, "open", side_effect=spy):
                removed = prune_old_snapshots(root, keep_backups=3, protected_refs={"v1"})
            names = [f"snap-2026010{i}T000000Z-a-to-b-master.tar.gz" for i in range(6)]
            self.assertEqual(opened, [names[2], names[1], names[0]])
            self.assertEqual(sorted(removed), [names[0], names[2]])  # 1 is protected by its version


if __name__ == "__main__":
    unittest.main()
