"""Backups, secrets and the standby copy against hostile input, wrong clocks and interrupted runs."""
from __future__ import annotations

import gzip
import io
import os
import sys
import tarfile
import tempfile
import time
import tracemalloc
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_backup_offsite import OffsiteFixture  # noqa: E402
from test_failover_backups import ClusterFixture  # noqa: E402

from phonecluster.backup_verify import verify_backup_archive  # noqa: E402
from phonecluster.config import NodeConfig  # noqa: E402
from phonecluster.master import NodeSnapshot  # noqa: E402
from phonecluster.secrets_store import EncryptedSecretsStore, reconcile_secret_hydration  # noqa: E402
from phonecluster.state_vault import prune_old_snapshots, scan_snapshot_bytes  # noqa: E402

MB = 1024 * 1024


def _header(name: str, size: int, kind: bytes) -> bytes:
    info = tarfile.TarInfo(name)
    info.size, info.type = size, kind
    return info.tobuf(tarfile.GNU_FORMAT)


def _pax(fields: dict) -> bytes:
    out = b""
    for key, value in fields.items():
        body = f" {key}={value}\n".encode()
        size = len(body)
        while len(str(size)) + len(body) != size:
            size = len(str(size)) + len(body)
        out += str(size).encode() + body
    return _header("x", len(out), tarfile.XHDTYPE) + out + bytes(-len(out) % 512)


class HostileArchiveTests(unittest.TestCase):
    """A taken-over phone chooses every byte of the archive that the Master checks."""

    def refused(self, parts: list) -> None:
        packed = io.BytesIO()
        with gzip.GzipFile(fileobj=packed, mode="wb") as gz:
            for part in parts:
                gz.write(part)
        raw = packed.getvalue()
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        with self.assertRaises(ValueError):
            scan_snapshot_bytes(raw)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "a.tar.gz"
            path.write_bytes(raw)
            res = verify_backup_archive(path)
        self.assertFalse(res["ok"])
        self.assertTrue(res["errors"])
        self.assertLess(tracemalloc.get_traced_memory()[1], 12 * MB)
        tracemalloc.stop()

    def test_headers_that_unpack_to_a_lot_of_memory(self):
        zeros = [bytes(MB)] * 40
        for kind in (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE):
            with self.subTest(kind=kind):
                self.refused([_header("x", 40 * MB, kind), *zeros])

    def test_endless_list_of_holes(self):
        self.refused([_pax({"GNU.sparse.major": 1, "GNU.sparse.minor": 0, "GNU.sparse.name": "a", "GNU.sparse.realsize": 1}),
                      _header("a", 1 << 30, tarfile.REGTYPE), b"99999999\n", b"0\n" * (2 * MB)])

    def test_endless_chain_of_headers(self):
        self.refused([_header("x", 0, tarfile.XHDTYPE)] * 5000)

    def test_oversized_manifest(self):
        raw = gzip.compress(_header("manifest.json", 40 * MB, tarfile.REGTYPE) + bytes(40 * MB))
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        with self.assertRaisesRegex(ValueError, "too large"):
            scan_snapshot_bytes(raw)
        self.assertLess(tracemalloc.get_traced_memory()[1], 12 * MB)


class SecretsTests(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.store = EncryptedSecretsStore(self.root, auto_init_key=True)
        self.store.set_secret("db", "the-value")

    def test_a_phone_gets_only_the_secrets_of_its_own_apps(self):
        apps = {"mine": {"node_id": "w1", "env": {"P": "secret://db"}}, "other": {"node_id": "w2", "env": {"P": "secret://db"}}}
        asks_for_all = NodeSnapshot(node=NodeConfig(id="w1", host="127.0.0.1"), online=True,
                                    health={"needs_secret_hydration": ["mine", "other"]})
        sent = []

        def send(node, app, env, _rec):
            sent.append((node.id, app, env["P"]))
            return {"ok": True}

        res = reconcile_secret_hydration(None, [asks_for_all], self.store, apps_state=apps, hydrate_fn=send)
        self.assertEqual(sent, [("w1", "mine", "the-value")])
        self.assertEqual([s["app"] for s in res["skipped"]], ["other"])

    def test_a_lost_key_is_named_and_not_replaced_by_a_new_one(self):
        key = self.store.key_path.read_bytes()
        self.store.key_path.unlink()
        with self.assertRaisesRegex(ValueError, "does not exist"):
            self.store.set_secret("new", "x")
        self.assertFalse(self.store.key_path.exists())
        self.store.key_path.write_bytes(key)
        self.store.key_path.chmod(0o600)
        self.assertEqual(self.store.get_secret("db"), "the-value")

    def test_rotation_reaches_the_other_apps_when_one_has_a_missing_secret(self):
        apps = {"a": {"node_id": "w1", "env": {"P": "secret://db", "Q": "secret://gone"}},
                "b": {"node_id": "w1", "env": {"P": "secret://db"}}}
        res = self.store.rotate_secret("db", "newer", apps_state=apps, recreate_fn=lambda *_a: {"ok": True})
        self.assertEqual(res["recreated_apps"], ["b"])
        self.assertFalse(res["ok"])
        self.assertIn("gone", res["results"][0]["detail"])


DAY = 86400


class WrongClockTests(ClusterFixture):
    """A Raspberry Pi has no clock battery: its time can be years off until the network corrects it."""

    def setUp(self) -> None:
        super().setUp()
        self.place("db", "w1", {"docker-data/f": b"1"})

    def test_a_backup_from_the_future_does_not_stop_the_schedule(self):
        self.clock.advance(4000 * DAY)
        self.assertTrue(self.backups.run_backup("db")["ok"])
        self.assertTrue(self.backups.run_verify("db")["ok"])
        self.clock.advance(-3999 * DAY)
        self.assertNotEqual(self.backups.status()["apps"][0]["health"], "ok")
        self.assertEqual(self.backups.tick(), [("backup", "db")])
        self.assertEqual(self.backups.status()["apps"][0]["health"], "ok")
        self.assertEqual(self.backups.tick(), [])

    def test_checks_and_retries_go_on_after_the_clock_was_set_back(self):
        self.backups.run_backup("db")
        self.clock.advance(4000 * DAY)
        self.backups.run_verify("db")
        self.cluster.online["w1"] = False
        self.assertFalse(self.backups.run_backup("db")["ok"])
        self.clock.advance(-4000 * DAY)
        self.assertEqual(self.backups.tick(), [("verify", "db")])
        self.cluster.online["w1"] = True
        self.clock.advance(DAY)
        self.assertEqual(self.backups.tick(), [("backup", "db")])

    def test_the_scheduler_does_not_wait_for_a_time_that_was_wrong(self):
        self.backups.eval_interval_sec = 60
        self.clock.advance(4000 * DAY)
        self.backups.tick()
        self.clock.advance(-3998 * DAY)
        self.cluster.data["w1"]["db"] = {"docker-data/f": b"2"}
        self.assertEqual(self.backups.tick(), [("backup", "db")])


class WrongClockRetentionTests(OffsiteFixture):
    def test_copies_from_the_future_do_not_keep_new_ones_out(self):
        self.place("db", "w1", dict(self.DATA))
        self.clock.advance(4000 * DAY)
        old = [self.backup(value=b"%d" % n, verify=True) for n in range(2)]
        self.assertTrue(self.off.push()["ok"])
        self.clock.advance(-3999 * DAY)
        new = self.backup(value=b"new", verify=True)
        self.assertTrue(self.off.push()["ok"])
        self.assertEqual(self.stored_ids(), {old[1], new})
        newer = self.backup(value=b"newer", verify=True)
        self.assertTrue(self.off.push()["ok"])
        self.assertEqual(self.stored_ids(), {new, newer})

    def test_snapshots_from_the_future_do_not_push_out_new_ones(self):
        folder = self.root / "vault"
        folder.mkdir()
        now = time.time()
        for name, age in (("a", 9), ("b", -4000), ("c", -4001), ("d", 1), ("e", 0)):
            path = folder / f"snap-{name}-master.tar.gz"
            path.write_bytes(b"x")
            os.utime(path, (now - age * DAY, now - age * DAY))
        self.assertEqual(sorted(prune_old_snapshots(folder, keep_backups=3)),
                         ["snap-b-master.tar.gz", "snap-c-master.tar.gz"])


if __name__ == "__main__":
    unittest.main()
