"""Backups, secrets and the standby copy against hostile input, wrong clocks and interrupted runs."""
from __future__ import annotations

import base64
import contextlib
import gzip
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_backup_offsite import KEY, OffsiteFixture  # noqa: E402
from test_failover_backups import ClusterFixture  # noqa: E402

from phonecluster.backup_verify import sync_backups_offsite, verify_backup_archive, verify_vault_backups  # noqa: E402
from phonecluster.cli import main as cli_main  # noqa: E402
from phonecluster.config import NodeConfig, save_config  # noqa: E402
from phonecluster.master import NodeSnapshot  # noqa: E402
from phonecluster.master_standby import StandbyConfig, sync_to_standby  # noqa: E402
from phonecluster.secrets_store import EncryptedSecretsStore, reconcile_secret_hydration  # noqa: E402
from phonecluster.state_vault import (  # noqa: E402
    StateVault,
    _build_tar_gz,
    create_worker_state_snapshot,
    encrypt_vault_bytes,
    prune_old_snapshots,
    read_and_verify_snapshot_bytes,
    scan_snapshot_bytes,
    store_received_backup_archive,
)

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
        real = time.strftime  # the IDs carry the same time as the Master's clock
        self._patch(time, "strftime", side_effect=lambda fmt, *_a: real(fmt, time.gmtime(self.clock())))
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


class VaultFixture(ClusterFixture):
    """The snapshots of all phones (`pc apps backup`, and before every update)."""

    PHONES = ("w1", "w2")

    def setUp(self) -> None:
        super().setUp()
        self.ctrl.config.nodes = [NodeConfig(id="master", host="127.0.0.1", role="master"),
                                  *(NodeConfig(id=n, host="127.0.0.9", tier=3) for n in self.PHONES)]
        self.ctrl.config.auto_update.keep_backups = 2
        self.ctrl.config.auto_update.backup_target = "master"
        self.apps = {n: {f"app-{n}": {"docker-data/f": n.encode()}} for n in self.PHONES}
        self.offline: set = set()
        self.restored: dict = {}
        self.vault = StateVault(self.ctrl, config_path=self.cfg_path, repo_root=self.root / "repo",
                                state_dir=self.root / "state", home_dir=self.root, worker_call_fn=self.phone)
        self.seconds = 0
        self._patch(time, "strftime", side_effect=self.stamp)

    def stamp(self, _fmt, *_a) -> str:
        self.seconds += 1  # every snapshot has its own second, as in real life
        return f"20261225T{self.seconds // 60:04d}{self.seconds % 60:02d}Z"

    def phone(self, node, path, payload, _timeout):
        if node.id in self.offline:
            return 503, {"error": "worker unreachable"}
        if path == "/backup/snapshot":
            from test_failover_backups import _FakeSupervisor

            apps = self.apps[node.id]
            sup = _FakeSupervisor(self.root, {a: {"deployment_id": "d"} for a in apps}, apps)
            return 200, {"ok": True, **create_worker_state_snapshot(
                snapshot_id=payload["snapshot_id"], node_id=node.id, supervisor=sup, backup_dir=None, store_local=False,
                return_archive_b64=True, app_filter=payload["app_filter"])}
        folder = self.root / f"disk-{node.id}"
        if path == "/backup/receive":
            return 200, store_received_backup_archive(
                filename=payload["filename"], archive_b64=payload["archive_b64"], backup_dir=folder, min_free_disk_mb=1,
                keep_backups=payload["keep_backups"], protected_snapshot_ids=payload.get("protected_snapshot_ids"))
        if path == "/backup/fetch":
            return 200, {"ok": True, "archive_b64": base64.b64encode(Path(payload["archive_path"]).read_bytes()).decode()}
        self.restored[node.id] = base64.b64decode(payload["archive_b64"])
        return 200, {"restored": True}

    def there(self, snapshot: dict) -> list:
        files = [loc.split(":")[-1] for w in snapshot["workers"].values() for loc in w["locations"]]
        return [Path(f).is_file() for f in [snapshot["master"]["archive_path"], *files]]


class VaultTests(VaultFixture):
    def test_a_full_disk_while_recording_a_snapshot_costs_no_old_one(self):
        self.ctrl.config.auto_update.keep_backups = 1
        first = self.vault.create_pre_update_snapshot()
        with mock.patch.object(StateVault, "_save_index", side_effect=OSError("No space left on device")):
            with self.assertRaises(OSError):
                self.vault.create_pre_update_snapshot()
        self.assertEqual(self.there(first), [True] * 3)
        self.assertEqual([s["snapshot_id"] for s in self.vault.list_snapshots()], [first["snapshot_id"]])

    def test_failed_attempts_do_not_push_out_good_snapshots(self):
        first = self.vault.create_pre_update_snapshot()
        files = set((self.root / "backups").iterdir())
        self.offline = {"w2"}
        for _ in range(3):
            with self.assertRaisesRegex(RuntimeError, "w2"):
                self.vault.create_pre_update_snapshot()
        self.assertEqual(set((self.root / "backups").iterdir()), files)
        self.offline = set()
        self.vault.create_pre_update_snapshot()
        self.assertEqual(self.there(first), [True] * 3)

    def test_the_last_snapshot_of_every_phone_and_app_stays(self):
        self.place("app-w1", "w1")
        self.place("app-w2", "w2")
        full = self.vault.create_pre_update_snapshot()
        node = self.ctrl.config.get_node("w1")
        only_one = [self.vault.create_pre_update_snapshot(nodes=[node], app_filter="app-w1") for _ in range(4)]
        self.assertEqual(self.there(full), [True] * 3)
        self.assertEqual([self.there(s)[0] for s in only_one], [False, False, True, True])
        for _ in range(2):
            self.vault.create_pre_update_snapshot()
        self.assertEqual(self.there(full), [False] * 3)

    def test_failed_attempts_do_not_push_out_good_snapshots_on_a_storage_phone(self):
        self.ctrl.config.auto_update.backup_target = "storage_node"
        self.ctrl.config.auto_update.backup_storage_node = "w1"
        key_file = self.root / "backup.key"
        key_file.write_bytes(KEY)
        key_file.chmod(0o600)
        self.ctrl.config.auto_update.backup_key_file = str(key_file)
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted):
                self.ctrl.config.auto_update.encrypt_backups = encrypted
                first = self.vault.create_pre_update_snapshot()
                self.offline = {"w2"}
                for _ in range(3):
                    with self.assertRaisesRegex(RuntimeError, "w2"):
                        self.vault.create_pre_update_snapshot()
                self.assertEqual(self.there(first), [True] * 3)
                self.offline = set()
                self.assertTrue(self.vault.restore_snapshot(first["snapshot_id"], restore_master=False)["ok"])
                # The Master keeps only its own part, as before.
                self.assertEqual([p.name for p in (self.root / "backups").iterdir() if "-master." not in p.name], [])

    def test_app_snapshots_do_not_push_the_whole_ones_off_a_storage_phone(self):
        self.ctrl.config.auto_update.backup_target = "storage_node"
        self.ctrl.config.auto_update.backup_storage_node = "w1"
        whole = self.vault.create_pre_update_snapshot()
        node = self.ctrl.config.get_node("w1")
        for _ in range(4):
            self.vault.create_pre_update_snapshot(nodes=[node], app_filter="app-w1")
        self.assertEqual(self.there(whole), [True] * 3)

    def test_a_storage_phone_cannot_hand_out_another_archive(self):
        self.ctrl.config.auto_update.backup_target = "storage_node"
        self.ctrl.config.auto_update.backup_storage_node = "w1"
        snap = self.vault.create_pre_update_snapshot()
        disk = self.root / "disk-w1"
        good = next(disk.glob("*-w2.tar.gz"))
        genuine = good.read_bytes()
        good.write_bytes(next(disk.glob("*-w1.tar.gz")).read_bytes())
        res = self.vault.restore_snapshot(snap["snapshot_id"], restore_master=False, node_ids=["w2"])
        self.assertFalse(res["ok"])
        self.assertIn("is not the one", res["workers"]["w2"]["error"])
        self.assertEqual(self.restored, {})
        good.write_bytes(genuine)
        self.assertTrue(self.vault.restore_snapshot(snap["snapshot_id"], restore_master=False)["ok"])
        self.assertEqual(self.restored["w2"], genuine)

    def test_one_damaged_archive_does_not_stop_the_restore_of_the_other_phones(self):
        snap = self.vault.create_pre_update_snapshot()
        next((self.root / "backups").glob("*-w1.tar.gz")).write_bytes(b"damaged")
        res = self.vault.restore_snapshot(snap["snapshot_id"], restore_master=False)
        self.assertFalse(res["ok"])
        self.assertIn("is not the one", res["workers"]["w1"]["error"])
        self.assertEqual(list(self.restored), ["w2"])

    def test_a_damaged_list_of_snapshots_is_not_started_anew(self):
        self.vault.create_pre_update_snapshot()
        index = self.root / "state" / "snapshots_index.json"
        damaged = index.read_bytes()[:-20]
        index.write_bytes(damaged)
        with self.assertRaisesRegex(ValueError, "snapshots_index.json"):
            self.vault.create_pre_update_snapshot()
        self.assertEqual(index.read_bytes(), damaged)
        self.assertEqual(self.vault.list_snapshots(), [])
        index.unlink()
        self.vault.create_pre_update_snapshot()


class VaultPhoneNamesTests(VaultFixture):
    PHONES = ("attic-1", "bath-2", "cellar-3", "kitchen-4")

    def test_a_snapshot_of_phones_with_a_dash_in_their_name_is_kept_whole(self):
        first, second = (self.vault.create_pre_update_snapshot() for _ in range(2))
        self.assertEqual(self.there(first) + self.there(second), [True] * 10)
        self.vault.create_pre_update_snapshot()
        self.assertEqual(self.there(first), [False] * 5)


class AppBackupTests(OffsiteFixture):
    def test_checks_that_cannot_run_do_not_cost_the_last_good_backup(self):
        self.place("db", "w1", dict(self.DATA))
        good = [self.backup(value=b"good %d" % n, verify=True) for n in range(3)]
        with mock.patch("phonecluster.app_backups.verify_archive_by_restore", side_effect=OSError("No space left on device")):
            self.assertFalse(self.backups.run_verify("db")["ok"])
            for n in range(5):
                self.backup(value=b"unchecked %d" % n)
                self.assertFalse(self.backups.run_verify("db")["ok"])
        kept = {a["snapshot_id"]: a for a in self.entry()["archives"]}
        self.assertEqual(len(kept), 3)
        self.assertIn(good[1], kept)
        self.assertTrue(Path(kept[good[1]]["path"]).is_file())

    def test_encryption_that_hangs_is_recorded_as_a_failure(self):
        """Otherwise the job starts again each minute, and `pc backup status` shows nothing."""
        self.ctrl.config.auto_update.encrypt_backups = True
        self.place("db", "w1", dict(self.DATA))
        openssl = self.root / "openssl"
        openssl.write_text("#!/bin/sh\nexec sleep 60\n")
        openssl.chmod(0o755)
        with mock.patch("shutil.which", return_value=str(openssl)), \
                mock.patch("phonecluster.state_vault._OPENSSL_TIMEOUT_SEC", 0.2):
            res = self.backups.run_backup("db")
        self.assertFalse(res["ok"])
        self.assertIn("timed out", res["error"])
        self.assertEqual(self.entry()["last_attempt_at"], int(self.clock()))
        self.backup()
        with mock.patch("shutil.which", return_value=str(openssl)), \
                mock.patch("phonecluster.state_vault._OPENSSL_TIMEOUT_SEC", 0.2):
            res = self.backups.run_verify("db")
        self.assertIn("timed out", res["error"])

    def test_file_names_with_spaces_at_the_end_come_back_unchanged(self):
        """macOS, for example, stores folder icons as "Icon\\r"."""
        names = {"docker-data/Icon\r", "docker-data/a ", "docker-data/a", "docker-data/b\n"}
        self.place("db", "w1", {name: name.encode() for name in names})
        self.backup(verify=True)
        _manifest, entries, _warnings = read_and_verify_snapshot_bytes(
            Path(self.entry()["archives"][-1]["path"]).read_bytes())
        got = {k[len("appdata/db/"):]: v for k, v in entries.items() if "/docker-data/" in k}
        self.assertEqual(got, {name: name.encode() for name in names})

    def test_encrypted_backups_stay_usable_after_encryption_is_turned_off(self):
        self.ctrl.config.auto_update.encrypt_backups = True
        self.place("db", "w1", dict(self.DATA))
        self.backup(verify=True)
        self.ctrl.config.auto_update.encrypt_backups = False
        res = self.backups.run_verify("db")
        self.assertTrue(res["ok"], res)

    def test_an_app_backup_cannot_pass_for_the_settings_of_the_master(self):
        """A taken-over phone writes its backup, and the storage can rename what is stored there."""
        self.use({"type": "local_dir", "path": str(self.usb), "include_settings": True})
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        self.off.push()
        settings = next(p for p in self.usb.iterdir() if "_settings." in p.name)
        self.assertTrue(self.off.fetch_settings()["ok"])
        snap = "snap-20991225T000000Z-manual-to-db-0011"
        tag = settings.name.split(".")[-2]
        forged, _ = _build_tar_gz({"config/cluster.json": self.cfg_path.read_bytes()},
                                  {"snapshot_id": snap, "scope": "master"})
        (self.usb / f"pcbackup1_settings.{snap}.{tag}.pcenc").write_bytes(encrypt_vault_bytes(forged, KEY))
        res = self.off.fetch_settings()
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["snapshot_id"], settings.name.split(".")[1])
        self.assertFalse(self.off.fetch_settings(snap)["ok"])


class StandbyTests(ClusterFixture):
    def test_damaged_settings_do_not_replace_the_good_copy_on_the_standby(self):
        sent = []

        def sync():
            return sync_to_standby(None, StandbyConfig(standby_host="127.0.0.1"), config_dir=self.cfg_path.parent,
                                   key_bytes=KEY, transport_fn=lambda _cfg, data, _sha: sent.append(data) or {"ok": True})

        self.place("db", "w1")
        self.assertTrue(sync()["ok"])
        for name in ("cluster.json", "apps_state.json"):
            path = self.cfg_path.parent / name
            good = path.read_bytes()
            for bad in (b"", bytes(len(good)), good[:-9], b"[]"):
                with self.subTest(name, bad=bad[:20]):
                    path.write_bytes(bad)
                    with self.assertRaisesRegex(ValueError, name):
                        sync()
            path.write_bytes(good)
        self.assertEqual(len(sent), 1)
        self.assertTrue(sync()["ok"])

    def test_a_failed_copy_says_why(self):
        res = sync_to_standby(None, StandbyConfig(standby_host="127.0.0.1"), config_dir=self.cfg_path.parent, key_bytes=KEY,
                              transport_fn=lambda *_a: {"ok": False, "detail": "ssh: no route to host"})
        self.assertEqual(res["error"], "ssh: no route to host")


class StandbyCommandTests(ClusterFixture):
    def test_the_copy_brings_the_certificates_and_the_secrets_along(self):
        home, new_home, key = self.root / "home", self.root / "new", self.root / "standby.key"
        key.write_bytes(KEY)
        key.chmod(0o600)
        self.ctrl.config.standby = {"enabled": True, "standby_host": "127.0.0.1"}
        save_config(self.ctrl.config, self.cfg_path)
        certs = ".local/share/phonecluster/tls/ingress-ca/"
        files = {certs + "ca-cert.pem": b"certificate", certs + "ca-key.pem": b"key", ".phonecluster/secrets.vault": b"vault"}
        for name, data in files.items():
            path = home / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        sent = []

        def ssh(_argv, *, input, **_kw):
            sent.append(input)
            return subprocess.CompletedProcess([], 0, b"", b"")

        def pc(at, *args):
            with mock.patch.dict(os.environ, {"HOME": str(at), "PHONECLUSTER_INGRESS_CA_DIR": ""}), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return cli_main(["--config", str(self.cfg_path), "master", *args, "--key-file", str(key)])

        with mock.patch("phonecluster.master_standby.subprocess.run", side_effect=ssh):
            pc(home, "standby", "sync")
        bundle = self.root / "bundle"
        bundle.write_bytes(sent[0])
        self.assertEqual(pc(new_home, "promote", "--bundle", str(bundle), "--target-config-dir", str(new_home / "config")), 0)
        for name, data in files.items():
            path = new_home / name
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(path.stat().st_mode & 0o077, 0o044 if name.endswith("ca-cert.pem") else 0)


class OlderCommandsTests(unittest.TestCase):
    """`pc backup sync` and `pc backup verify --vault-dir`."""

    def test_an_empty_source_does_not_empty_the_other_side(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "lost+found").mkdir()  # as left behind by a drive that is not mounted
            calls = []

            def run(argv, **_kw):
                calls.append(argv)
                return subprocess.CompletedProcess(argv, 0, "", "")

            for backend, dest in (("rclone", "remote:pc"), ("sftp", "box.example:pc")):
                res = sync_backups_offsite(td, backend=backend, destination=dest, runner=run)
                self.assertFalse(res["ok"])
                self.assertIn("no backup", res["error"])
            self.assertEqual(calls, [])
            (Path(td) / "apps" / "db").mkdir(parents=True)
            (Path(td) / "apps" / "db" / "snap-1.tar.gz").write_bytes(b"x")
            self.assertTrue(sync_backups_offsite(td, backend="rclone", destination="remote:pc", runner=run)["ok"])

    def test_a_folder_without_backups_is_not_ok(self):
        with tempfile.TemporaryDirectory() as td:
            res = verify_vault_backups(td)
        self.assertFalse(res["ok"])
        self.assertIn("no backup", res["errors"][0])


if __name__ == "__main__":
    unittest.main()
