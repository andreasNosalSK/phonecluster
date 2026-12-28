"""Automatic failover and scheduled, verified app backups.

Fake workers and an injected clock keep these deterministic: nothing sleeps or reads the wall clock
for a timing decision. One end-to-end test runs two real workers over pinned TLS.
"""
from __future__ import annotations

import base64
import io
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from phonecluster.app_backups import (
    AppBackupManager,
    BackupPolicy,
    backup_due,
    last_slot,
    verify_archive_by_restore,
    verify_due,
)
from phonecluster.apps import validate_profile
from phonecluster.config import AutoUpdateConfig, ClusterConfig, NodeConfig, SafetyConfig, load_config, save_config
from phonecluster.failover import DOWN, ONLINE, FailoverManager, FailoverPolicy, NodeHealthTracker
from phonecluster.master import MasterController, NodeSnapshot
from phonecluster.state_vault import create_worker_state_snapshot

UTC = timezone.utc


class Clock:
    def __init__(self, start: float) -> None:
        self.t = float(start)

    def __call__(self) -> float:
        return self.t

    def advance(self, sec: float) -> None:
        self.t += sec


class FakeAlerts:
    def __init__(self) -> None:
        self.sent: list[dict] = []

    def dispatch(self, key, title, message, *, severity="warning", node_id="", **_):
        self.sent.append({"key": key, "title": title, "message": message, "severity": severity, "node_id": node_id})
        return {"dispatched": True}

    def keys(self) -> list[str]:
        return [a["key"] for a in self.sent]

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass


def _sqlite_bytes() -> bytes:
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "x.db"
        con = sqlite3.connect(str(p))
        con.execute("CREATE TABLE t (v TEXT)")
        con.execute("INSERT INTO t VALUES ('hello')")
        con.commit()
        con.close()
        return p.read_bytes()


class _FakeSupervisor:
    """Just enough of ServiceSupervisor for `create_worker_state_snapshot`."""

    def __init__(self, root: Path, services: dict[str, dict], data: dict[str, dict[str, bytes]]) -> None:
        self.services_file = root / "absent-services.json"
        self.thermal_file = root / "absent-thermal.json"
        self._services = services
        self._data = data

    def list_services(self):
        return [{"name": n} for n in self._services]

    def collect_app_backup_entries(self, name, *, max_bytes, report=None):
        meta = json.dumps({"name": name, "persistent_dir": name, "adapter": "tier3_docker",
                           "manifest": {"_deployment_id": self._services[name]["deployment_id"]}}).encode()
        entries = {f"appdata/{name}/meta.json": meta}
        for rel, blob in self._data.get(name, {}).items():
            entries[f"appdata/{name}/{rel}"] = blob
        if report is not None:
            report.update(complete=True, omitted_files=0, skipped_directories=0, reasons={})
        return entries, False, ""


class FakeCluster:
    """In-memory workers answering the Master's HTTP calls."""

    def __init__(self, root: Path, node_ids: list[str]) -> None:
        self.root = root
        self.online = {n: True for n in node_ids}
        self.services: dict[str, dict[str, dict]] = {n: {} for n in node_ids}
        self.data: dict[str, dict[str, dict[str, bytes]]] = {n: {} for n in node_ids}
        self.calls: list[tuple[str, str, str, dict]] = []
        self.restored: dict[str, dict[str, bytes]] = {}
        self._dep = 0

    def add_service(self, node: str, name: str, data: dict[str, bytes] | None = None) -> str:
        self._dep += 1
        dep = f"dep-{self._dep}"
        self.services[node][name] = {"name": name, "deployment_id": dep, "status": "running",
                                     "adapter": "tier3_docker", "ports": []}
        if data is not None:
            self.data[node][name] = dict(data)
        return dep

    def snapshots(self, cfg) -> list[NodeSnapshot]:
        out = []
        for n in cfg.nodes:
            if self.online.get(n.id):
                svcs = [{"name": s["name"], "deployment_id": s["deployment_id"], "status": s["status"]}
                        for s in self.services[n.id].values()]
                out.append(NodeSnapshot(node=n, online=True, health={"mem_available_mb": 4096, "managed_services": svcs}))
            else:
                out.append(NodeSnapshot(node=n, online=False, error="timed out"))
        return out

    def request(self, node, method, path, payload=None, **_kw):
        payload = payload or {}
        self.calls.append((node.id, method, path, payload))
        if not self.online.get(node.id):
            return 503, {"error": "worker unreachable"}
        svcs = self.services[node.id]
        if method == "GET" and path == "/services":
            return 200, {"services": list(svcs.values())}
        if path == "/services/deploy-if-absent":
            name = payload["name"]
            if name in svcs:
                return 409, {"error": "already registered"}
            self.add_service(node.id, name)
            svcs[name]["deployment_id"] = payload["move_id"]
            return 200, {"deployed": True, "node_id": node.id, "service": dict(svcs[name])}
        if path in ("/services/deploy", "/services/deploy-new"):
            dep = self.add_service(node.id, payload["name"])
            return 200, {"deployed": True, "service": svcs[payload["name"]]}
        if path.startswith("/services/") and path.endswith(("/action", "/action-if-current")):
            name = path.split("/")[2]
            svc = svcs.get(name)
            if svc is None:
                return 404, {"error": "unknown service"}
            if path.endswith("-if-current") and payload.get("if_deployment_id") != svc["deployment_id"]:
                return 409, {"error": "different instance"}
            if payload["action"] == "remove":
                svcs.pop(name)
            elif payload["action"] == "stop":
                svc["status"] = "stopped"
            return 200, {"ok": True}
        if path == "/backup/snapshot":
            sup = _FakeSupervisor(self.root, svcs, self.data[node.id])
            res = create_worker_state_snapshot(
                snapshot_id=payload["snapshot_id"], node_id=node.id, supervisor=sup, backup_dir=None,
                store_local=False, return_archive_b64=True, app_filter=payload.get("app_filter", ""),
            )
            return 200, {**res, "ok": True}
        if path == "/backup/restore-app-new":
            from phonecluster.state_vault import read_and_verify_snapshot_bytes

            if payload["app"] in svcs:
                return 409, {"restored": False, "error": "already registered"}
            raw = base64.b64decode(payload["archive_b64"])
            _m, entries, _p = read_and_verify_snapshot_bytes(raw)
            mine = {k: v for k, v in entries.items() if k.startswith(f"appdata/{payload['app']}/")}
            self.restored[node.id] = mine
            return 200, {"restored": True, "files_restored": len(mine) - 1, "app": payload["app"],
                         "node_id": node.id, "snapshot_id": _m["snapshot_id"], "archive_sha256": payload["archive_sha256"]}
        return 404, {"error": "Not found"}


WEB = validate_profile({"name": "web", "adapters": {"tier3_docker": {"image": "web:1"}}, "ports": []})
DB = validate_profile({"name": "db", "adapters": {"tier3_docker": {"image": "db:1"}}, "ports": [],
                       "move_requires_restore": True})
SENSOR = validate_profile({"name": "sensor", "adapters": {"tier3_docker": {"image": "s:1"}}, "ports": []})
PROFILES = {"web": WEB, "db": DB, "sensor": SENSOR}


class ClusterFixture(unittest.TestCase):
    """Three tier-3 workers; `w3` is cordoned so it must never receive apps."""

    START = datetime(2026, 12, 16, 12, 0, tzinfo=UTC).timestamp()

    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.cfg_path = self.root / "config" / "cluster.json"
        self.cfg_path.parent.mkdir()
        cfg = ClusterConfig(
            cluster_name="fo", auth_token="local-test-token-0123456789",
            nodes=[NodeConfig(id="master", host="127.0.0.1", role="master"),
                   NodeConfig(id="w1", host="127.0.0.11", tier=3),
                   NodeConfig(id="w2", host="127.0.0.12", tier=3),
                   NodeConfig(id="w3", host="127.0.0.13", tier=3, cordoned=True, cordon_reason="repairs")],
            auto_update=AutoUpdateConfig(master_backup_dir=str(self.root / "backups"),
                                         extra_backup_roots=[str(self.root)], min_free_disk_mb=1),
        )
        cfg.failover = {"enabled": True, "grace_sec": 60, "min_failed_polls": 3, "recovery_sec": 30}
        cfg.backups = {"enabled": True, "schedule": "daily", "at": "02:00", "retention": 3}
        save_config(cfg, self.cfg_path)
        self.ctrl = MasterController(load_config(self.cfg_path))
        self.clock = Clock(self.START)
        self.alerts = FakeAlerts()
        self.ctrl.alerts = self.alerts
        self.cluster = FakeCluster(self.root, ["master", "w1", "w2", "w3"])
        self._patch(self.ctrl.apps, "_worker_request", side_effect=self.cluster.request)
        self._patch(self.ctrl, "poll_health", side_effect=lambda *a, **k: self.cluster.snapshots(self.ctrl.config))
        self._patch(self.ctrl.apps.catalog, "get_profile", side_effect=lambda n: PROFILES[n])
        self.backups = AppBackupManager(self.ctrl, config_path=self.cfg_path, now_fn=self.clock, tz=UTC, run_async=False)
        self.backups.eval_interval_sec = 0
        self.fo = FailoverManager(self.ctrl, config_path=self.cfg_path, now_fn=self.clock, backups=self.backups,
                                  run_async=False)

    def _patch(self, obj, attr, **kw):
        p = mock.patch.object(obj, attr, **kw)
        self.addCleanup(p.stop)
        return p.start()

    def place(self, app: str, node: str, data: dict[str, bytes] | None = None) -> str:
        dep = self.cluster.add_service(node, app, data)
        self.ctrl.apps._record_app_state(app, node_id=node, adapter="tier3_docker", tier=3, env_overrides={"TZ": "UTC"},
                                         expose=False, ports=[], config_path=self.cfg_path)
        return dep

    def poll(self, n: int = 1, step: float = 10.0) -> list:
        planned = []
        for _ in range(n):
            planned += self.fo.tick(self.cluster.snapshots(self.ctrl.config))
            self.clock.advance(step)
        return planned

    def record(self, app: str) -> dict:
        return self.ctrl.apps.load_apps_state(config_path=self.cfg_path).get(app) or {}

    def fo_state(self) -> dict:
        return self.fo.store().load()


# ---------------------------------------------------------------------------
# Pure logic
# ---------------------------------------------------------------------------

class TrackerTests(unittest.TestCase):
    POL = FailoverPolicy(enabled=True, grace_sec=60, min_failed_polls=3, recovery_sec=30)

    def test_needs_both_grace_period_and_missed_polls(self):
        t = NodeHealthTracker()
        self.assertIsNone(t.observe("a", False, 0, self.POL))
        self.assertIsNone(t.observe("a", False, 100, self.POL))  # past grace, but only 2 polls missed
        self.assertEqual(t.observe("a", False, 101, self.POL), "down")
        self.assertIsNone(t.observe("a", False, 500, self.POL))  # fires once

        t2 = NodeHealthTracker()
        for i in range(10):  # many polls quickly: not long enough
            self.assertIsNone(t2.observe("b", False, i, self.POL))
        self.assertEqual(t2.observe("b", False, 60, self.POL), "down")

    def test_blip_resets_the_counter(self):
        t = NodeHealthTracker()
        t.observe("a", False, 0, self.POL)
        t.observe("a", False, 50, self.POL)
        self.assertEqual(t.observe("a", True, 55, self.POL), "blip")
        self.assertIsNone(t.observe("a", False, 56, self.POL))
        self.assertIsNone(t.observe("a", False, 100, self.POL))
        self.assertIsNone(t.observe("a", False, 110, self.POL))  # 54s since the new first failure
        self.assertEqual(t.observe("a", False, 116, self.POL), "down")

    def test_return_needs_a_stable_recovery_window(self):
        t = NodeHealthTracker()
        for ts in (0, 30, 60):
            t.observe("a", False, ts, self.POL)
        self.assertEqual(t.nodes["a"].state, DOWN)
        self.assertEqual(t.observe("a", True, 100, self.POL), "returned")
        self.assertIsNone(t.observe("a", False, 110, self.POL))  # flaps: back to down, no second "down"
        self.assertEqual(t.nodes["a"].state, DOWN)
        self.assertEqual(t.observe("a", True, 120, self.POL), "returned")
        self.assertIsNone(t.observe("a", True, 140, self.POL))
        self.assertEqual(t.observe("a", True, 150, self.POL), "recovered")
        self.assertEqual(t.nodes["a"].state, ONLINE)


class PolicyTests(unittest.TestCase):
    def test_plain_errors_for_bad_settings(self):
        with self.assertRaisesRegex(ValueError, "failover.grace_sec must be between"):
            FailoverPolicy.from_dict({"grace_sec": 5})
        with self.assertRaisesRegex(ValueError, "mode must be one of"):
            FailoverPolicy.from_dict({"apps": {"db": {"mode": "yolo"}}})
        with self.assertRaisesRegex(ValueError, "fencing must be 'operator' or 'none'"):
            FailoverPolicy.from_dict({"apps": {"db": {"mode": "auto_restore", "fencing": "maybe"}}})
        with self.assertRaisesRegex(ValueError, "backups.at must be a time between 00:00 and 23:59"):
            BackupPolicy.from_dict({"at": "25:00"})
        with self.assertRaisesRegex(ValueError, "relative paths"):
            BackupPolicy.from_dict({"apps": {"db": {"expect_files": ["../etc/passwd"]}}})

    def test_default_modes(self):
        pol = FailoverPolicy.from_dict({"apps": {"sensor": "pinned"}})
        self.assertEqual(pol.mode_for("web", stateful=False), "auto")
        self.assertEqual(pol.mode_for("db", stateful=True), "manual")
        self.assertEqual(pol.mode_for("sensor", stateful=False), "pinned")


class ScheduleTests(unittest.TestCase):
    def ts(self, *a) -> float:
        return datetime(*a, tzinfo=UTC).timestamp()

    def test_slots(self):
        pol = BackupPolicy.from_dict({"enabled": True, "schedule": "daily", "at": "02:30"}).for_app("db", stateful=True)
        self.assertEqual(last_slot(self.ts(2026, 12, 16, 12, 0), pol, UTC), self.ts(2026, 12, 16, 2, 30))
        self.assertEqual(last_slot(self.ts(2026, 12, 16, 1, 0), pol, UTC), self.ts(2026, 12, 15, 2, 30))
        hourly = BackupPolicy.from_dict({"enabled": True, "schedule": "hourly", "at": "00:15"}).for_app("db", stateful=True)
        self.assertEqual(last_slot(self.ts(2026, 12, 16, 12, 10), hourly, UTC), self.ts(2026, 12, 16, 11, 15))
        weekly = BackupPolicy.from_dict({"enabled": True, "schedule": "weekly", "weekday": "sun", "at": "03:00"}).for_app("db", stateful=True)
        # 2026-12-16 is a Wednesday; the previous Sunday is the 13th.
        self.assertEqual(last_slot(self.ts(2026, 12, 16, 12, 0), weekly, UTC), self.ts(2026, 12, 13, 3, 0))

    def test_due_and_retry_backoff(self):
        pol = BackupPolicy.from_dict({"enabled": True}).for_app("db", stateful=True)
        now = self.ts(2026, 12, 16, 12, 0)
        self.assertTrue(backup_due({}, pol, now, retry_after_sec=1800, tz=UTC))
        ok_today = {"last_success_at": self.ts(2026, 12, 16, 3, 0), "last_attempt_at": self.ts(2026, 12, 16, 3, 0)}
        self.assertFalse(backup_due(ok_today, pol, now, retry_after_sec=1800, tz=UTC))
        failed = {"last_success_at": self.ts(2026, 12, 15, 3, 0), "last_attempt_at": now - 600}
        self.assertFalse(backup_due(failed, pol, now, retry_after_sec=1800, tz=UTC))
        self.assertTrue(backup_due(failed, pol, now + 1200, retry_after_sec=1800, tz=UTC))
        stateless = BackupPolicy.from_dict({"enabled": True}).for_app("web", stateful=False)
        self.assertFalse(backup_due({}, stateless, now, retry_after_sec=1800, tz=UTC))

    def test_verify_due(self):
        pol = BackupPolicy.from_dict({"enabled": True, "verify": "weekly"}).for_app("db", stateful=True)
        entry = {"archives": [{"snapshot_id": "s2"}], "last_verified_snapshot_id": "s1", "last_verify_at": 100}
        self.assertTrue(verify_due(entry, pol, 200))  # newest archive never checked
        entry["last_verified_snapshot_id"] = "s2"
        self.assertFalse(verify_due(entry, pol, 200))
        self.assertTrue(verify_due(entry, pol, 100 + 7 * 86400))


# ---------------------------------------------------------------------------
# Backups with fake workers
# ---------------------------------------------------------------------------

class BackupTests(ClusterFixture):
    def test_two_changed_backups_in_one_second_keep_distinct_restore_points(self):
        self.place("db", "w1", {"docker-data/item": b"one"})
        with mock.patch("phonecluster.app_backups.generate_snapshot_id", return_value="snap-fixed-manual-to-db"):
            first = self.backups.run_backup("db")
            self.assertTrue(self.backups.run_verify("db")["ok"])
            original = Path(first["path"]).read_bytes()
            self.cluster.data["w1"]["db"]["docker-data/item"] = b"two"
            second = self.backups.run_backup("db")
        self.assertTrue(second["ok"], second)
        self.assertNotEqual(first["snapshot_id"], second["snapshot_id"])
        self.assertEqual(Path(first["path"]).read_bytes(), original)
        self.assertEqual(self.backups.latest_archive("db", verified_only=True)["snapshot_id"], first["snapshot_id"])
        self.assertEqual(self.backups.status()["apps"][0]["health"], "unverified")

    def test_index_of_an_earlier_version_is_kept_and_each_step_reads_it_once(self):
        self.place("db", "w1", {"docker-data/item": b"one"})
        first = self.backups.run_backup("db")
        path = self.backups.store().path
        before = json.loads(path.read_text())
        indented = json.dumps(before, indent=2, sort_keys=True) + "\n"  # as written up to 0.2.0
        path.write_text(indented)
        self.cluster.data["w1"]["db"]["docker-data/item"] = b"two"
        store = self.backups.store()
        with mock.patch.object(type(store), "load", autospec=True, side_effect=type(store).load) as load:
            second = self.backups.run_backup("db")
        self.assertEqual(load.call_count, 2)  # before the phone is asked, and under the lock when it is recorded
        after = json.loads(path.read_text())
        self.assertEqual([a["snapshot_id"] for a in after["apps"]["db"]["archives"]],
                         [first["snapshot_id"], second["snapshot_id"]])
        self.assertEqual(after["apps"]["db"]["archives"][0], before["apps"]["db"]["archives"][0])
        self.assertLess(len(path.read_text()), len(json.dumps(after, indent=2)))

    def test_unchanged_source_repairs_same_size_archive_damage(self):
        self.place("db", "w1", {"docker-data/item": b"one"})
        first = self.backups.run_backup("db")
        self.assertTrue(self.backups.run_verify("db")["ok"])
        path = Path(first["path"])
        blob = path.read_bytes()
        path.write_bytes(bytes([blob[0] ^ 1]) + blob[1:])
        repaired = self.backups.run_backup("db")
        self.assertTrue(repaired["ok"], repaired)
        self.assertFalse(repaired["unchanged"])
        self.assertIsNone(self.backups.latest_archive("db", verified_only=True))
        self.assertTrue(self.backups.run_verify("db")["ok"])
        self.assertEqual(self.backups.latest_archive("db", verified_only=True)["path"], repaired["path"])
        self.assertTrue(self.backups.run_backup("db")["unchanged"])

    def test_failed_recheck_revokes_only_the_failed_archive(self):
        self.place("db", "w1", {"docker-data/item": b"one"})
        first = self.backups.run_backup("db")
        self.assertTrue(self.backups.run_verify("db")["ok"])
        self.ctrl.config.backups["apps"] = {"db": {"expect_files": ["docker-data/missing"]}}
        self.assertFalse(self.backups.run_verify("db")["ok"])
        self.assertIsNone(self.backups.latest_archive("db", verified_only=True))
        self.ctrl.config.backups["apps"] = {}
        self.assertTrue(self.backups.run_verify("db")["ok"])
        self.cluster.data["w1"]["db"]["docker-data/item"] = b"two"
        second = self.backups.run_backup("db")
        Path(second["path"]).unlink()
        self.assertFalse(self.backups.run_verify("db")["ok"])
        self.assertEqual(self.backups.latest_archive("db", verified_only=True)["path"], first["path"])

    def test_legacy_failed_or_ambiguous_snapshot_is_not_offered(self):
        self.place("db", "w1", {"docker-data/item": b"one"})
        first = self.backups.run_backup("db")
        self.assertTrue(self.backups.run_verify("db")["ok"])
        store = self.backups.store()
        store.update_app("db", lambda e: e.update(last_verify_ok=False))
        self.assertIsNone(self.backups.latest_archive("db", verified_only=True))
        store.update_app("db", lambda e: e.update(last_verify_ok=True, archives=e["archives"] * 2))
        self.assertIsNone(self.backups.latest_archive("db", verified_only=True))
        rows = store.load()["apps"]["db"]["archives"]
        self.backups._prune(rows, 1, None)
        self.assertTrue(Path(first["path"]).is_file())

    def reinstall(self, node: str, data: dict[str, bytes]) -> None:
        """Removed with its record, then installed again without its data."""
        node_before = self.record("db")["node_id"]
        self.ctrl.apps._remove_app_state("db", node_id=node_before, config_path=self.cfg_path)
        self.place("db", node, data)

    def test_new_backups_do_not_push_out_the_last_copy_of_an_earlier_installation(self):
        self.place("db", "w1", {"docker-data/item": b"years of notes"})
        self.assertTrue(self.backups.run_backup("db")["ok"])
        self.clock.advance(60)
        self.cluster.data["w1"]["db"]["docker-data/item"] = b"and one more"
        real = self.backups.run_backup("db")
        self.reinstall("w2", {"docker-data/item": b"empty 0"})
        for n in range(1, 6):  # more often than the retention of 3
            self.clock.advance(60)
            self.cluster.data["w2"]["db"]["docker-data/item"] = b"empty %d" % n
            self.assertTrue(self.backups.run_backup("db")["ok"])
        archives = self.backups.store().load()["apps"]["db"]["archives"]
        self.assertEqual([a["node_id"] for a in archives], ["w1", "w2", "w2", "w2"])
        self.assertEqual(archives[0]["path"], real["path"])
        self.assertTrue(Path(real["path"]).is_file())
        row = self.backups.status()["apps"][0]
        self.assertEqual((row["old_archives"], row["old_size_bytes"], row["old_newest_at"]),
                         (1, archives[0]["size_bytes"], archives[0]["created_at"]))

    def test_checking_a_removed_app_does_not_spoil_its_backup(self):
        self.place("db", "w1", {"docker-data/item": b"one"})
        self.backups.run_backup("db")
        self.assertTrue(self.backups.run_verify("db")["ok"])
        self.ctrl.apps._remove_app_state("db", node_id="w1", config_path=self.cfg_path)
        before = self.backups.store().load()
        self.assertIn("not deployed any more", self.backups.run_verify("db")["error"])
        self.assertEqual((self.backups.store().load(), self.alerts.keys()), (before, []))

    def pc(self, *argv: str, typed: str | None = None) -> tuple[int, str]:
        from phonecluster import cli

        out = io.StringIO()
        tty = mock.Mock(isatty=lambda: typed is not None)
        with mock.patch.object(cli, "_reliability_ctrl", return_value=(self.ctrl, self.cfg_path)), mock.patch.object(cli.sys, "stdin", tty), \
                mock.patch("builtins.input", return_value=typed), redirect_stdout(out), redirect_stderr(out):
            self.ctrl.app_backups = self.backups
            code = cli.main(["backup", *argv])
        return code, out.getvalue()

    def test_backups_of_a_removed_app_are_shown_and_deleted_only_on_request(self):
        self.place("db", "w1", {"docker-data/item": b"one"})
        arc = Path(self.backups.run_backup("db")["path"])
        code, text = self.pc("delete", "db", "--yes")
        self.assertEqual((code, arc.is_file()), (1, True), "the app is installed: its backups are not old")
        self.assertIn("belong to the app that is installed now", text)
        self.ctrl.app_backups = self.backups
        res = self.ctrl.apps.service_action("db", "remove", node_id="w1", config_path=self.cfg_path)
        self.assertRegex(" ".join(res["notes"]), "data stays on w1.*pc apps deploy db --node w1.*1 backup stays on the Master.*pc backup delete db")
        row, = self.backups.status()["apps"]
        self.assertEqual((row["deployed"], row["health"], row["old_archives"]), (False, "removed", 1))
        code, text = self.pc("status")
        self.assertRegex(text, r"(?s)No deployed apps yet.*removed apps.*db: 1 backup, .*pc backup delete db")
        for typed in (None, "", "yes"):
            code, text = self.pc("delete", "db", typed=typed)
            self.assertEqual((code, arc.is_file()), (1, True))
            self.assertIn("may be the last copy", text)
        self.assertEqual(self.pc("delete", "db", typed="db")[0], 0)
        self.assertFalse(arc.parent.exists())
        self.assertEqual(self.backups.status()["apps"], [])

    def test_only_what_was_shown_and_lies_in_the_backup_folder_is_deleted(self):
        self.place("db", "w1", {"docker-data/item": b"one"})
        sid = self.backups.run_backup("db")["snapshot_id"]
        with self.assertRaisesRegex(ValueError, "Nothing was deleted"):
            self.backups.delete_old("db", [sid])
        self.ctrl.apps._remove_app_state("db", node_id="w1", config_path=self.cfg_path)
        with self.assertRaisesRegex(ValueError, "changed in the meantime"):
            self.backups.delete_old("db", ["another"])
        foreign = self.root / "precious.txt"
        foreign.write_text("x")
        self.backups.store().update_app("db", lambda e: e["archives"][0].update(path=str(foreign)))
        self.assertEqual(self.backups.delete_old("db", [sid])["not_deleted"], [str(foreign)])
        self.assertTrue(foreign.is_file())

    def test_run_records_size_skips_unchanged_and_prunes(self):
        self.place("db", "w1", {"docker-data/app.db": _sqlite_bytes(), "docker-data/conf.yaml": b"a: 1\n"})
        first = self.backups.run_backup("db")
        self.assertTrue(first["ok"], first)
        self.assertFalse(first["unchanged"])
        self.assertTrue(Path(first["path"]).is_file())
        self.assertEqual(Path(first["path"]).stat().st_mode & 0o777, 0o600)

        self.clock.advance(3600)
        second = self.backups.run_backup("db")
        self.assertTrue(second["unchanged"])  # no second archive written for identical data
        self.assertEqual(len(list(Path(first["path"]).parent.iterdir())), 1)

        paths = []
        for i in range(4):
            self.cluster.data["w1"]["db"]["docker-data/conf.yaml"] = f"a: {i + 2}\n".encode()
            self.clock.advance(3600)
            with mock.patch("phonecluster.app_backups.generate_snapshot_id", return_value=f"snap-x{i}-manual-to-db"):
                paths.append(self.backups.run_backup("db")["path"])
        entry = self.backups.store().load()["apps"]["db"]
        self.assertEqual(len(entry["archives"]), 3)  # retention 3
        self.assertFalse(Path(first["path"]).exists())
        self.assertEqual(entry["last_size_bytes"], Path(paths[-1]).stat().st_size)

    def test_failure_is_recorded_and_alerted(self):
        self.place("db", "w1", {"docker-data/x": b"1"})
        self.cluster.online["w1"] = False
        res = self.backups.run_backup("db")
        self.assertFalse(res["ok"])
        entry = self.backups.store().load()["apps"]["db"]
        self.assertEqual(entry["consecutive_failures"], 1)
        self.assertIn("could not create the backup", entry["last_error"])
        self.assertIn("backup:db:failed", self.alerts.keys())
        self.assertEqual(self.backups.status()["apps"][0]["health"], "failing")

    def test_verify_restores_into_throwaway_dir_and_catches_damage(self):
        self.place("db", "w1", {"docker-data/app.db": _sqlite_bytes()})
        arc = self.backups.run_backup("db")
        ok = self.backups.run_verify("db")
        self.assertTrue(ok["ok"], ok)
        self.assertEqual(ok["sqlite_checked"], ["docker-data/app.db"])
        self.assertTrue(any("throwaway" in c for c in ok["checks"]))
        st = self.backups.status()["apps"][0]
        self.assertEqual(st["health"], "ok")
        self.assertEqual(st["last_verified_ok_at"], int(self.clock()))

        Path(arc["path"]).write_bytes(Path(arc["path"]).read_bytes() + b"x")
        bad = self.backups.run_verify("db")
        self.assertFalse(bad["ok"])
        self.assertIn("checksum mismatch", bad["error"])
        self.assertIn("backup:db:verify", self.alerts.keys())
        self.assertEqual(self.backups.status()["apps"][0]["health"], "failing")

    def test_verify_checks_expected_files_and_data_presence(self):
        self.place("db", "w1", {"docker-data/a.txt": b"x"})
        self.backups.run_backup("db")
        with self.assertRaisesRegex(ValueError, "Expected files are missing from the backup: docker-data/conf.yaml"):
            verify_archive_by_restore(self.backups.read_archive_plain(self.backups.latest_archive("db")), "db",
                                      stateful=True, expect_files=("docker-data/conf.yaml",))
        self.ctrl.config.backups["apps"] = {"db": {"expect_files": ["docker-data/*.txt"]}}
        self.assertTrue(self.backups.run_verify("db")["ok"])

        self.place("web", "w2", {})
        self.backups.run_backup("web")
        plain = self.backups.read_archive_plain(self.backups.latest_archive("web"))
        with self.assertRaisesRegex(ValueError, "keeps data, but the backup contains no data files"):
            verify_archive_by_restore(plain, "web", stateful=True)
        self.assertTrue(verify_archive_by_restore(plain, "web", stateful=False)["ok"])

    def test_damaged_sqlite_is_reported(self):
        db = bytearray(_sqlite_bytes())
        db[100:4000] = b"\xff" * 3900
        self.place("db", "w1", {"docker-data/app.db": bytes(db)})
        self.backups.run_backup("db")
        res = self.backups.run_verify("db")
        self.assertFalse(res["ok"])
        self.assertIn("damaged", res["error"])

    def test_schedule_tick_backs_up_then_verifies_and_alerts_when_stale(self):
        self.place("db", "w1", {"docker-data/app.db": _sqlite_bytes()})
        self.place("web", "w2", {})
        jobs = self.backups.tick(self.cluster.snapshots(self.ctrl.config))
        self.assertEqual(jobs, [("backup", "db")])  # stateless "web" is not backed up by default
        entry = self.backups.store().load()["apps"]["db"]
        self.assertEqual(entry["last_verified_ok_snapshot_id"], entry["last_snapshot_id"])
        self.clock.advance(600)
        self.assertEqual(self.backups.tick(self.cluster.snapshots(self.ctrl.config)), [])

        # Next nights the phone is offline: no attempt while offline, then a stale alert.
        self.cluster.online["w1"] = False
        self.clock.advance(2 * 86400 + 7200)
        # No backup attempt while its phone is offline; re-checking the stored archive still happens.
        self.assertEqual(self.backups.tick(self.cluster.snapshots(self.ctrl.config)), [("verify", "db")])
        self.assertIn("backup:db:stale", self.alerts.keys())
        self.assertEqual(self.backups.status()["apps"][0]["health"], "stale")
        stale_alerts = self.alerts.keys().count("backup:db:stale")
        self.backups.tick(self.cluster.snapshots(self.ctrl.config))
        self.assertEqual(self.alerts.keys().count("backup:db:stale"), stale_alerts)  # alerted once

    def test_status_file_written_only_on_change(self):
        self.place("db", "w1", {"docker-data/x": b"1"})
        self.backups.run_backup("db")
        path = self.backups.store().path
        before = path.stat().st_mtime_ns
        with mock.patch("phonecluster.app_backups._atomic_write_bytes") as w:
            self.backups.status()
            self.backups.store().save(self.backups.store().load())
            w.assert_not_called()
        self.assertEqual(path.stat().st_mtime_ns, before)


# ---------------------------------------------------------------------------
# Failover with fake workers
# ---------------------------------------------------------------------------

class FailoverTests(ClusterFixture):
    def go_down(self, node: str, polls: int = 7) -> list:
        self.cluster.online[node] = False
        return self.poll(polls, step=10.0)

    def test_stateless_app_moves_after_grace_but_not_on_a_blip(self):
        old_dep = self.place("web", "w1")
        self.poll(2)
        self.cluster.online["w1"] = False
        self.poll(5)  # 40s offline: inside the grace period
        self.cluster.online["w1"] = True
        self.poll(1)
        self.assertEqual(self.record("web")["node_id"], "w1")
        self.assertFalse([c for c in self.cluster.calls if c[2].startswith("/services/deploy")])

        planned = self.go_down("w1")
        self.assertIn(("redeploy", "web"), planned)
        self.assertEqual(self.record("web")["node_id"], "w2")  # w3 is cordoned, w1 is down
        self.assertEqual(self.record("web")["env"], {"TZ": "UTC"})
        st = self.fo_state()
        self.assertEqual(st["stale_copies"]["web"], [
            {"node_id": "w1", "deployment_id": old_dep, "installation_id": self.record("web")["installation_id"],
             "since": mock.ANY, "reason": "auto failover"}])
        self.assertIn("failover:web:moved", self.alerts.keys())
        self.assertEqual(sum(1 for c in self.cluster.calls if c[2] == "/services/deploy-if-absent"), 1)
        self.poll(5)
        self.assertEqual(sum(1 for c in self.cluster.calls if c[2] == "/services/deploy-if-absent"), 1)  # acts once

    def test_you_are_told_which_passwords_a_moved_app_lost(self):
        self.place("web", "w1")
        with self.ctrl.apps._edit_apps_state(self.cfg_path) as records:
            records["web"]["private_env"] = ["ADMIN_PASSWORD"]
        self.poll(1)
        self.go_down("w1")
        self.assertEqual(self.record("web")["node_id"], "w2")
        alert = next(a for a in self.alerts.sent if a["key"] == "failover:web:moved")
        self.assertIn("without the values you gave for ADMIN_PASSWORD", alert["message"])
        self.assertIn("pc apps deploy web --env ADMIN_PASSWORD=...", alert["message"])

    def test_stateful_app_is_not_moved_and_gets_a_restore_offer(self):
        self.place("db", "w1", {"docker-data/app.db": _sqlite_bytes()})
        self.backups.run_backup("db")
        self.backups.run_verify("db")
        self.poll(1)
        self.go_down("w1")
        self.assertEqual(self.record("db")["node_id"], "w1")
        pending = self.fo_state()["pending"]["db"]
        self.assertEqual(pending["from_node"], "w1")
        self.assertEqual(pending["suggested_node"], "w2")
        alert = next(a for a in self.alerts.sent if a["key"] == "failover:db:down")
        self.assertIn("pc failover restore db --to w2", alert["message"])
        self.assertIn("Changes made after that backup will be missing", alert["message"])

    def test_no_verified_backup_means_no_restore_offer(self):
        self.place("db", "w1", {"docker-data/x": b"1"})
        self.poll(1)
        self.go_down("w1")
        msg = next(a for a in self.alerts.sent if a["key"] == "failover:db:down")["message"]
        self.assertIn("There is no verified backup", msg)
        with self.assertRaisesRegex(ValueError, "No verified backup"):
            self.fo.restore("db", to_node="w2", confirmed=True)

    def test_pinned_app_never_moves(self):
        self.ctrl.config.failover["apps"] = {"web": {"mode": "pinned"}}
        self.place("web", "w1")
        self.poll(1)
        self.go_down("w1")
        self.assertEqual(self.record("web")["node_id"], "w1")
        self.assertIn("failover:web:pinned", self.alerts.keys())

    def test_holds_when_most_workers_vanish_at_once(self):
        self.place("web", "w1")
        self.poll(1)
        for n in ("w1", "w2", "w3"):
            self.cluster.online[n] = False
        self.poll(8)
        self.assertEqual(self.record("web")["node_id"], "w1")
        self.assertIn("failover:held", self.alerts.keys())
        self.assertEqual([e["kind"] for e in self.fo_state()["events"]].count("held"), 1)

    def test_disabled_failover_does_nothing(self):
        self.ctrl.config.failover["enabled"] = False
        self.place("web", "w1")
        self.poll(1)
        self.go_down("w1")
        self.assertEqual(self.record("web")["node_id"], "w1")
        self.assertFalse(self.fo.store().path.exists())

    def test_returning_phone_has_old_copy_removed_before_it_counts_as_back(self):
        old_dep = self.place("web", "w1")
        self.poll(1)
        self.go_down("w1")
        self.assertEqual(self.record("web")["node_id"], "w2")
        # The phone reboots and its supervisor autostarts the old copy.
        self.cluster.online["w1"] = True
        self.poll(1)
        fence = [c for c in self.cluster.calls if c[0] == "w1" and c[2] == "/services/web/action-if-current"]
        self.assertEqual(len(fence), 1)
        self.assertEqual(fence[0][3], {"action": "remove", "purge_data": False, "if_deployment_id": old_dep})
        self.assertNotIn("web", self.cluster.services["w1"])
        self.assertIn("web", self.cluster.services["w2"])
        self.assertEqual(self.fo_state()["stale_copies"], {})
        self.assertIn("failover:web:fenced", self.alerts.keys())
        self.assertEqual(self.fo.tracker.nodes["w1"].state, "recovering")  # fenced on first contact
        self.poll(5)
        self.assertEqual(self.fo.tracker.nodes["w1"].state, ONLINE)
        self.assertEqual(len([c for c in self.cluster.calls if c[0] == "w1" and "action" in c[2]]), 1)

    def test_fencing_survives_a_master_restart(self):
        self.place("web", "w1")
        self.poll(1)
        self.go_down("w1")
        restarted = FailoverManager(self.ctrl, config_path=self.cfg_path, now_fn=self.clock, backups=self.backups,
                                    run_async=False)
        self.cluster.online["w1"] = True
        restarted.tick(self.cluster.snapshots(self.ctrl.config))
        self.assertNotIn("web", self.cluster.services["w1"])

    def test_stop_mode_and_unexpected_copy_are_only_stopped(self):
        self.ctrl.config.failover["return_action"] = "stop"
        self.place("web", "w1")
        self.poll(1)
        self.go_down("w1")
        self.cluster.online["w1"] = True
        self.poll(3)
        self.assertEqual(self.cluster.services["w1"]["web"]["status"], "stopped")
        copies = self.fo_state()["stale_copies"]["web"]
        self.assertTrue(copies[0]["stopped"])
        self.assertEqual(len([c for c in self.cluster.calls if c[0] == "w1" and "action" in c[2]]), 1)  # not repeated

    def test_mismatched_instance_is_stopped_not_removed(self):
        self.place("web", "w1")
        self.poll(1)
        self.go_down("w1")
        self.cluster.services["w1"]["web"]["deployment_id"] = "someone-else"
        self.cluster.online["w1"] = True
        self.poll(1)
        self.assertEqual(self.cluster.services["w1"]["web"]["status"], "stopped")
        self.assertIn("failover:web:fenced", self.alerts.keys())
        self.assertIn("not the copy the Master expected", self.fo_state()["events"][-1]["message"])

    def test_fence_failure_alerts_and_retries_later(self):
        self.place("web", "w1")
        self.poll(1)
        self.go_down("w1")
        self.cluster.online["w1"] = True
        orig = self.cluster.request

        def broken(node, method, path, payload=None, **kw):
            if "action" in path:
                return 500, {"error": "disk full"}
            return orig(node, method, path, payload, **kw)

        self.ctrl.apps._worker_request.side_effect = broken
        self.poll(1)
        self.assertIn("failover:web:fence", self.alerts.keys())
        self.poll(2)  # inside the retry back-off: no new attempt
        self.assertEqual(len([c for c in self.cluster.calls if "action" in c[2]]), 0)
        self.ctrl.apps._worker_request.side_effect = orig
        self.clock.advance(60)
        self.poll(1)
        self.assertNotIn("web", self.cluster.services["w1"])

    def test_manual_restore_from_verified_backup(self):
        db_bytes = _sqlite_bytes()
        old_dep = self.place("db", "w1", {"docker-data/app.db": db_bytes})
        self.backups.run_backup("db")
        self.assertTrue(self.backups.run_verify("db")["ok"])
        self.poll(1)
        with self.assertRaisesRegex(ValueError, "w1 is online. Use `pc apps move db"):
            self.fo.restore("db", to_node="w2", confirmed=True)
        self.go_down("w1")
        plan = self.fo.plan_restore("db", to_node="w2")
        self.assertEqual(plan["to_node"], "w2")
        self.assertEqual(plan["backup"]["snapshot_id"], self.backups.latest_archive("db")["snapshot_id"])
        with self.assertRaisesRegex(PermissionError, "--yes"):
            self.fo.restore("db", to_node="w2")
        with self.assertRaisesRegex(ValueError, "cordoned"):
            self.fo.restore("db", to_node="w3", confirmed=True)

        res = self.fo.restore("db", to_node="w2", confirmed=True)
        self.assertTrue(res["ok"], res)
        self.assertEqual(self.cluster.restored["w2"]["appdata/db/docker-data/app.db"], db_bytes)
        self.assertEqual(self.record("db")["node_id"], "w2")
        self.assertEqual(self.fo_state()["pending"], {})
        self.assertEqual(self.fo_state()["stale_copies"]["db"][0]["deployment_id"], old_dep)
        alert = next(a for a in self.alerts.sent if a["key"] == "failover:db:restored")
        self.assertIn("Changes made on w1 after that backup are not included", alert["message"])

        # w1 returns: the old copy is stopped and unregistered, data kept.
        self.cluster.online["w1"] = True
        self.poll(1)
        self.assertNotIn("db", self.cluster.services["w1"])
        fence = [c for c in self.cluster.calls if c[0] == "w1" and "action" in c[2]][0]
        self.assertFalse(fence[3]["purge_data"])

    def queue_restore(self):
        self.ctrl.config.failover.update(apps={"db": {"mode": "auto_restore", "fencing": "operator"}},
                                         auto_restore_max_age_hours=1)
        self.place("db", "w1", {"docker-data/item": b"data"})
        self.assertTrue(self.backups.run_backup("db")["ok"])
        self.assertTrue(self.backups.run_verify("db")["ok"])
        self.poll()
        # Hold the queued work without sleeping or starting a thread.
        with mock.patch.object(self.fo, "_drain", side_effect=lambda jobs: jobs):
            self.assertIn(("restore", "db"), self.go_down("w1"))
        self.cluster.calls.clear()

    def assert_no_restore(self):
        self.assertFalse([c for c in self.cluster.calls if c[1] == "POST"])
        self.assertFalse(self.cluster.restored)
        self.assertEqual(self.fo_state()["stale_copies"], {})

    def test_auto_restore_skips_returned_source_before_tracker_updates(self):
        self.queue_restore()
        self.cluster.online["w1"] = True
        self.fo.run_queued()
        self.assert_no_restore()
        self.assertEqual(self.record("db")["node_id"], "w1")
        self.assertEqual(self.fo_state()["pending"], {})

    def test_auto_restore_skips_a_changed_owner(self):
        self.queue_restore()
        self.place("db", "w2", {"docker-data/item": b"new data"})
        self.fo.run_queued()
        self.assert_no_restore()
        self.assertEqual(self.record("db")["node_id"], "w2")
        self.assertEqual(self.fo_state()["pending"], {})

    def test_auto_restore_skips_a_newly_pinned_app(self):
        self.queue_restore()
        self.ctrl.config.failover["apps"]["db"]["mode"] = "pinned"
        self.fo.run_queued()
        self.assert_no_restore()
        self.assertEqual(self.fo_state()["pending"], {})

    def test_auto_restore_rechecks_age_after_queue_delay(self):
        self.queue_restore()
        self.clock.advance(3600)
        self.fo.run_queued()
        self.assert_no_restore()
        self.assertIn("limit", self.fo_state()["pending"]["db"]["note"])

    def test_auto_restore_uses_fresh_backup_only(self):
        self.ctrl.config.failover["apps"] = {"db": {"mode": "auto_restore", "fencing": "operator"}}
        self.ctrl.config.failover["auto_restore_max_age_hours"] = 6
        self.place("db", "w1", {"docker-data/app.db": _sqlite_bytes()})
        self.backups.run_backup("db")
        self.backups.run_verify("db")
        self.clock.advance(7 * 3600)  # backup is now too old for automatic restore
        self.poll(1)
        self.go_down("w1")
        self.assertEqual(self.record("db")["node_id"], "w1")
        self.assertIn("is 7 h old", self.fo_state()["pending"]["db"]["note"])

        # Phone returns: the waiting offer is cleared.
        self.cluster.online["w1"] = True
        self.poll(5)
        self.assertEqual(self.fo_state()["pending"], {})
        self.assertIn("failover:db:resolved", self.alerts.keys())

        # Fresh backup, phone dies again: restored automatically.
        self.cluster.data["w1"]["db"]["docker-data/new.txt"] = b"n"
        self.backups.run_backup("db")
        self.backups.run_verify("db")
        self.go_down("w1")
        self.assertEqual(self.record("db")["node_id"], "w2")
        self.assertIn("appdata/db/docker-data/new.txt", self.cluster.restored["w2"])

    def test_auto_restore_of_a_data_app_needs_operator_fencing(self):
        self.ctrl.config.failover.update(apps={"db": {"mode": "auto_restore"}})
        self.place("db", "w1", {"docker-data/item": b"data"})
        self.assertTrue(self.backups.run_backup("db")["ok"])
        self.assertTrue(self.backups.run_verify("db")["ok"])
        self.poll()
        self.assertNotIn(("restore", "db"), self.go_down("w1"))
        self.assertEqual(self.record("db")["node_id"], "w1")
        self.assertFalse(self.cluster.restored)
        self.assertIn('"fencing": "operator"', self.fo_state()["pending"]["db"]["note"])
        self.assertIn("pc failover restore db --to w2",
                      next(a for a in self.alerts.sent if a["key"] == "failover:db:down")["message"])

    def test_auto_restore_skips_when_fencing_is_removed(self):
        self.queue_restore()
        self.ctrl.config.failover["apps"]["db"].pop("fencing")
        self.fo.run_queued()
        self.assert_no_restore()
        self.assertEqual(self.fo_state()["pending"], {})

    def test_queued_restore_waits_while_a_second_phone_is_offline(self):
        self.queue_restore()
        self.cluster.online["w2"] = False
        self.fo.run_queued()
        self.assert_no_restore()
        self.assertEqual(self.fo.status()["held_moves"], [{"app": "db", "from_node": "w1", "action": "restore"}])
        self.cluster.online["w2"] = True
        self.poll(2)
        self.assertEqual(self.record("db")["node_id"], "w2")
        self.assertIn("appdata/db/docker-data/item", self.cluster.restored["w2"])
        self.assertEqual(self.fo.status()["held_moves"], [])

    def queue_redeploy(self):
        self.place("web", "w1")
        self.poll()
        with mock.patch.object(self.fo, "_drain", side_effect=lambda jobs: jobs):
            self.assertIn(("redeploy", "web"), self.go_down("w1"))
        self.cluster.calls.clear()

    def test_queued_move_waits_while_a_second_phone_is_offline(self):
        self.queue_redeploy()
        self.cluster.online["w2"] = False
        self.fo.run_queued()
        self.assert_no_restore()
        self.assertEqual(self.record("web")["node_id"], "w1")
        held = [e for e in self.fo_state()["events"] if e["kind"] == "held" and e.get("app") == "web"]
        self.assertEqual(len(held), 1)
        self.assertIn("2 of 3 worker phones are offline", held[0]["message"])
        # Still held on the next run: no second event, still no deploy.
        self.poll(1)
        self.fo.run_queued()
        self.assert_no_restore()
        # w2 is back: the held move runs on the next poll, exactly once.
        self.cluster.online["w2"] = True
        self.poll(3)
        self.assertEqual(self.record("web")["node_id"], "w2")
        self.assertEqual(sum(1 for c in self.cluster.calls if c[2] == "/services/deploy-if-absent"), 1)
        self.assertEqual(len([e for e in self.fo_state()["events"] if e["kind"] == "held" and e.get("app")]), 1)

    def test_queued_move_skips_a_newly_pinned_app(self):
        self.queue_redeploy()
        self.ctrl.config.failover["apps"] = {"web": {"mode": "pinned"}}
        self.fo.run_queued()
        self.assert_no_restore()
        self.assertEqual(self.record("web")["node_id"], "w1")

    def test_queued_move_skips_an_app_changed_after_queueing(self):
        self.queue_redeploy()
        self.ctrl.apps._record_app_state("web", node_id="w1", adapter="tier3_docker", tier=3,
                                         env_overrides={"TZ": "Europe/Bratislava"}, expose=False, ports=[],
                                         config_path=self.cfg_path)
        self.fo.run_queued()
        self.assert_no_restore()
        skipped = [e for e in self.fo_state()["events"] if e["kind"] == "skipped"]
        self.assertIn("changed after the move was queued", skipped[-1]["message"])

    def test_queued_move_skips_a_phone_that_answers_again(self):
        self.queue_redeploy()
        self.cluster.online["w1"] = True
        self.fo.run_queued()
        self.assert_no_restore()
        self.assertEqual(self.record("web")["node_id"], "w1")

    def test_failed_redeploy_leaves_app_and_offers_retry(self):
        self.ctrl.config.get_node("w2").cordoned = True  # nowhere to go
        self.place("web", "w1")
        self.poll(1)
        self.go_down("w1")
        self.assertEqual(self.record("web")["node_id"], "w1")
        self.assertEqual(self.fo_state()["stale_copies"], {})
        self.assertIn("failover:web:failed", self.alerts.keys())
        self.assertTrue(self.fo_state()["pending"]["web"]["stateless"])

    def test_hostname_routes_follow_the_moved_app(self):
        self.ctrl.config.hostname_routes = [
            {"hostname": "web.home.arpa", "app_name": "web", "target_host": "127.0.0.11", "target_port": 8123},
            {"hostname": "other.home.arpa", "app_name": "other", "target_host": "127.0.0.11", "target_port": 9000},
        ]
        self.place("web", "w1")
        self.poll(1)
        self.go_down("w1")
        routes = {r["hostname"]: r for r in self.ctrl.config.hostname_routes}
        self.assertEqual(routes["web.home.arpa"]["target_host"], "127.0.0.12")  # w2
        self.assertEqual(routes["web.home.arpa"]["target_port"], 8123)
        self.assertEqual(routes["other.home.arpa"]["target_host"], "127.0.0.11")  # another app: untouched
        saved = {r["hostname"]: r for r in load_config(self.cfg_path).hostname_routes}
        self.assertEqual(saved["web.home.arpa"]["target_host"], "127.0.0.12")
        self.assertIn("hostnames_moved", [e["kind"] for e in self.fo_state()["events"]])

    def test_status_reports_nodes_modes_and_events(self):
        self.place("web", "w1")
        self.place("db", "w2", {"docker-data/x": b"1"})
        self.poll(1)
        self.cluster.online["w1"] = False
        self.poll(2)
        st = self.fo.status()
        self.assertEqual(st["nodes"]["w1"]["state"], "suspect")
        self.assertEqual(st["nodes"]["w1"]["failover_in_sec"], 40)
        self.assertEqual(st["app_modes"], {"db": "manual", "web": "auto"})
        self.poll(6)
        kinds = [e["kind"] for e in self.fo.status()["events"]]
        self.assertEqual(kinds[:2], ["moved", "node_down"])


class CliTests(ClusterFixture):
    def run_cli(self, *argv: str) -> tuple[int, str]:
        from phonecluster import cli

        buf = io.StringIO()
        ctrl = self.ctrl
        ctrl.app_backups = self.backups
        ctrl.failover = self.fo
        with mock.patch.object(cli, "_controller", return_value=ctrl), \
                mock.patch.object(cli, "load_config", return_value=ctrl.config), redirect_stdout(buf), \
                redirect_stderr(io.StringIO()):
            rc = cli.main(["--config", str(self.cfg_path), *argv])
        return rc, buf.getvalue()

    def test_uncertain_target_does_not_offer_a_blind_retry(self):
        with self.fo.store().edit() as st:
            st["pending"]["db"] = {"app": "db", "from_node": "w1", "uncertain_target": "w2"}
        rc, text = self.run_cli("failover", "status")
        self.assertEqual(rc, 0, text)
        self.assertIn("CHECK BOTH COPIES: 'db' on w1 and w2", text)
        self.assertNotIn("No verified backup exists", text)

    def test_backup_and_failover_commands(self):
        # Count two volume files. The archive's meta.json is never installed.
        self.place("db", "w1", {"docker-data/app.db": _sqlite_bytes(), "docker-data/app.ini": b"enabled=1"})
        rc, out = self.run_cli("backup", "run")
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r"db: OK - saved [\d.]+ K?B from w1")
        rc, out = self.run_cli("backup", "verify", "db")
        self.assertEqual(rc, 0, out)
        self.assertIn("db: VERIFIED", out)
        rc, out = self.run_cli("backup", "status")
        self.assertIn("LAST VERIFIED", out)
        self.assertIn("OK", out)

        self.poll(1)
        self.cluster.online["w1"] = False
        self.poll(7)
        rc, out = self.run_cli("failover", "status")
        self.assertEqual(rc, 0)
        self.assertIn("WAITING: 'db' is down with w1", out)
        self.assertIn("pc failover restore db --to w2", out)
        with mock.patch("sys.stdin.isatty", return_value=False):
            rc, out = self.run_cli("failover", "restore", "db", "--to", "w2")
        self.assertEqual(rc, 1)
        self.assertIn("will NOT be in the restored copy", out)
        rc, out = self.run_cli("failover", "restore", "db", "--to", "w2", "--yes")
        self.assertEqual(rc, 0, out)
        self.assertIn("Done: 'db' now runs on w2, 2 files restored.", out)


class _FakeEngine:
    kind = "docker"
    label = "Docker"

    def argv(self, args):
        return ["docker", *args]


class FakeContainerCli:
    """Answers docker CLI calls; `states` is the sequence of `.State` values `inspect` returns."""

    def __init__(self, states, *, image_present=True, pull_rc=0, pull_err="", start_rc=0, start_err="", logs="") -> None:
        self.states = list(states)
        self.image_present, self.pull_rc, self.pull_err = image_present, pull_rc, pull_err
        self.start_rc, self.start_err, self.logs = start_rc, start_err, logs
        self.calls: list[list[str]] = []
        self.env_file_text = ""
        self.env_file_mode = 0

    def __call__(self, argv, **_kw):
        import subprocess

        self.calls.append(list(argv))
        sub = argv[1]
        out, err, rc = "", "", 0
        if sub == "image":
            rc = 0 if self.image_present else 1
        elif sub == "pull":
            rc, err = self.pull_rc, self.pull_err
        elif sub == "create":
            if "--env-file" in argv:
                p = Path(argv[argv.index("--env-file") + 1])
                self.env_file_text, self.env_file_mode = p.read_text(), p.stat().st_mode & 0o777
        elif sub == "start":
            rc, err = self.start_rc, self.start_err
        elif sub == "inspect":
            st = self.states.pop(0) if len(self.states) > 1 else self.states[0]
            out = json.dumps(st) + "\n"
        elif sub == "logs":
            out = self.logs
        return subprocess.CompletedProcess(argv, rc, out, err)

    def subcommands(self):
        return [c[1] for c in self.calls]


HA = validate_profile({"name": "homeassistant", "move_requires_restore": True,
                       "adapters": {"tier3_docker": {"image": "ha:1", "mounts": [{"subpath": "config", "container": "/config"}],
                                                     "cap_drop": ["NET_RAW"]}}, "ports": []})


class ContainerRestoreTestTests(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        (self.root / "docker-data" / "config").mkdir(parents=True)
        (self.root / "docker-data" / "config" / "configuration.yaml").write_text("x: 1\n")
        self.clock = Clock(1000.0)
        self.meta = {"name": "homeassistant", "env": {"TZ": "UTC", "PASSWORD": "s3cret", "TOKEN": "secret://ha-token"}}

    def run_test(self, cli, **kw):
        from phonecluster.restore_container_test import run_container_restore_test

        return run_container_restore_test("homeassistant", HA, self.root, self.meta, engine=_FakeEngine(), runner=cli,
                                          sleep=self.clock.advance, monotonic=self.clock, settle_sec=20, **kw)

    def test_passes_when_it_keeps_running_offline_and_always_cleans_up(self):
        cli = FakeContainerCli([{"Status": "running"}])
        res = self.run_test(cli)
        self.assertEqual(res["result"], "passed", res)
        self.assertIn("kept running for 20s", res["detail"])
        create = next(c for c in cli.calls if c[1] == "create")
        self.assertEqual(create[create.index("--network") + 1], "none")
        self.assertIn("/config", create)  # anonymous volume, not a bind mount of a Master folder
        self.assertFalse(any(":" in a and a.startswith(str(self.root)) for a in create))
        self.assertIn("NET_RAW", create)
        cp = next(c for c in cli.calls if c[1] == "cp")
        self.assertEqual(cp[2:], ["-a", f"{self.root}/docker-data/config/.", f"{create[create.index('--name') + 1]}:/config"])
        self.assertEqual(cli.calls[-1][1:4], ["rm", "-f", "-v"])
        # env: from the backup through a 0600 file, never on the command line; secret:// left out
        self.assertEqual(cli.env_file_text, "PASSWORD=s3cret\nTZ=UTC\n")
        self.assertEqual(cli.env_file_mode, 0o600)
        self.assertFalse(any("s3cret" in a for c in cli.calls for a in c))
        self.assertEqual(self.clock(), 1020.0)  # waited the settle time on the injected clock only

    def test_exit_or_unhealthy_fails_with_logs(self):
        cli = FakeContainerCli([{"Status": "running"}, {"Status": "exited", "ExitCode": 1}], logs="boot\nERROR: database is locked\n")
        res = self.run_test(cli)
        self.assertEqual(res["result"], "failed")
        self.assertIn("stopped (exit code 1)", res["detail"])
        self.assertIn("database is locked", res["detail"])
        self.assertEqual(cli.calls[-1][1], "rm")
        res = self.run_test(FakeContainerCli([{"Status": "running", "Health": {"Status": "unhealthy"}}]))
        self.assertIn("reported unhealthy", res["detail"])

    def test_healthy_passes_without_waiting(self):
        res = self.run_test(FakeContainerCli([{"Status": "running", "Health": {"Status": "healthy"}}]))
        self.assertEqual(res["result"], "passed")
        self.assertEqual(self.clock(), 1000.0)

    def test_skips_instead_of_failing_when_it_cannot_judge(self):
        from phonecluster.restore_container_test import run_container_restore_test

        with mock.patch("phonecluster.container_engine.resolve_container_engine", return_value=None):
            res = run_container_restore_test("web", WEB, self.root, {}, runner=FakeContainerCli([{}]))
        self.assertEqual((res["result"], res["detail"]),
                         ("skipped", "the Master has no Docker or Podman, so the container test was skipped"))
        no_adapter = validate_profile({"name": "tool", "adapters": {"tier1_termux": {"start_cmd": "true"}}, "ports": []})
        res = run_container_restore_test("tool", no_adapter, self.root, {}, engine=_FakeEngine(), runner=FakeContainerCli([{}]))
        self.assertIn("no container version", res["detail"])
        res = self.run_test(FakeContainerCli([{}], image_present=False, pull_rc=1, pull_err="no matching manifest for linux/amd64"))
        self.assertEqual((res["result"], res["detail"]), ("skipped", "image ha:1 is not built for the Master's CPU"))
        cli = FakeContainerCli([{}], image_present=False)
        res = self.run_test(cli, pull=False)
        self.assertEqual(res["result"], "skipped")
        self.assertNotIn("pull", cli.subcommands())

    def test_start_failure_is_reported_and_cleaned_up(self):
        cli = FakeContainerCli([{}], start_rc=125, start_err="OCI runtime create failed: permission denied")
        res = self.run_test(cli)
        self.assertEqual(res["result"], "failed")
        self.assertIn("did not start", res["detail"])
        self.assertEqual(cli.subcommands()[-1], "rm")


class ContainerTestInVerifyTests(ClusterFixture):
    def setUp(self) -> None:
        super().setUp()
        PROFILES["homeassistant"] = HA
        self.addCleanup(PROFILES.pop, "homeassistant", None)
        self.ctrl.config.backups["apps"] = {"homeassistant": {"container_test": True}}
        self.place("homeassistant", "w1", {"docker-data/config/configuration.yaml": b"x: 1\n"})
        self.backups.run_backup("homeassistant")
        self.seen: list = []

    def fake(self, result):
        def fn(app, profile, root, meta, *, settle_sec, pull):
            self.seen.append((app, (root / "docker-data/config/configuration.yaml").read_bytes(), meta["name"], settle_sec))
            return result
        return fn

    def test_failed_container_test_fails_the_check_and_alerts(self):
        self.backups.container_test_fn = self.fake({"result": "failed", "detail": "the restored copy stopped (exit code 1)"})
        res = self.backups.run_verify("homeassistant")
        self.assertFalse(res["ok"])
        self.assertIn("Container test: the restored copy stopped", res["error"])
        self.assertEqual(self.seen, [("homeassistant", b"x: 1\n", "homeassistant", 20)])
        self.assertIn("backup:homeassistant:verify", self.alerts.keys())
        row = self.backups.status()["apps"][0]
        self.assertEqual(row["last_container_test"]["result"], "failed")

    def test_passed_or_skipped_container_test_is_recorded(self):
        self.backups.container_test_fn = self.fake({"result": "passed", "detail": "kept running for 20s"})
        res = self.backups.run_verify("homeassistant")
        self.assertTrue(res["ok"], res)
        self.assertIn("container test: kept running for 20s", res["checks"])
        self.backups.container_test_fn = self.fake({"result": "skipped", "detail": "the Master has no Docker or Podman"})
        res = self.backups.run_verify("homeassistant")
        self.assertTrue(res["ok"])
        self.assertEqual(self.backups.status()["apps"][0]["last_container_test"]["result"], "skipped")

    def test_off_by_default(self):
        self.ctrl.config.backups["apps"] = {}
        self.backups.container_test_fn = self.fake({"result": "failed", "detail": "x"})
        self.assertTrue(self.backups.run_verify("homeassistant")["ok"])
        self.assertEqual(self.seen, [])


class DashboardActionTests(ClusterFixture):
    """The dashboard's Back up now / Check / Restore buttons."""

    TOKEN = "local-test-token-0123456789"

    def setUp(self) -> None:
        super().setUp()
        import urllib.request

        from phonecluster.dashboard import DashboardHTTPServer

        self.ctrl.app_backups = self.backups
        self.ctrl.failover = self.fo
        self.srv = DashboardHTTPServer(("127.0.0.1", 0), self.ctrl, config_path=self.cfg_path,
                                       enable_usb_watchdog=False, enable_transport_prober=False,
                                       enable_ingress=False, enable_alerts=False)
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def req(self, path: str, body: dict | None = None) -> tuple[int, dict]:
        import urllib.error
        import urllib.request

        data = json.dumps(body).encode() if body is not None else None
        headers = {"Authorization": f"Bearer {self.TOKEN}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        r = urllib.request.Request(f"http://127.0.0.1:{self.srv.server_address[1]}{path}", data=data,
                                   headers=headers, method="POST" if data is not None else "GET")
        try:
            with self.opener.open(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read() or b"{}")

    def finish_jobs(self) -> None:
        for t in [t for t in threading.enumerate() if t.name.startswith("dash-")]:
            t.join(10)

    def test_backup_and_check_buttons(self):
        self.place("db", "w1", {"docker-data/app.db": _sqlite_bytes()})
        code, out = self.req("/api/backup/run", {"app": "db"})
        self.assertEqual((code, out["kind"]), (202, "backup"))
        self.finish_jobs()
        code, out = self.req("/api/backup/verify", {"app": "db"})
        self.assertEqual(code, 202)
        self.finish_jobs()
        code, rel = self.req("/api/reliability")
        self.assertEqual(code, 200)
        row = rel["backups"]["apps"][0]
        self.assertEqual((row["app"], row["health"]), ("db", "ok"))
        self.assertEqual(rel["jobs"][0]["state"], "done")
        self.assertFalse(rel["can_restore"])

        code, out = self.req("/api/backup/run", {"app": "../etc"})
        self.assertEqual(code, 400)

    def test_failed_backup_is_reported_on_the_card(self):
        self.place("db", "w1", {"docker-data/x": b"1"})
        self.cluster.online["w1"] = False
        self.req("/api/backup/run", {"app": "db"})
        self.finish_jobs()
        job = self.req("/api/reliability")[1]["jobs"][0]
        self.assertEqual(job["state"], "failed")
        self.assertIn("could not create the backup", job["error"])

    def test_restore_needs_login_and_the_typed_name(self):
        self.place("db", "w1", {"docker-data/app.db": _sqlite_bytes()})
        self.backups.run_backup("db")
        self.backups.run_verify("db")
        self.poll(1)
        self.cluster.online["w1"] = False
        self.poll(7)
        body = {"app": "db", "to_node": "w2", "confirm": "db"}
        code, out = self.req("/api/failover/restore", body)
        self.assertEqual(code, 403)  # dashboard login is off
        self.assertIn("pc dashboard-login on", out["error"])

        self.ctrl.config.dashboard_require_auth = True
        for field in ("expected_source", "expected_generation", "expected_snapshot"):
            code, out = self.req("/api/failover/restore", {**body, field: "previous"})
            self.assertEqual(code, 409, out)
            self.assertIn("offer changed", out["error"])
            self.assertFalse(self.cluster.restored)
        code, out = self.req("/api/failover/restore", {**body, "confirm": "nope"})
        self.assertEqual(code, 400)
        self.assertIn("Type the app name (db) to confirm", out["error"])
        code, out = self.req("/api/failover/restore", {**body, "to_node": "w3"})
        self.assertEqual(code, 409)  # cordoned phone: refused before anything starts
        self.assertIn("cordoned", out["error"])
        self.assertEqual(self.record("db")["node_id"], "w1")

        code, out = self.req("/api/failover/restore", body)
        self.assertEqual(code, 202, out)
        self.finish_jobs()
        self.assertEqual(self.record("db")["node_id"], "w2")
        rel = self.req("/api/reliability")[1]
        self.assertEqual(rel["jobs"][0]["state"], "done")
        self.assertTrue(rel["can_restore"])
        self.assertEqual(rel["failover"]["pending"], [])

    def test_restore_refused_while_the_phone_is_online(self):
        self.ctrl.config.dashboard_require_auth = True
        self.place("web", "w1")
        code, out = self.req("/api/failover/restore", {"app": "web", "confirm": "web"})
        self.assertEqual(code, 409)
        self.assertIn("w1 is online", out["error"])


# ---------------------------------------------------------------------------
# End to end: two real workers over pinned TLS
# ---------------------------------------------------------------------------

class PinnedTlsEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        from phonecluster.supervisor import ManagedService
        from phonecluster.worker import WorkerState, create_worker_server
        from phonecluster.workertls import build_server_context, ensure_worker_identity

        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.workers: dict[str, WorkerState] = {}
        nodes = [NodeConfig(id="master", host="127.0.0.1", role="master")]
        for nid in ("wa", "wb"):
            home = self.root / nid
            state_dir = home / ".phonecluster"
            ident = ensure_worker_identity(state_dir / "tls", common_name=f"phonecluster-{nid}")
            if ident is None:
                self.skipTest("openssl is needed for the pinned-TLS test")
            tok = f"token_{nid}_0123456789abcdef"
            st = WorkerState(node_id=nid, role="worker", auth_token=tok, safety=SafetyConfig(), workdir=home,
                             health_provider=lambda _n=nid: {"node_id": _n, "ready_for_jobs": True, "mem_available_mb": 4096},
                             supervisor_dir=state_dir, load_persisted_supervisor=False,
                             tls_fingerprint=ident.fingerprint, require_worker_tls=True, repo_root=home / "repo",
                             home_dir=home)
            st.supervisor.docker_data_root = (home / "docker-data").resolve()
            srv, _g, stop = create_worker_server("127.0.0.1", 0, st, tls_context=build_server_context(ident.cert_path, ident.key_path))
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

            def _close(s=srv, e=stop):
                e.set()
                s.shutdown()
                s.server_close()

            self.addCleanup(_close)
            self.workers[nid] = st
            nodes.append(NodeConfig(id=nid, host="127.0.0.1", worker_port=srv.server_address[1], tier=3,
                                    auth_token=tok, tls_fingerprint=ident.fingerprint))
        # "db" runs on wa with > 1 MiB of data (the old 1 MiB reply cap broke such backups).
        data_dir = self.workers["wa"].supervisor.docker_data_root / "db"
        data_dir.mkdir(parents=True)
        self.big = os.urandom(1536 * 1024)  # incompressible, so the reply really exceeds the old cap
        (data_dir / "blob.bin").write_bytes(self.big)
        svc = ManagedService(name="db", adapter="tier3_docker", manifest={"name": "db"}, status="running",
                             persistent_dir="db", autostart=True, desired_state="running")
        with self.workers["wa"].supervisor._lock:
            self.workers["wa"].supervisor._services["db"] = svc
        cfg_path = self.root / "cfg" / "cluster.json"
        cfg_path.parent.mkdir()
        cfg = ClusterConfig(cluster_name="e2e", auth_token="master_tok_0123456789abcdef", nodes=nodes,
                            auto_update=AutoUpdateConfig(master_backup_dir=str(self.root / "bk"),
                                                         extra_backup_roots=[str(self.root)], min_free_disk_mb=1))
        save_config(cfg, cfg_path)
        self.ctrl = MasterController(load_config(cfg_path))
        self.ctrl.alerts = FakeAlerts()
        self.cfg_path = cfg_path
        self.ctrl.apps._record_app_state("db", node_id="wa", adapter="tier3_docker", tier=3, env_overrides={},
                                         expose=False, ports=[], config_path=cfg_path)

    def test_backup_verify_and_restore_app_over_pinned_tls(self):
        mgr = AppBackupManager(self.ctrl, config_path=self.cfg_path, run_async=False)
        with mock.patch.object(self.ctrl.apps.catalog, "get_profile", return_value=DB):
            res = mgr.run_backup("db")
            self.assertTrue(res["ok"], res)
            ver = mgr.run_verify("db")
        self.assertTrue(ver["ok"], ver)
        arc = mgr.latest_archive("db", verified_only=True)
        wb = self.ctrl.config.get_node("wb")
        out = mgr.restore_to_node("db", wb, arc)
        self.assertEqual(out["files_restored"], 1)
        restored = self.workers["wb"].supervisor.docker_data_root / "db" / "blob.bin"
        self.assertEqual(restored.read_bytes(), self.big)
        self.assertFalse((self.workers["wb"].supervisor.state_dir / "services.json").exists()
                         and "db" in (self.workers["wb"].supervisor.state_dir / "services.json").read_text())

        # Refuses to write over an app that is already registered on that phone.
        wa = self.ctrl.config.get_node("wa")
        with self.assertRaisesRegex(RuntimeError, "already registered"):
            mgr.restore_to_node("db", wa, arc)

        # A tampered archive never reaches the worker.
        Path(arc["path"]).write_bytes(b"junk")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            mgr.restore_to_node("db", wb, arc)


if __name__ == "__main__":
    unittest.main()
