"""Dashboard API behind Apps > Backups & failover: snapshots, offsite copies and "check both copies"."""
from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

import test_failover_backups as fixtures
from phonecluster import dashboard
from phonecluster.backup_offsite import OffsiteManager
from phonecluster.offsite_targets import LocalDirTarget
from phonecluster.state_vault import init_vault_keyfile

OP = "a" * 32


class FakeOffsite:
    """The interface of `controller.offsite`."""

    def __init__(self) -> None:
        self.state: dict[str, Any] = {
            "configured": True, "enabled": True, "target": {"type": "s3", "label": "bucket"}, "key_saved": True,
            "policy_error": "", "last_push_at": None, "last_error": "", "running": False, "apps": {}}
        self.pushed: list[Any] = []
        self.started = True
        self.answer: dict[str, Any] = {"ok": True, "steps": ["wrote a file", "read it back"], "error": ""}
        self.gate: threading.Event | None = None

    def status(self) -> dict[str, Any]:
        return dict(self.state)

    def push_async(self, app: str | None = None) -> dict[str, Any]:
        self.pushed.append(app)
        return {"started": self.started}

    def test(self) -> dict[str, Any]:
        if self.gate is not None:
            self.gate.wait(10)
        return dict(self.answer)


class BackupScreens(fixtures.DashboardActionTests):
    # Only the server and request helpers are wanted here, not the inherited tests.
    test_backup_and_check_buttons = None
    test_failed_backup_is_reported_on_the_card = None
    test_restore_needs_login_and_the_typed_name = None
    test_restore_refused_while_the_phone_is_online = None

    def setUp(self) -> None:
        super().setUp()
        self.ctrl.config.dashboard_require_auth = True

    def raw(self, path: str, body: bytes | None = None, headers: dict[str, str] | None = None) -> int:
        req = urllib.request.Request(f"http://127.0.0.1:{self.srv.server_address[1]}{path}", data=body,
                                     headers=headers or {}, method="GET" if body is None else "POST")
        try:
            with self.opener.open(req, timeout=10) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code

    def back_up(self, content: bytes, *, verify: bool = False) -> dict[str, Any]:
        self.cluster.data["w1"]["db"] = {"docker-data/item": content}
        res = self.backups.run_backup("db")
        self.assertTrue(res["ok"], res)
        if verify:
            self.assertTrue(self.backups.run_verify("db")["ok"])
        self.clock.advance(60)
        return res

    def listed(self) -> list[dict[str, Any]]:
        code, out = self.req("/api/backup/snapshots?app=db")
        self.assertEqual(code, 200, out)
        return out["snapshots"]

    # -- access -----------------------------------------------------------

    def test_every_endpoint_needs_the_token_and_the_same_origin(self) -> None:
        self.place("db", "w1")
        self.ctrl.offsite = FakeOffsite()
        self.assertEqual(self.raw("/api/backup/snapshots?app=db"), 401)
        auth = {"Authorization": f"Bearer {self.TOKEN}", "Content-Type": "application/json"}
        for path in ("/api/backup/offsite/push", "/api/backup/offsite/test", "/api/failover/reconcile"):
            with self.subTest(path=path):
                body = b'{"app": "db"}'
                self.assertEqual(self.raw(path, body, {"Content-Type": "application/json"}), 401)
                self.assertEqual(self.raw(path, body, {**auth, "Origin": "http://evil.example"}), 403)
                with mock.patch.object(dashboard, "MAX_DASHBOARD_BODY", 8):
                    self.assertEqual(self.raw(path, body, auth), 413)
                self.assertEqual(self.raw(path, None, auth), 404)  # nothing changes through a GET
        self.assertEqual(self.ctrl.offsite.pushed, [])

    def test_changes_are_locked_until_login_is_on(self) -> None:
        self.ctrl.config.dashboard_require_auth = False
        self.ctrl.offsite = FakeOffsite()
        self.place("web", "w1")
        self.fo._journal("web", self.record("web"), "w2", OP, "deploying")
        self.cluster.calls.clear()
        for path in ("/api/backup/offsite/push", "/api/backup/offsite/test", "/api/failover/reconcile"):
            code, out = self.req(path, {"app": "web", "confirm": True, "expected_operation_id": OP})
            self.assertEqual(code, 403, path)
            self.assertIn("pc dashboard-login on", out["error"])
        self.assertEqual((self.ctrl.offsite.pushed, self.cluster.calls), ([], []))
        self.assertIn("web", self.fo_state()["pending"])

    # -- snapshots --------------------------------------------------------

    def test_snapshots_say_which_copies_a_restore_may_use(self) -> None:
        self.place("db", "w1")
        self.back_up(b"earlier", verify=True)
        with self.ctrl.apps._edit_apps_state(self.cfg_path) as records:
            records["db"]["installation_id"] = "b" * 32
        good = self.back_up(b"good", verify=True)
        self.back_up(b"bad")
        self.ctrl.config.backups["apps"] = {"db": {"expect_files": ["docker-data/other"]}}
        self.assertFalse(self.backups.run_verify("db")["ok"])
        self.ctrl.config.backups.update(apps={}, retention=5)
        self.back_up(b"new")
        self.backups.store().update_app("db", lambda e: e["archives"][1].update(offsite_synced_at=123))

        rows = self.listed()
        self.assertEqual([r["state"] for r in rows], ["unchecked", "failed", "ready", "earlier"])
        self.assertEqual([r["verified"] for r in rows], [False, False, True, False])
        self.assertEqual([r["current_installation"] for r in rows], [True, True, True, False])
        self.assertIn("Expected files are missing", rows[1]["check_error"])
        self.assertEqual((rows[2]["snapshot_id"], rows[2]["offsite_synced_at"], rows[2]["node_id"], rows[2]["encrypted"]),
                         (good["snapshot_id"], 123, "w1", False))
        self.assertGreater(rows[0]["created_at"], rows[3]["created_at"])
        text = json.dumps(self.req("/api/backup/snapshots?app=db")[1])
        for private in (str(self.root), "sha256", "fingerprint", "b" * 32):
            self.assertNotIn(private, text)

    def test_a_flag_in_the_index_is_not_enough(self) -> None:
        self.place("db", "w1")
        self.back_up(b"one", verify=True)
        for change in ({"complete": False}, {"warnings": ["skipped a file"]}):
            with self.subTest(change=change):
                self.backups.store().update_app("db", lambda e, c=change: e["archives"][0].update(c))
                self.assertEqual(self.listed()[0]["state"], "unusable")
                self.backups.store().update_app("db", lambda e: e["archives"][0].update(complete=True, warnings=[]))
        self.assertEqual(self.listed()[0]["state"], "ready")
        path = self.backups.latest_archive("db")["path"]
        with open(path, "ab") as fh:
            fh.write(b"x")
        self.assertEqual(self.listed()[0]["state"], "missing")

    def test_unknown_apps_and_unreadable_records_are_not_an_empty_list(self) -> None:
        self.place("db", "w1")
        self.assertEqual(self.listed(), [])
        self.assertEqual(self.req("/api/backup/snapshots?app=nope")[0], 404)
        for query in ("", "?app=", "?app=../etc", "?app=db&app=web"):
            self.assertEqual(self.req("/api/backup/snapshots" + query)[0], 400, query)
        self.back_up(b"one")
        for path in (self.backups.store().path, self.ctrl.apps._apps_state_path(self.cfg_path)):
            before = path.read_bytes()
            path.write_text("{broken", encoding="utf-8")
            code, out = self.req("/api/backup/snapshots?app=db")
            self.assertEqual(code, 503)
            self.assertIn("unreadable", out["error"])
            self.assertNotIn("snapshots", out)
            self.assertNotIn(str(self.root), out["error"])
            path.write_bytes(before)
        self.assertEqual(len(self.listed()), 1)

    # -- offsite ----------------------------------------------------------

    def test_without_offsite_the_screens_say_how_to_set_it_up(self) -> None:
        self.place("db", "w1")
        unset = FakeOffsite()
        unset.state = {"configured": False}
        for offsite in (None, unset):
            self.ctrl.offsite = offsite
            code, out = self.req("/api/reliability")
            self.assertEqual((code, bool((out["offsite"] or {}).get("configured"))), (200, False))
            self.assertEqual(self.req("/api/backup/snapshots?app=db")[0], 200)
            for action in ("push", "test"):
                code, out = self.req(f"/api/backup/offsite/{action}", {})
                self.assertEqual(code, 409)
                self.assertIn("pc backup offsite config", out["error"])
        self.assertEqual(unset.pushed, [])

    def test_offsite_push_for_one_app_or_all(self) -> None:
        self.place("db", "w1")
        off = self.ctrl.offsite = FakeOffsite()
        self.assertEqual(self.req("/api/backup/offsite/push", {"app": "db"}), (202, {"started": True, "app": "db"}))
        self.assertEqual(self.req("/api/backup/offsite/push", {})[0], 202)
        self.assertEqual(off.pushed, ["db", None])
        self.assertEqual(self.req("/api/backup/offsite/push", {"app": "nope"})[0], 404)
        self.assertEqual(self.req("/api/backup/offsite/push", {"app": "../x"})[0], 400)
        self.assertEqual(off.pushed, ["db", None])
        off.started = False
        code, out = self.req("/api/backup/offsite/push", {})
        self.assertEqual(code, 409)
        self.assertIn("already running", out["error"])

    def test_offsite_errors_arrive_as_the_offsite_module_wrote_them(self) -> None:
        off = self.ctrl.offsite = FakeOffsite()
        message = "Refused by bucket: key AKIA*** (redacted) has no write access"
        off.state["last_error"] = message
        off.answer = {"ok": False, "steps": ["connected"], "error": message}
        self.assertEqual(self.req("/api/reliability")[1]["offsite"]["last_error"], message)
        self.assertEqual(self.req("/api/backup/offsite/test", {}), (200, off.answer))
        with mock.patch.object(off, "status", side_effect=OSError("state unreadable")):
            code, out = self.req("/api/reliability")  # the local backups stay visible
        self.assertEqual((code, out["offsite"]["policy_error"]), (200, "state unreadable"))

    def test_offsite_test_answers_in_time_and_runs_once(self) -> None:
        off = self.ctrl.offsite = FakeOffsite()
        off.gate = threading.Event()
        self.addCleanup(off.gate.set)
        with mock.patch.object(dashboard, "OFFSITE_TEST_MAX_SEC", 0.1):
            code, out = self.req("/api/backup/offsite/test", {})
            self.assertEqual((code, out["ok"]), (200, False))
            self.assertIn("No answer within", out["error"])
            self.assertEqual(self.req("/api/backup/offsite/test", {})[0], 409)
        off.gate.set()
        deadline = time.monotonic() + 20.0
        while self.srv.offsite_test_lock.locked() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.req("/api/backup/offsite/test", {}), (200, off.answer))

    # -- check both copies ------------------------------------------------

    def incident(self) -> None:
        self.place("web", "w1")
        self.fo._journal("web", self.record("web"), "w2", OP, "deploying")
        self.cluster.calls.clear()

    def reconcile(self, **body: Any) -> tuple[int, dict]:
        return self.req("/api/failover/reconcile", {"app": "web", **body})

    def assert_untouched(self) -> None:
        self.assertEqual({call[1] for call in self.cluster.calls} - {"GET"}, set())

    def test_looking_at_an_incident_changes_nothing(self) -> None:
        self.incident()
        before = self.fo.store().path.read_bytes()
        for body in ({"confirm": False}, {}, {"confirm": False, "expected_operation_id": OP}):
            code, out = self.reconcile(**body)
            self.assertEqual(code, 200, out)
            self.assertEqual((out["cleared"], out["operation_id"], out["owner"], out["target"]), (False, OP, "w1", "w2"))
        self.assertEqual(self.fo.store().path.read_bytes(), before)
        self.assert_untouched()

    def test_confirming_needs_the_operation_that_was_shown(self) -> None:
        self.incident()
        for body in ({"confirm": True}, {"confirm": True, "expected_operation_id": ""},
                     {"confirm": True, "expected_operation_id": [OP]}, {"confirm": "yes", "expected_operation_id": OP},
                     {"confirm": 1, "expected_operation_id": OP}):
            self.assertEqual(self.reconcile(**body)[0], 400, body)
        code, out = self.reconcile(confirm=True, expected_operation_id="b" * 32)
        self.assertEqual(code, 409)
        self.assertIn("not the interrupted recovery of 'web' you looked at", out["error"])
        self.assertIn("web", self.fo_state()["pending"])
        self.assert_untouched()

    def test_a_new_incident_between_the_two_steps_is_refused(self) -> None:
        self.incident()
        shown = self.reconcile()[1]["operation_id"]
        with self.fo.store().edit() as state:
            state["pending"]["web"]["operation_id"] = "c" * 32
        self.assertEqual(self.reconcile(confirm=True, expected_operation_id=shown)[0], 409)
        self.assertEqual(self.fo_state()["pending"]["web"]["operation_id"], "c" * 32)

    def test_a_confirmed_incident_is_cleared_without_touching_a_phone(self) -> None:
        self.incident()
        code, out = self.reconcile(confirm=True, expected_operation_id=OP)
        self.assertEqual((code, out["cleared"]), (200, True), out)
        self.assertEqual(self.fo_state()["pending"], {})
        self.assertEqual(self.record("web")["node_id"], "w1")
        self.assert_untouched()
        code, out = self.reconcile(confirm=True, expected_operation_id=OP)
        self.assertEqual(code, 409)
        self.assertIn("No identifiable interrupted recovery", out["error"])

    def test_the_existing_checks_refuse_with_their_own_words(self) -> None:
        self.incident()
        self.cluster.add_service("w2", "web")
        for body in ({}, {"confirm": True, "expected_operation_id": OP}):
            code, out = self.reconcile(**body)
            self.assertEqual((code, out["error"]),
                             (409, "An instance is still registered on w2. Inspect both copies"))
        self.cluster.online["w2"] = False
        self.assertEqual(self.reconcile(confirm=True, expected_operation_id=OP)[0], 409)
        self.assertIn("web", self.fo_state()["pending"])
        self.srv.reliability_jobs["web"] = {"app": "web", "kind": "restore", "state": "running"}
        code, out = self.reconcile()
        self.assertEqual(code, 409)
        self.assertIn("Wait for it to finish", out["error"])
        self.assertEqual(self.req("/api/failover/reconcile", {"app": "../x"})[0], 400)

    def test_with_the_real_offsite_copies(self) -> None:
        """No stand-in: a backup goes from the button to a (pretend) drive and shows up as copied."""
        self.place("db", "w1")
        self.back_up(b"precious", verify=True)
        with tempfile.TemporaryDirectory(dir=self.root) as td:
            drive = Path(td) / "drive"
            offsite = self.ctrl.offsite = OffsiteManager(
                self.ctrl, config_path=self.cfg_path, now_fn=self.clock, mount_check=lambda _path, _own: "",
                target_factory=lambda pol: LocalDirTarget(Path(pol.path), own_dir=self.root, mount_check=lambda _p, _o: ""))
            self.assertEqual(self.req("/api/backup/offsite/push", {})[0], 409)  # not set up yet
            self.ctrl.config.backups["offsite"] = {"type": "local_dir", "path": str(drive)}
            code, out = self.req("/api/backup/offsite/test", {})
            self.assertEqual((code, out["ok"]), (200, False))
            self.assertIn("pc auto-update backups init-key", out["error"])  # nothing leaves without a key

            key = self.root / "keys" / "backup.key"
            init_vault_keyfile(str(key))
            self.ctrl.config.auto_update.backup_key_file = str(key)
            code, out = self.req("/api/backup/offsite/test", {})
            self.assertTrue(out["ok"], out)
            self.assertEqual({"name", "ok", "detail"}, set(out["steps"][0]))
            self.assertEqual(self.req("/api/backup/offsite/push", {"app": "db"})[0], 202)
            offsite._thread.join(10)

            row = self.listed()[0]
            self.assertEqual((row["state"], bool(row["offsite_synced_at"])), ("ready", True))
            shown = self.req("/api/reliability")[1]["offsite"]
            self.assertEqual((shown["apps"]["db"]["copies"], shown["last_error"], shown["key_saved"]), (1, "", False))
            stored, = drive.glob("pcbackup1.db.*")
            self.assertEqual(shown["settings"]["copies"], 1)  # the Master's own settings go along
            self.assertNotIn(b"precious", stored.read_bytes())
            self.assertNotIn(key.read_bytes().hex(), json.dumps(shown))


if __name__ == "__main__":
    unittest.main()
