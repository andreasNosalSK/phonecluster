"""An automatic update asks all phones at once, and reading its state starts no program."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster.autoupdate import AutoUpdateEngine
from phonecluster.config import ClusterConfig


class TestRequests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.cfg = ClusterConfig.from_dict({
            "cluster_name": "test", "auth_token": "tok_secret_1234567890",
            "nodes": [{"id": f"phone{i}", "host": "127.0.0.1", "role": "worker"} for i in range(4)],
        })
        self.engine = AutoUpdateEngine(
            SimpleNamespace(config=self.cfg, config_lock=threading.RLock()), config_path=self.root / "cluster.json",
            repo_root=self.root, state_dir=self.root / "state", home_dir=self.root, worker_call_fn=self._call)
        self.all_asked = threading.Barrier(4)

    def _call(self, node, method, path, payload, timeout):
        if path == "/health":
            self.all_asked.wait(10)  # breaks if a phone is only asked after the previous one answered
            if node.id == "phone1":
                return 599, {"error": "unreachable"}
            return 200, {"active_jobs": 0}
        return 200, {"services": [{"name": f"app-{node.id}", "status": "running"}, {"name": "off", "status": "stopped"}]}

    def test_phones_are_asked_together_and_reported_in_order(self) -> None:
        got = self.engine._probe_baselines(self.cfg.nodes)
        self.assertEqual([row[0] for row in got], [True, False, True, True])
        self.assertEqual([row[2] for row in got], [["app-phone0"], [], ["app-phone2"], ["app-phone3"]])
        self.assertEqual(got[1][3], "unreachable")

    def test_saved_state_needs_no_git(self) -> None:
        (self.root / "state").mkdir()
        path = self.root / "state" / "update_state.json"
        with mock.patch.object(self.engine, "_git_head_sha", return_value="b" * 40) as git:
            self.assertEqual(self.engine.load_state()["current_sha"], "b" * 40)
            path.write_text(json.dumps({"current_version": "v1.0.0"}), encoding="utf-8")
            self.assertEqual(self.engine.load_state()["current_sha"], "b" * 40)
            path.write_text("damaged", encoding="utf-8")
            self.assertEqual(self.engine.load_state()["current_sha"], "b" * 40)
            git.reset_mock()
            path.write_text(json.dumps({"current_sha": "a" * 40}), encoding="utf-8")
            self.assertEqual(self.engine.load_state()["current_sha"], "a" * 40)
            git.assert_not_called()


if __name__ == "__main__":
    unittest.main()
