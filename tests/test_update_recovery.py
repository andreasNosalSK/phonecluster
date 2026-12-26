"""Automatic updates: renamed release tags, interrupted updates and phones that answer nonsense."""

from __future__ import annotations

import functools
import http.client
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster.autoupdate import AutoUpdateEngine, run_hardened_git, verify_git_tag_signature
from phonecluster.config import ClusterConfig


class PowerCut(BaseException):
    """The Master stops here: nothing after this line runs."""


def _run(cmd: list[str], env: dict[str, str]) -> str:
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if proc.returncode != 0:
        raise AssertionError(f"{cmd} failed ({proc.returncode}): {proc.stderr}{proc.stdout}")
    return proc.stdout.strip()


@functools.lru_cache(maxsize=None)
def _ssh_signing_works() -> bool:
    if not shutil.which("ssh-keygen"):
        return False
    out = subprocess.run(["git", "version"], capture_output=True, text=True).stdout.split()
    return tuple(int(p) for p in out[2].split(".")[:2]) >= (2, 34)


class UpdateFixture(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="pc-upd-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        home = self.root / "home"
        home.mkdir(mode=0o700)
        self.env = dict(os.environ, HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"), GIT_CONFIG_NOSYSTEM="1")
        (home / ".gitconfig").write_text("[user]\n\tname = T\n\temail = t@example.invalid\n", encoding="utf-8")
        installed = mock.patch("phonecluster.autoupdate.PACKAGE_VERSION", "1.0.0")
        installed.start()
        self.addCleanup(installed.stop)

        self.author = self.root / "author"
        self.origin = self.root / "origin.git"
        _run(["git", "init", "-q", "--bare", str(self.origin)], self.env)
        _run(["git", "init", "-q", "-b", "main", str(self.author)], self.env)
        self.git(self.author, "remote", "add", "origin", str(self.origin))
        self.commits: dict[str, str] = {}
        self.release("v1.0.0")
        self.master = self.root / "master"
        _run(["git", "clone", "-q", str(self.origin), str(self.master)], self.env)
        self.git(self.master, "checkout", "-q", "--detach", "v1.0.0")

        cfg = ClusterConfig.from_dict({
            "cluster_name": "test", "auth_token": "tok_secret_1234567890",
            "nodes": [{"id": n, "host": "127.0.0.1", "role": "worker", "auth_token": f"token_{n}_0123456789"}
                      for n in ("phone1", "phone2")],
            "auto_update": {"enabled": True, "maintenance_window": "", "require_signed_tags": False, "run_checks_before_sync": False},
        })
        cfg.auto_update.health_timeout_sec = 0  # one look at the phone is enough: nothing here starts slowly
        self.phones = {"phone1": self.commits["v1.0.0"], "phone2": self.commits["v1.0.0"]}
        self.hook = lambda node, path, payload: None
        self.controller = SimpleNamespace(config=cfg, config_lock=threading.RLock())

    def git(self, repo: Path, *args: str) -> str:
        return _run(["git", "-C", str(repo), *args], self.env)

    def release(self, tag: str) -> None:
        (self.author / "phonecluster").mkdir(exist_ok=True)
        (self.author / "phonecluster" / "__init__.py").write_text(f'__version__ = "{tag[1:]}"\n', encoding="utf-8")
        (self.author / "phonecluster" / f"new_in_{tag.replace('.', '_')}.py").write_text("", encoding="utf-8")
        self.git(self.author, "add", "-A")
        self.git(self.author, "commit", "-q", "-m", tag)
        self.git(self.author, "tag", "-a", "-m", tag, tag)
        self.git(self.author, "push", "-q", "origin", "main", "--tags")
        self.commits[tag] = self.git(self.author, "rev-parse", "HEAD")

    def engine(self) -> AutoUpdateEngine:
        """A new engine, as after a restart of the Master."""
        engine = AutoUpdateEngine(
            self.controller, config_path=self.root / "cluster.json", repo_root=self.master,
            state_dir=self.root / "state", home_dir=self.root / "home", allow_local_remote=True,
            worker_call_fn=self._phone)
        engine.vault.create_pre_update_snapshot = lambda **_kw: {"snapshot_id": "snap"}
        engine.vault.restore_snapshot = lambda *_a, **_kw: {"ok": True}
        return engine

    def _phone(self, node, method, path, payload, timeout):
        answer = self.hook(node, path, payload)
        if answer is not None:
            return answer
        if path == "/update/apply":
            self.phones[node.id] = payload["commit_sha"]
            return 200, {"applied": True}
        if path == "/update/reload":
            return 200, {"reloaded": True}
        if path == "/health":
            return 200, {"active_jobs": 0, "code_sha": self.phones[node.id]}
        return 200, {"services": []}

    def head(self) -> str:
        return self.git(self.master, "rev-parse", "HEAD")

    def code_on_disk(self) -> str:
        return (self.master / "phonecluster" / "__init__.py").read_text(encoding="utf-8")


class RenamedTagTests(UpdateFixture):
    @unittest.skipUnless(_ssh_signing_works(), "needs git >= 2.34 and ssh-keygen")
    def test_an_old_signed_release_published_under_a_newer_name_is_refused(self) -> None:
        key = self.root / "key"
        _run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], self.env)
        signers = self.root / "allowed_signers"
        signers.write_text("m@example.invalid " + (self.root / "key.pub").read_text(encoding="utf-8"), encoding="utf-8")
        signers.chmod(0o600)
        self.git(self.author, "-c", "gpg.format=ssh", "-c", f"user.signingkey={key}",
                 "tag", "-s", "-m", "old release", "v1.1.0", self.commits["v1.0.0"])
        # No key needed for this: the server only gives the genuine old tag object a second name.
        self.git(self.author, "update-ref", "refs/tags/v9.9.9", "refs/tags/v1.1.0")
        self.git(self.author, "push", "-q", "origin", "--tags")
        run_hardened_git(self.master, ["fetch", "--tags", "origin"], allow_local_remote=True)

        def verify(tag: str):
            return verify_git_tag_signature(self.master, tag, allowed_signers_file=str(signers), allow_local_remote=True)

        self.assertTrue(verify("v1.1.0")[0], verify("v1.1.0"))
        ok, commit, detail = verify("v9.9.9")
        self.assertFalse(ok, detail)
        self.assertEqual(commit, "")
        self.assertIn("v1.1.0", detail)


class InterruptedUpdateTests(UpdateFixture):
    def _cut_power_at(self, wanted_path: str) -> None:
        def cut(node, path, payload):
            if path == wanted_path:
                raise PowerCut
        self.hook = cut
        with self.assertRaises(PowerCut):
            self.engine().run(trigger="timer")
        self.hook = lambda node, path, payload: None

    def _half_written(self) -> None:
        """What git leaves behind when it dies while it writes files: new files, old index, its lock."""
        (self.master / "phonecluster" / "__init__.py").write_text("", encoding="utf-8")
        (self.master / "phonecluster" / "new_in_v1_1_0.py").write_text("half", encoding="utf-8")
        (self.master / ".git" / "index.lock").write_text("", encoding="utf-8")

    def test_a_failed_retry_after_a_power_cut_goes_back_to_the_version_before_both(self) -> None:
        self.release("v1.1.0")
        self._cut_power_at("/update/apply")

        def broken(node, path, payload):
            if path == "/health" and self.phones[node.id] == self.commits["v1.1.0"]:
                return 500, {"error": "does not start"}
        self.hook = broken
        with mock.patch("phonecluster.autoupdate.PACKAGE_VERSION", "1.1.0"):  # the Master restarted on the new code
            res = self.engine().run(trigger="timer")
        self.assertEqual(res["status"], "rolled_back", res)
        self.assertEqual(self.head(), self.commits["v1.0.0"])
        self.assertIn("1.0.0", self.code_on_disk())
        self.assertEqual(self.phones["phone1"], self.commits["v1.0.0"])

    def test_the_next_run_finishes_an_update_that_a_power_cut_stopped(self) -> None:
        self.release("v1.1.0")
        self._cut_power_at("/update/reload")
        with mock.patch("phonecluster.autoupdate.PACKAGE_VERSION", "1.1.0"):
            res = self.engine().run(trigger="timer")
        self.assertEqual(res["status"], "updated", res)
        self.assertEqual(set(self.phones.values()), {self.commits["v1.1.0"]})
        self.assertNotIn("in_progress", self.engine().load_state())

    def test_a_checkout_cut_halfway_does_not_stop_later_updates(self) -> None:
        self.release("v1.1.0")
        engine = self.engine()

        def half_checkout(sha: str) -> None:
            self._half_written()
            raise PowerCut

        (self.master / "notes.txt").write_text("mine", encoding="utf-8")
        with mock.patch.object(engine, "_checkout_master_commit", side_effect=half_checkout), self.assertRaises(PowerCut):
            engine.run(trigger="timer")
        res = self.engine().run(trigger="timer")
        self.assertEqual(res["status"], "updated", res)
        self.assertEqual(self.head(), self.commits["v1.1.0"])
        self.assertIn("1.1.0", self.code_on_disk())
        self.assertEqual(self.git(self.master, "status", "--porcelain"), "?? notes.txt")


    def test_git_stopped_by_its_time_limit_is_undone_at_once(self) -> None:
        self.release("v1.1.0")
        engine = self.engine()
        real, calls = engine._checkout_master_commit, []

        def checkout(sha: str) -> None:
            calls.append(sha)
            if len(calls) == 1:
                self._half_written()
                raise subprocess.TimeoutExpired("git", 30)
            real(sha)

        with mock.patch.object(engine, "_checkout_master_commit", side_effect=checkout):
            res = engine.run(trigger="timer")
        self.assertEqual(res["status"], "rolled_back", res)
        self.assertIn("1.0.0", self.code_on_disk())
        self.assertEqual(self.git(self.master, "status", "--porcelain"), "")

    def test_the_owners_own_change_survives_a_refused_update(self) -> None:
        self.release("v1.1.0")
        (self.master / "phonecluster" / "__init__.py").write_text("# mine\n", encoding="utf-8")
        res = self.engine().run(trigger="timer")
        self.assertEqual(res["status"], "rolled_back", res)
        self.assertEqual(self.code_on_disk(), "# mine\n")

    def test_a_master_that_cannot_go_back_says_so_and_is_repaired_by_the_next_run(self) -> None:
        self.release("v1.1.0")
        self.hook = lambda node, path, payload: (500, {"error": "no"}) if path == "/update/apply" else None
        engine = self.engine()
        with mock.patch.object(engine, "_return_master_to", side_effect=RuntimeError("disk is read-only")):
            res = engine.run(trigger="timer")
        self.assertEqual((res["ok"], res["status"]), (False, "rollback_failed"), res)
        self.assertIn("disk is read-only", res["message"])
        self.assertEqual(self.engine().load_state()["in_progress"]["from_sha"], self.commits["v1.0.0"])

    def test_rollback_after_an_interrupted_update_goes_to_the_version_before_it(self) -> None:
        self.release("v1.1.0")
        self._cut_power_at("/update/apply")
        res = self.engine().rollback()
        self.assertEqual((res["ok"], res["to_ref"]), (True, "v1.0.0"), res)
        self.assertEqual(self.head(), self.commits["v1.0.0"])
        self.assertNotIn("in_progress", self.engine().load_state())


class NonsenseAnswerTests(UpdateFixture):
    def test_half_an_answer_while_the_phone_restarts_is_asked_again(self) -> None:
        self.release("v1.1.0")
        engine = self.engine()
        engine._worker_call_fn = None
        seen = []

        def open_(req, timeout):
            path = req.selector if hasattr(req, "selector") else req.full_url
            seen.append(path)
            raise http.client.IncompleteRead(b"{")

        engine._strict_opener = SimpleNamespace(open=open_)
        node = self.controller.config.nodes[0]
        with mock.patch("phonecluster.autoupdate.worker_request", return_value=SimpleNamespace(selector="/health")):
            code, answer = engine._strict_worker_call(node, "GET", "/health")
        self.assertEqual(seen, ["/health"])
        self.assertEqual(code, 599)
        self.assertIn("phone1", answer["error"])

    def test_an_unexpected_error_during_the_rollout_puts_the_old_version_back(self) -> None:
        self.release("v1.1.0")

        def nonsense(node, path, payload):
            if path == "/health" and self.phones[node.id] == self.commits["v1.1.0"]:
                return 200, {"code_sha": self.phones[node.id]}
            if path == "/services" and self.phones[node.id] == self.commits["v1.1.0"]:
                return 200, {"services": 7}
            if path == "/services":
                return 200, {"services": [{"name": "app", "status": "running"}]}
        self.hook = nonsense
        res = self.engine().run(trigger="timer")
        self.assertEqual(res["status"], "rolled_back", res)
        self.assertEqual(self.head(), self.commits["v1.0.0"])

    def test_an_update_that_cannot_be_sent_puts_the_old_version_back(self) -> None:
        self.release("v1.1.0")
        engine, failed = self.engine(), []

        def send(node, **kwargs):
            if not failed:
                failed.append(node.id)
                raise ValueError("Too many code files")
            return True, "healthy"

        with mock.patch.object(engine, "_push_manifest_and_verify", side_effect=send), \
                self.assertLogs("phonecluster.autoupdate", "ERROR"):
            res = engine.run(trigger="timer")
        self.assertEqual(res["status"], "rolled_back", res)
        self.assertIn("Too many code files", res["message"])
        self.assertEqual(self.head(), self.commits["v1.0.0"])

    def test_one_phone_with_nonsense_in_its_health_does_not_block_updates(self) -> None:
        self.release("v1.1.0")

        def nonsense(node, path, payload):
            if node.id == "phone2" and path == "/health":
                return 200, {"active_jobs": "many", "code_sha": self.phones[node.id]}
        self.hook = nonsense
        res = self.engine().run(trigger="timer")
        self.assertEqual(res["status"], "updated", res)


class NewerThanTheLastReleaseTests(UpdateFixture):
    def test_a_master_updated_by_hand_is_not_moved_back_to_an_older_release(self) -> None:
        self.engine().run(trigger="timer")  # writes down that v1.0.0 is installed
        self.release("v1.1.0")
        self.release("v1.2.0")
        self.git(self.author, "push", "-q", "origin", ":refs/tags/v1.2.0")  # main is ahead of the last release
        self.git(self.master, "fetch", "-q", "origin")
        self.git(self.master, "checkout", "-q", "--detach", self.commits["v1.2.0"])  # pc update --ref main
        with mock.patch("phonecluster.autoupdate.PACKAGE_VERSION", "1.2.0"):
            res = self.engine().run(trigger="timer")
        self.assertEqual(res["status"], "up_to_date", res)
        self.assertEqual(self.head(), self.commits["v1.2.0"])


if __name__ == "__main__":
    unittest.main()
