"""Phones that share an SSH host key: recognised, changed with a real sshd, and never locked out half way."""

from __future__ import annotations

import base64
import contextlib
import getpass
import hashlib
import hmac
import io
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterator
from unittest import mock

from phonecluster import attention, cli, doctor, ssh_helper, ssh_host_keys as shk, workertls
from phonecluster.config import AdbNodeConfig, ClusterConfig, NodeConfig, SafetyConfig, load_config, save_config
from phonecluster.master import MasterController
from phonecluster.worker import WorkerState
from tests.free_ports import free_port
from tests.test_ops_hardening import ADMIN_TOKEN, WORKER_TOKEN, _ok_health, _serve_live_worker
from tests.waiting import wait_until

SSHD = shutil.which("sshd") or shutil.which("sshd", path="/usr/sbin:/usr/local/sbin")


def make_key(folder: Path, kind: str = "ed25519") -> str:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"ssh_host_{kind}_key"
    subprocess.run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-C", "root@phone", "-f", str(path)], check=True)
    return shk.clean_key(path.with_name(path.name + ".pub").read_text())


def fake_key(text: str, kind: str = "ssh-ed25519") -> str:
    name = kind.encode()
    return f"{kind} " + base64.b64encode(len(name).to_bytes(4, "big") + name + hashlib.sha256(text.encode()).digest()).decode()


class TestKeyLists(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_only_real_key_lines_are_accepted(self) -> None:
        good = fake_key("a")
        self.assertEqual(shk.clean_key(good + " root@phone\n"), good)
        for bad in ("", None, 5, "ssh-ed25519 AAAA", good.replace("ssh-ed25519", "ssh-rsa"), "* " + good,
                    "@cert-authority " + good, good + "\nhost " + good, good + "=x"):
            self.assertNotIn("\n", shk.clean_key(bad))
            if bad != good + "\nhost " + good:
                self.assertEqual(shk.clean_key(bad), "", bad)
        self.assertEqual(shk.clean_keys([good, good, "junk"]), [good])
        self.assertEqual(shk.clean_keys("junk"), [])

    def test_known_keys_are_kept_per_phone_and_used_only_where_known(self) -> None:
        path = self.root / "with space%h" / "ssh_known_hosts"
        path.parent.mkdir()
        self.assertEqual(shk.ssh_options("a", path), [])
        self.assertTrue(shk.set_known(path, "a", [fake_key("1"), fake_key("2")]))
        self.assertTrue(shk.set_known(path, "b", [fake_key("3")]))
        self.assertFalse(shk.set_known(path, "b", [fake_key("3")]))
        self.assertEqual(shk.read_known(path), {"a.phonecluster": sorted([fake_key("1"), fake_key("2")]),
                                                "b.phonecluster": [fake_key("3")]})
        self.assertIn(f'UserKnownHostsFile="{self.root}/with space%%h/ssh_known_hosts"', shk.ssh_options("a", path))
        self.assertIn("StrictHostKeyChecking=yes", shk.ssh_options("a", path))
        shk.set_known(path, "a", [])
        self.assertEqual(shk.ssh_options("a", path), [])
        self.assertEqual(len(shk.ssh_options("b", path)), 8)
        shared = self.root / "other"
        shared.write_text("keep")
        link = self.root / "link" / "ssh_known_hosts"
        link.parent.mkdir()
        link.symlink_to(shared)
        with self.assertRaises((OSError, ValueError)):
            shk.set_known(link, "a", [fake_key("1")])
        self.assertEqual(shared.read_text(), "keep")

    def test_the_owners_known_hosts_file_changes_only_for_this_phone(self) -> None:
        old, new, other = fake_key("old"), fake_key("new"), fake_key("other")
        salt = b"0123456789abcdefghij"
        hashed = "|1|%s|%s" % (base64.b64encode(salt).decode(), base64.b64encode(
            hmac.new(salt, b"[192.0.2.5]:8022", hashlib.sha1).digest()).decode())
        file = self.root / "known_hosts"
        file.write_text(f"# mine\n[192.0.2.5]:8022,[laptop]:8022 {old}\n{hashed} {old}\n[192.0.2.6]:8022 {old} the clone\n"
                        f"192.0.2.5 {other}\n[192.0.2.5]:8022 {other}\n@revoked * {other}\n")
        node = NodeConfig(id="a", host="192.0.2.5", role="worker", ssh_port=8022)
        self.assertEqual(shk.replace_in_user_file(node, {old}, [new], file), str(file))
        self.assertEqual(file.read_text(), f"# mine\n[laptop]:8022 {old}\n[192.0.2.6]:8022 {old} the clone\n192.0.2.5 {other}\n"
                                           f"[192.0.2.5]:8022 {other}\n@revoked * {other}\n[192.0.2.5]:8022 {new}\n")
        self.assertEqual(shk.replace_in_user_file(node, {old}, [new], file), "")
        self.assertEqual(shk.replace_in_user_file(node, {old}, [new], self.root / "missing"), "")


def facts(*keys: str, **more: Any) -> dict[str, Any]:
    return {"host_facts": {"ssh_host_keys": [shk.fingerprint(fake_key(k)) for k in keys], **more}}


class TestSharedKeysAreReported(unittest.TestCase):
    def test_groups(self) -> None:
        nodes = [
            {"id": "a", "host": "192.0.2.1", "adb": "", "health": facts("same", "x")},
            {"id": "b", "host": "192.0.2.2", "adb": "", "health": facts("same", "x")},
            {"id": "c", "host": "192.0.2.3", "adb": "", "health": facts("own")},
            {"id": "c2", "host": "192.0.2.3", "adb": "", "health": facts("own")},  # two workers on one computer
            {"id": "u1", "host": "127.0.0.1", "adb": "S1", "health": facts("usb")},  # two phones on USB cables
            {"id": "u2", "host": "127.0.0.1", "adb": "S2", "health": facts("usb")},
            {"id": "old", "host": "192.0.2.9", "adb": "", "health": {"host_facts": {}}},
            {"id": "off", "host": "192.0.2.10", "adb": "", "health": None},
            {"id": "odd", "host": "192.0.2.11", "adb": "", "health": {"host_facts": {"ssh_host_keys": [None, {}]}}},
            {"id": "half", "host": "192.0.2.12", "adb": "", "health": facts("half", ssh_host_keys_unfinished=True)},
        ]
        self.assertEqual(shk.key_problems(nodes), ([["a", "b"], ["u1", "u2"]], ["half"]))

    def _snap(self, node_id: str, host: str, health: dict[str, Any]) -> Any:
        return SimpleNamespace(node=NodeConfig(id=node_id, host=host, role="worker"), online=True, health=health)

    def test_doctor_names_the_phones_and_one_command(self) -> None:
        self.assertIsNone(doctor._ssh_host_key_check([self._snap("a", "192.0.2.1", facts("1")),
                                                      self._snap("b", "192.0.2.2", facts("2"))]))
        check = doctor._ssh_host_key_check([self._snap("a", "192.0.2.1", facts("1")),
                                            self._snap("b", "192.0.2.2", facts("1"))])
        assert check is not None
        self.assertEqual(check.status, "warn")
        self.assertIn("a = b", check.detail)
        self.assertIn("pose as the others", check.detail)
        self.assertIn("`pc ssh --new-host-keys`", check.fix_hint)
        check = doctor._ssh_host_key_check([self._snap("a", "192.0.2.1", facts("1", ssh_host_keys_unfinished=True))])
        assert check is not None
        self.assertIn("not finished", check.detail)

    def test_needs_attention_lists_them(self) -> None:
        cfg = ClusterConfig(cluster_name="t", auth_token=ADMIN_TOKEN, nodes=[
            NodeConfig(id="node0", host="192.0.2.1", role="master"),
            NodeConfig(id="u1", host="127.0.0.1", role="worker",
                       adb=AdbNodeConfig(serial="S1", remote_worker_port=8765, remote_ssh_port=8022, mesh_base_port=30000)),
            NodeConfig(id="u2", host="127.0.0.1", role="worker",
                       adb=AdbNodeConfig(serial="S2", remote_worker_port=8765, remote_ssh_port=8022, mesh_base_port=30100))])
        nodes = [{"id": n, "host": "127.0.0.1", "online": True, "health": facts("same")} for n in ("u1", "u2")]
        items = {i["id"]: i for i in attention.gather(MasterController(cfg), login_required=True, nodes=nodes,
                                                      radios_view=dict, remote_view=lambda _cfg: {})}
        self.assertEqual(items["ssh-keys:u1"]["title"], "u1 and u2 have the same SSH key")
        self.assertEqual(items["ssh-keys:u1"]["command"], "pc ssh --new-host-keys")
        nodes[1]["online"] = False
        self.assertNotIn("ssh-keys:u1", [i["id"] for i in attention.gather(
            MasterController(cfg), login_required=True, nodes=nodes, radios_view=dict, remote_view=lambda _cfg: {})])


class Stop(BaseException):
    """The phone goes off here."""


@unittest.skipUnless(SSHD and shutil.which("ssh-keyscan") and shutil.which("ssh") and os.getuid() != 0,
                     "needs sshd and the ssh client, as a normal user")
class TestNewKeysWithRealSshd(unittest.TestCase):
    """The worker runs in this process; its key folder and SSH server are real, on another port."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root / "home"
        (self.home / ".ssh").mkdir(parents=True, mode=0o700)
        self.keys = self.root / "phone" / "ssh"
        self.old = make_key(self.keys), make_key(self.keys, "ecdsa")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.home / ".ssh" / "id")], check=True)
        shutil.copy(self.home / ".ssh" / "id.pub", self.root / "authorized")
        self.port = free_port()
        self.sshd: subprocess.Popen | None = None
        self.addCleanup(self.stop_sshd)
        self.start_sshd()
        for patch in (mock.patch.object(shk, "key_folder", lambda: self.keys), mock.patch.dict(os.environ, {"HOME": str(self.home)})):
            patch.start()
            self.addCleanup(patch.stop)
        real_pids = shk._server_pids

        def only_ours() -> list[int]:
            assert self.sshd is not None
            self.assertIn(self.sshd.pid, real_pids())
            return [self.sshd.pid]

        patch = mock.patch.object(shk, "_server_pids", only_ours)
        patch.start()
        self.addCleanup(patch.stop)

    def start_sshd(self) -> None:
        self.stop_sshd()
        config = self.root / "sshd_config"
        config.write_text(
            f"Port {self.port}\nListenAddress 127.0.0.1\nHostKey {self.keys}/ssh_host_ed25519_key\n"
            f"HostKey {self.keys}/ssh_host_ecdsa_key\nPidFile none\nAuthorizedKeysFile {self.root}/authorized\n"
            "StrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n")
        assert SSHD is not None
        self.sshd = subprocess.Popen([SSHD, "-D", "-f", str(config), "-E", str(self.root / "sshd.log")],
                                     stderr=subprocess.DEVNULL)

        def listens() -> bool:
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", self.port), timeout=5).close()
                return True
            return False

        wait_until(listens, "sshd")

    def stop_sshd(self) -> None:
        if self.sshd is not None:
            self.sshd.terminate()
            self.sshd.wait(60)
            self.sshd = None

    @contextlib.contextmanager
    def cluster(self) -> Iterator[MasterController]:
        identity = workertls.ensure_worker_identity(self.root / "tls", common_name="phonecluster-a")
        assert identity is not None
        state = WorkerState(node_id="a", role="worker", auth_token=WORKER_TOKEN, safety=SafetyConfig(), health_provider=_ok_health,
                            tls_fingerprint=identity.fingerprint, require_worker_tls=True, tls_dir=self.root / "tls")
        context = workertls.build_server_context(identity.cert_path, identity.key_path)
        with _serve_live_worker(state, tls_context=context, tls_dir=self.root / "tls") as (_srv, port):
            self.config = self.root / "cluster.json"
            self.config.unlink(missing_ok=True)
            save_config(ClusterConfig(cluster_name="t", auth_token=ADMIN_TOKEN, nodes=[
                NodeConfig(id="node0", host="192.0.2.1", role="master"),
                NodeConfig(id="a", host="127.0.0.1", role="worker", worker_port=port, auth_token=WORKER_TOKEN,
                           ssh_user=getpass.getuser(), ssh_port=self.port, tls_fingerprint=identity.fingerprint)]), self.config)
            yield MasterController(load_config(self.config))

    def ssh_works(self, ctrl: MasterController) -> bool:
        argv = ssh_helper.build_ssh_command(ctrl, "a", remote_cmd="true")
        self.assertIn("StrictHostKeyChecking=yes", argv)
        argv[1:1] = ["-F", "none", "-i", str(self.home / ".ssh" / "id"), "-o", "BatchMode=yes"]
        res = subprocess.run(argv, capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stderr)
        return True

    def known(self) -> list[str]:
        return shk.read_known(self.root / shk.KNOWN_HOSTS_NAME)["a.phonecluster"]

    def test_the_key_comes_from_the_worker_and_not_from_the_network(self) -> None:
        with self.cluster() as ctrl:
            self.assertEqual(shk.learn(ctrl, ctrl.config.nodes), {"a": True})
            self.assertEqual(self.known(), sorted(self.old))
            self.ssh_works(ctrl)
            # Somebody else answers on that address now: ssh refuses, and nothing new is learned.
            self.stop_sshd()
            real, self.keys = self.keys, self.root / "impostor"
            make_key(self.keys), make_key(self.keys, "ecdsa")
            self.start_sshd()
            self.keys = real
            self.assertEqual(shk.learn(ctrl, ctrl.config.nodes), {"a": False})
            self.assertEqual(self.known(), sorted(self.old))
            with self.assertRaises(AssertionError) as caught:
                self.ssh_works(ctrl)
            self.assertIn("Host key verification failed", str(caught.exception))
            with self.assertRaisesRegex(shk.HostKeyError, "another SSH server"):
                shk.renew(ctrl, ctrl.config.get_node("a"), lambda _t: None)
            # A worker with another certificate is not asked at all.
            ctrl.config.get_node("a").tls_fingerprint = "ab" * 32
            self.assertEqual(shk.learn(ctrl, ctrl.config.nodes), {"a": False})

    def test_new_keys_with_one_command(self) -> None:
        user_file = self.home / ".ssh" / "known_hosts"
        user_file.write_text(f"[127.0.0.1]:{self.port} {self.old[0]}\n")
        with self.cluster() as ctrl:
            pid = self.sshd.pid if self.sshd else 0
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["--config", str(self.config), "ssh", "--new-host-keys", "a"]), 0)
            self.assertIn("a: has its own SSH keys now (SHA256:", out.getvalue())
            self.assertEqual((self.sshd.pid if self.sshd else 0, self.sshd.poll() if self.sshd else 1), (pid, None))
            self.assertEqual(self.known(), shk._public_keys(self.keys))
            self.assertFalse(set(self.known()) & set(self.old))
            self.assertEqual({k.split()[0] for k in self.known()}, {k.split()[0] for k in self.old})
            self.ssh_works(ctrl)
            for name in ("ssh_host_ed25519_key", "ssh_host_ecdsa_key"):
                self.assertEqual((self.keys / name).stat().st_mode & 0o777, 0o600)
            self.assertEqual(sorted(p.name for p in self.keys.iterdir()), sorted(
                f"ssh_host_{k}_key{e}" for k in ("ed25519", "ecdsa") for e in ("", ".pub")))
            # A plain `ssh` knows it too
            res = subprocess.run(["ssh", "-F", "none", "-i", str(self.home / ".ssh" / "id"), "-o", "BatchMode=yes",
                                  "-o", f"UserKnownHostsFile={user_file}", "-o", "StrictHostKeyChecking=yes",
                                  "-p", str(self.port), "127.0.0.1", "true"], capture_output=True, text=True, timeout=120)
            self.assertEqual(res.returncode, 0, res.stderr)
            # The exported config, and the same for another computer, which does not have the list
            text = ssh_helper.render_ssh_config(ctrl)
            self.assertIn("    HostKeyAlias a.phonecluster\n", text)
            (self.root / "exported").write_text(text)
            res = subprocess.run(["ssh", "-F", str(self.root / "exported"), "-i", str(self.home / ".ssh" / "id"),
                                  "-o", "BatchMode=yes", "pc-a", "true"], capture_output=True, text=True, timeout=120)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn("HostKeyAlias", ssh_helper.render_ssh_config(ctrl, via_master="pi@192.0.2.1"))

    def test_the_phone_may_go_off_at_any_point(self) -> None:
        real_replace, real_kill, real_rmdir = os.replace, os.kill, Path.rmdir
        for step in range(7):
            with self.subTest(step=step), self.cluster() as ctrl:
                before = set(shk._public_keys(self.keys))
                done = []

                def replace(src: Any, dst: Any, **kw: Any) -> None:
                    if Path(dst).parent == self.keys:
                        if len(done) == step:
                            raise Stop
                        done.append(dst)
                    real_replace(src, dst, **kw)

                def kill(pid: int, sig: int) -> None:
                    if sig == signal.SIGHUP and step == 4:
                        raise Stop
                    real_kill(pid, sig)

                def rmdir(path: Path) -> None:
                    if path.name == shk._NEXT_DIR and step == 5:
                        raise Stop
                    real_rmdir(path)

                def ask(controller: Any, node: Any, action: str, **_kw: Any) -> tuple[int, dict[str, Any]]:
                    if action == "activate" and step == 6:  # the Master stops after the phone finished
                        shk.handle(action, self.port)
                        raise Stop
                    return shk.handle(action, self.port)

                with mock.patch.object(shk, "ask_phone", ask), mock.patch("os.replace", replace), \
                        mock.patch("os.kill", kill), mock.patch.object(Path, "rmdir", rmdir), self.assertRaises(Stop):
                    shk.renew(ctrl, ctrl.config.get_node("a"), lambda _t: None)
                self.ssh_works(ctrl)  # still running
                self.assertEqual(bool(shk.ssh_key_facts().get("ssh_host_keys_unfinished")), step < 6)
                self.start_sshd()
                self.ssh_works(ctrl)  # after the restart, with whatever keys are there now
                shk.learn(ctrl, ctrl.config.nodes)
                self.ssh_works(ctrl)
                if step < 6:
                    shk.renew(ctrl, ctrl.config.get_node("a"), lambda _t: None)
                self.assertEqual(shk.ssh_key_facts().get("ssh_host_keys_unfinished"), None)
                self.assertEqual(self.known(), shk._public_keys(self.keys))
                self.assertFalse(set(self.known()) & before)
                self.ssh_works(ctrl)

    def test_a_worker_without_root_uses_an_ssh_session_but_trusts_only_the_worker(self) -> None:
        with self.cluster() as ctrl:
            shk.learn(ctrl, ctrl.config.nodes)
            commands = []
            real_access = os.access
            no_root = mock.patch.object(shk.os, "access", lambda p, mode, **kw: p != self.keys and real_access(p, mode, **kw))

            def run(argv: list[str]) -> Any:
                commands.append(argv)
                self.assertIn("StrictHostKeyChecking=yes", argv)
                self.assertEqual(argv[:2], ["ssh", "-t"])
                shk.handle("prepare" if " prepare " in argv[-1] else "activate", self.port)
                return SimpleNamespace(returncode=0)

            with no_root:
                shk.renew(ctrl, ctrl.config.get_node("a"), lambda _t: None, run=run)
            self.assertEqual(len(commands), 2)
            self.assertIn("sudo python3 -B -m phonecluster.ssh_host_keys prepare --port", commands[0][-1])
            self.assertEqual(self.known(), shk._public_keys(self.keys))
            self.assertFalse(set(self.known()) & set(self.old))
            self.ssh_works(ctrl)
            with no_root, self.assertRaisesRegex(shk.HostKeyError, "did not work"):
                shk.renew(ctrl, ctrl.config.get_node("a"), lambda _t: None, run=lambda _a: SimpleNamespace(returncode=1))

    def test_a_worker_of_an_older_version_and_one_that_is_off(self) -> None:
        with self.cluster() as ctrl:
            shk.learn(ctrl, ctrl.config.nodes)
            with mock.patch.object(shk, "WORKER_PATH", "/ssh/unknown"):
                self.assertEqual(shk.learn(ctrl, ctrl.config.nodes), {"a": False})
                with self.assertRaisesRegex(shk.HostKeyError, "pc sync --node-id a"):
                    shk.renew(ctrl, ctrl.config.get_node("a"), lambda _t: None)
        self.assertEqual(shk.learn(ctrl, ctrl.config.nodes), {"a": False})
        with self.assertRaisesRegex(shk.HostKeyError, "does not answer"):
            shk.renew(ctrl, ctrl.config.get_node("a"), lambda _t: None)
        self.assertEqual(self.known(), sorted(self.old))

    def test_the_worker_refuses_odd_requests(self) -> None:
        for action, port in (("show", 0), ("show", True), ("show", "22"), ("delete", 22), (None, 22), ([], 22)):
            self.assertEqual(shk.handle(action, port)[0], 400)
        status, body = shk.handle("activate", self.port)
        self.assertEqual((status, body["ok"]), (500, False))
        self.assertNotIn("PRIVATE", str(shk.handle("prepare", self.port)) + str(shk.handle("show", self.port)))


if __name__ == "__main__":
    unittest.main()
