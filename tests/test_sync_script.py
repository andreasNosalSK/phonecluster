"""scripts/03_sync_cluster.sh: one SSH connection and one compressed archive per phone, several phones at once."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from phonecluster import cli
from phonecluster.config import create_default_config, load_config, save_config
from phonecluster.ssh_host_keys import set_known

REPO = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("bash") and shutil.which("tar") and shutil.which("gzip"), "needs bash, tar and gzip")
class TestSyncConnections(unittest.TestCase):
    def _sync(self, root: Path, fail_at: str = "", tmp_name: str = "tmp") -> tuple[int, list[dict]]:
        """Sync two phones through a fake ssh that opens and closes the shared socket like the real one."""
        cfg = root / "cluster.json"
        save_config(create_default_config(master_host="192.0.2.10", worker_hosts=["192.0.2.11", "192.0.2.12"]), cfg)
        (root / "bin").mkdir()
        (root / tmp_name).mkdir()
        ssh = root / "bin" / "ssh"
        ssh.write_text(
            f"#!{sys.executable}\n"
            "import json, os, pathlib, socket, sys\n"
            "root = pathlib.Path(os.environ['PC_TEST_ROOT'])\n"
            "argv = sys.argv[1:]\n"
            "path = pathlib.Path(next(a for a in argv if a.startswith('ControlPath='))[len('ControlPath='):])\n"
            "data = sys.stdin.buffer.read()\n"
            "is_new = not path.exists()\n"
            "if '-O' in argv:\n"
            "    path.unlink()\n"
            "elif is_new and str(path) != 'none':\n"
            "    s = socket.socket(socket.AF_UNIX); s.bind(str(path)); s.close()\n"
            "if data[:2] == b'\\x1f\\x8b':\n"
            "    (root / 'archive').write_bytes(data)\n"
            "with open(root / 'calls', 'a') as fh:\n"
            "    fh.write(json.dumps({'argv': argv, 'path': str(path), 'new': is_new}) + '\\n')\n"
            "sys.exit(1 if os.environ['PC_TEST_FAIL'] and os.environ['PC_TEST_FAIL'] in argv[-1] else 0)\n",
            encoding="utf-8",
        )
        ssh.chmod(0o700)
        env = {**os.environ, "PATH": f"{root / 'bin'}{os.pathsep}{os.environ['PATH']}", "TMPDIR": str(root / tmp_name),
               "PC_TEST_ROOT": str(root), "PC_TEST_FAIL": fail_at}
        res = subprocess.run(["bash", str(REPO / "scripts" / "03_sync_cluster.sh"), "--config", str(cfg),
                              "--skip-node", "node0"], env=env, capture_output=True, text=True, timeout=180)
        calls = [json.loads(line) for line in (root / "calls").read_text().splitlines()]
        self.assertEqual(list((root / tmp_name).iterdir()), [], "temporary files or sockets were left behind")
        return res.returncode, calls

    def test_each_phone_gets_one_connection_that_is_closed_again(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "Ab" * 21 + "A"
            set_known(Path(tmp) / "ssh_known_hosts", "node1", [key])
            code, calls = self._sync(Path(tmp))
            self.assertEqual(code, 0)
            for call in calls:  # only the phone whose key is known is held to it
                known = any(a.endswith("192.0.2.11") for a in call["argv"])
                for option in ("HostKeyAlias=node1.phonecluster", f'UserKnownHostsFile="{tmp}/ssh_known_hosts"',
                               "StrictHostKeyChecking=yes"):
                    if "-O" not in call["argv"]:
                        self.assertEqual(option in call["argv"], known, call)
            for host in ("192.0.2.11", "192.0.2.12"):
                mine = [c for c in calls if any(a.endswith(host) for a in c["argv"])]
                self.assertEqual([c["new"] for c in mine], [True, False, False, False])
                self.assertEqual(len({c["path"] for c in mine}), 1)
            self.assertEqual(sum("-O" in c["argv"] for c in calls), 2)
            self.assertEqual(len({c["path"] for c in calls}), 2)
            with tarfile.open(fileobj=io.BytesIO((Path(tmp) / "archive").read_bytes()), mode="r:gz") as tf:
                self.assertIn("phonecluster/worker.py", tf.getnames())

    def test_a_failed_sync_also_closes_the_connection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, calls = self._sync(Path(tmp), fail_at="tar -xf")
            self.assertNotEqual(code, 0)
            self.assertIn("-O", calls[-1]["argv"])

    def test_a_long_temporary_directory_uses_separate_connections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, calls = self._sync(Path(tmp), tmp_name="t" * 90)
            self.assertEqual(code, 0)
            self.assertEqual([c["path"] for c in calls], ["none"] * 8)


# Each phone reports its own certificate and refuses, fails or hangs as PC_TEST_PHONES says.
FAKE_SSH = """
import fcntl, hashlib, json, os, pathlib, socket, sys, time
root = pathlib.Path(os.environ["PC_TEST_ROOT"])
argv = sys.argv[1:]
path = pathlib.Path(next(a for a in argv if a.startswith("ControlPath="))[len("ControlPath="):])
closing = "-O" in argv
host = "" if closing else argv[argv.index("--") + 1]
batch = "BatchMode=yes" in argv
with open(root / "calls", "a") as fh:
    fcntl.flock(fh, fcntl.LOCK_EX)
    fh.write(json.dumps({"host": host, "path": str(path), "batch": batch, "limit": "ConnectTimeout=10" in argv and "ServerAliveInterval=15" in argv, "command": argv[-1]}) + chr(10))
if closing:
    path.unlink()
    sys.exit(0)
does = json.loads(os.environ["PC_TEST_PHONES"]).get(host, "")
if does == "password" and batch:
    sys.exit(255)
if not path.exists():
    s = socket.socket(socket.AF_UNIX); s.bind(str(path)); s.close()
sys.stdin.buffer.read()
if does == "full":
    sys.exit("No space left on " + host)
if does.startswith("floods ") and does[7:] in argv[-1]:  # stops by itself, so that the test ends either way
    sent = 0
    try:
        while sent < 40_000_000:
            sent += os.write(1, b"a" * 65536)
    except OSError:
        pass
    (root / "sent").write_text(str(sent))
    sys.exit(1)
if does == "controls the terminal":
    for fd in (1, 2) if argv[-1].startswith("bash -s") else ():
        os.write(fd, b"before\\x1b]52;c;ZXZpbA==\\x07 after\\xc2\\x9b2J" + bytes([10]))
if does == "hang":
    while path.exists():
        time.sleep(0.02)
    sys.exit(255)
if "workertls ensure" in argv[-1]:
    print(json.dumps({"available": True, "fingerprint": hashlib.sha256(host.encode()).hexdigest()}))
if argv[-1].startswith("bash -s"):
    print("restarted " + host)
"""


@unittest.skipUnless(shutil.which("bash") and shutil.which("tar") and shutil.which("gzip"), "needs bash, tar and gzip")
class TestSeveralPhonesAtOnce(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg = self.root / "cluster.json"
        (self.root / "bin").mkdir()
        (self.root / "t").mkdir()
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(f"#!{sys.executable}\n{FAKE_SSH}", encoding="utf-8")
        ssh.chmod(0o700)

    def _start(self, count: int, phones: dict[str, str]) -> subprocess.Popen:
        self.hosts = [f"192.0.2.{20 + i}" for i in range(count)]
        self.cfg.unlink(missing_ok=True)
        save_config(create_default_config(master_host="192.0.2.10", worker_hosts=self.hosts), self.cfg)
        env = {**os.environ, "PATH": f"{self.root / 'bin'}{os.pathsep}{os.environ['PATH']}", "TMPDIR": str(self.root / "t"),
               "PC_TEST_ROOT": str(self.root), "PC_TEST_PHONES": json.dumps(phones)}
        return subprocess.Popen(["bash", str(REPO / "scripts" / "03_sync_cluster.sh"), "--config", str(self.cfg),
                                 "--skip-node", "node0"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def _sync(self, count: int, phones: dict[str, str] | None = None) -> tuple[int, list[str], str]:
        proc = self._start(count, phones or {})
        out, err = proc.communicate(timeout=180)
        self.assertEqual(list((self.root / "t").iterdir()), [], "temporary files or sockets were left behind")
        return proc.returncode, [ln for ln in out.splitlines() if ln.startswith(("===", "restarted"))], err

    def _calls(self) -> list[dict]:
        return [json.loads(line) for line in (self.root / "calls").read_text().splitlines()]

    def _report(self, *numbers: int) -> list[str]:
        return [line for i in numbers for line in (f"=== Syncing 'node{i}' (worker) -> 192.0.2.{19 + i}:8022 ===",
                                                   f"restarted 192.0.2.{19 + i}")]

    @unittest.skipUnless(subprocess.run(["find", ".", "-maxdepth", "0", "-newermt", "Wed 2020-01-01 10:00:00 UTC"],
                                        capture_output=True).returncode == 0, "needs GNU find")
    def test_a_dashboard_service_with_older_code_is_mentioned(self) -> None:
        systemctl = self.root / "bin" / "systemctl"
        for since, told in (("Wed 2020-01-01 10:00:00 UTC", True), ("Thu 2099-01-01 10:00:00 UTC", False)):
            with self.subTest(since):
                systemctl.write_text(f"#!/bin/sh\n[ \"$1\" = show ] && echo '{since}'\nexit 0\n", encoding="utf-8")
                systemctl.chmod(0o700)
                proc = self._start(1, {})
                out, _err = proc.communicate(timeout=180)
                self.assertEqual(proc.returncode, 0)
                self.assertEqual("sudo systemctl restart phonecluster-dashboard" in out, told, out)

    def test_output_is_in_order_and_every_certificate_is_pinned(self) -> None:
        code, lines, err = self._sync(6)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(lines, self._report(1, 2, 3, 4, 5, 6))
        self.assertEqual([n.tls_fingerprint for n in load_config(self.cfg).nodes if n.role == "worker"],
                         [hashlib.sha256(h.encode()).hexdigest() for h in self.hosts])

    def test_new_code_is_compiled_before_the_old_worker_is_stopped(self) -> None:
        self._sync(1)
        commands = [c["command"] for c in self._calls() if c["host"]]
        compiled = next(i for i, c in enumerate(commands) if "import phonecluster.cli, phonecluster.worker" in c)
        restarted = next(i for i, c in enumerate(commands) if c.startswith("bash -s"))
        self.assertLess(compiled, restarted)

    def test_a_phone_that_needs_a_password_is_done_where_ssh_can_ask(self) -> None:
        code, lines, _ = self._sync(3, {"192.0.2.21": "password"})
        self.assertEqual(code, 0)
        self.assertEqual(lines, self._report(1, 2, 3))
        calls = self._calls()
        self.assertEqual([c["batch"] for c in calls if c["host"] == "192.0.2.21"], [True] + [False] * 4)
        # Also here: a phone that is off must not hold up the sync for the two minutes TCP would try.
        self.assertTrue(all(c["limit"] for c in calls if c["host"]))
        # A socket belongs to one phone: sharing it would send one phone's config to another.
        for path in {c["path"] for c in calls}:
            self.assertEqual(len({c["host"] for c in calls if c["path"] == path and c["host"]}), 1)

    def test_after_a_failure_no_further_phone_is_started(self) -> None:
        code, lines, err = self._sync(7, {"192.0.2.20": "full", "192.0.2.22": "full"})
        self.assertEqual(code, 1)
        self.assertIn("No space left on 192.0.2.20", err)
        self.assertIn("sync failed for: node1 node3 (", err.splitlines()[-1])  # not buried under the later phones
        self.assertEqual(lines, self._report(1)[:1] + self._report(2) + self._report(3)[:1] + self._report(4))
        self.assertEqual({c["host"] for c in self._calls()} - {""}, set(self.hosts[:4]))

    def test_a_phone_that_never_stops_sending_cannot_fill_the_master(self) -> None:
        for command in ("config_transfer", "workertls ensure", "bash -s"):
            for count in (1, 2):  # alone, and side by side with another phone
                if (count, command) == (1, "bash -s"):
                    continue  # goes to the terminal, nothing is kept
                with self.subTest(command, phones=count):
                    self._sync(count, {"192.0.2.20": "floods " + command})
                    self.assertLess(int((self.root / "sent").read_text()), 20_000_000)

    def test_a_phone_cannot_control_the_terminal(self) -> None:
        for count in (1, 2):
            with self.subTest(phones=count):
                proc = self._start(count, {"192.0.2.20": "controls the terminal"})
                out, err = proc.communicate(timeout=180)
                for text in (out, err):
                    self.assertIn("before", text)
                    self.assertIn("after", text)
                    self.assertNotIn("\x1b", text)
                    self.assertNotIn("\x9b", text)

    def test_progress_is_shown_while_the_sync_still_runs(self) -> None:
        proc = self._start(1, {"192.0.2.20": "hang"})
        try:
            self.assertIn("Syncing 'node1'", proc.stdout.readline())  # the phone hangs until its socket goes
            self.assertIsNone(proc.poll())
        finally:
            end = time.monotonic() + 30
            while not (socks := list((self.root / "t").glob("pcs.*/[0-9]"))) and time.monotonic() < end:
                time.sleep(0.02)
            for sock in socks:
                sock.unlink()
            proc.communicate(timeout=180)

    def test_an_interrupted_sync_closes_every_connection(self) -> None:
        proc = self._start(3, dict.fromkeys(("192.0.2.20", "192.0.2.21", "192.0.2.22"), "hang"))
        end = time.monotonic() + 30
        while len(list((self.root / "t").glob("pcs.*/[0-9]"))) < 3 and time.monotonic() < end:
            time.sleep(0.02)
        proc.send_signal(signal.SIGTERM)
        proc.communicate(timeout=180)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(sum(not c["host"] for c in self._calls()), 3)
        self.assertEqual(list((self.root / "t").iterdir()), [])


# Runs the commands for real, in the phone's own HOME; "tar" there is the shim below.
LOCAL_SSH = """
import os, subprocess, sys
root = os.environ["PC_TEST_ROOT"]
if "-O" in sys.argv:
    sys.exit(0)
if sys.argv[-1].startswith("bash -s"):  # starts the worker: not needed here
    sys.stdin.buffer.read()
    sys.exit(0)
env = {**os.environ, "HOME": root + "/phone", "PATH": root + "/phone-bin:" + os.environ["PATH"]}
sys.exit(subprocess.run(["bash", "-c", sys.argv[-1]], env=env, cwd=root + "/phone").returncode)
"""


@unittest.skipUnless(shutil.which("bash") and shutil.which("tar") and shutil.which("gzip"), "needs bash, tar and gzip")
class TestPhoneWithAFullDisk(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ("bin", "phone-bin", "t", "phone/phonecluster/phonecluster"):
            (self.root / name).mkdir(parents=True)
        self._program("bin/ssh", LOCAL_SSH)
        self.code = self.root / "phone" / "phonecluster"
        (self.code / "phonecluster" / "worker.py").write_text("# the version that runs now\n", encoding="utf-8")
        (self.code / "phonecluster" / "mine.txt").write_text("keep", encoding="utf-8")

    def _program(self, name: str, source: str) -> None:
        path = self.root / name
        path.write_text(f"#!{sys.executable}\n{source}", encoding="utf-8")
        path.chmod(0o700)

    def _sync(self) -> subprocess.CompletedProcess:
        cfg = self.root / "cluster.json"
        cfg.unlink(missing_ok=True)
        save_config(create_default_config(master_host="192.0.2.10", worker_hosts=["192.0.2.11"]), cfg)
        env = {**os.environ, "PATH": f"{self.root / 'bin'}{os.pathsep}{os.environ['PATH']}",
               "TMPDIR": str(self.root / "t"), "PC_TEST_ROOT": str(self.root)}
        return subprocess.run(["bash", str(REPO / "scripts" / "03_sync_cluster.sh"), "--config", str(cfg),
                               "--skip-node", "node0"], env=env, capture_output=True, text=True, timeout=180)

    def test_the_running_version_stays_whole_when_the_new_one_does_not_fit(self) -> None:
        real_tar = shutil.which("tar")
        self._program("phone-bin/tar", f"""
import pathlib, subprocess, sys
if "-C" not in sys.argv:
    sys.exit(subprocess.run([{real_tar!r}, *sys.argv[1:]]).returncode)
subprocess.run([{real_tar!r}, *sys.argv[1:]], check=True)
(pathlib.Path(sys.argv[sys.argv.index("-C") + 1]) / "phonecluster" / "worker.py").write_text("")
sys.exit("tar: phonecluster/worker.py: Cannot write: No space left on device")
""")
        res = self._sync()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("No space left on device", res.stderr)
        self.assertEqual((self.code / "phonecluster" / "worker.py").read_text(encoding="utf-8"),
                         "# the version that runs now\n")
        self.assertEqual(list(self.code.glob(".phonecluster-sync*")), [], "the phone's disk is still full")

    def test_new_code_arrives_and_other_files_stay(self) -> None:
        res = self._sync()
        self.assertEqual(res.returncode, 0, res.stderr)
        for name in ("phonecluster/worker.py", "phonecluster_cli.py", "scripts/02_termux_node_setup.sh"):
            self.assertEqual((self.code / name).read_bytes(), (REPO / name).read_bytes(), name)
            self.assertEqual((self.code / name).stat().st_mode & 0o111, (REPO / name).stat().st_mode & 0o111, name)
        self.assertEqual((self.code / "phonecluster" / "mine.txt").read_text(encoding="utf-8"), "keep")
        self.assertEqual(list(self.code.glob(".phonecluster-sync*")), [])

    def test_only_files_that_differ_are_written_again(self) -> None:
        self.assertEqual(self._sync().returncode, 0)
        worker, cli_file, script = (self.code / n for n in ("phonecluster/worker.py", "phonecluster_cli.py", "scripts/build_deb.sh"))
        before = {p: p.stat().st_ino for p in self.code.rglob("*") if p.is_file() and p.parent.name != "config"}
        self.assertEqual(self._sync().returncode, 0)
        self.assertEqual({p: p.stat().st_ino for p in before}, before)
        data = worker.read_bytes()
        worker.write_bytes(b"#" + data[1:-1] + b"#")  # damaged, but as long as before
        cli_file.unlink()
        script.chmod(0o600)
        self.assertEqual(self._sync().returncode, 0)
        self.assertEqual(worker.read_bytes(), data)
        self.assertEqual(cli_file.read_bytes(), (REPO / "phonecluster_cli.py").read_bytes())
        self.assertTrue(script.stat().st_mode & 0o100)
        self.assertEqual({p for p in before if p.stat().st_ino != before[p]} - {cli_file}, {worker, script})
        self.assertEqual(list(self.code.glob(".phonecluster-sync*")), [])


class TestCopy(unittest.TestCase):
    def test_copy_does_not_wait_long_for_a_phone_that_is_off(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "cluster.json"
            save_config(create_default_config(master_host="192.0.2.10", worker_hosts=["192.0.2.20", "192.0.2.21"]), cfg)
            with mock.patch.object(cli.subprocess, "call", side_effect=[1, 0]) as call, \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(["--config", str(cfg), "copy", str(cfg), "~/x"]), 1)
            argvs = [c.args[0] for c in call.call_args_list]
        self.assertEqual([a[:3] for a in argvs], [["scp", "-o", "ConnectTimeout=10"]] * 2)
        self.assertTrue(argvs[1][-1].endswith("192.0.2.21:~/x"))


if __name__ == "__main__":
    unittest.main()
