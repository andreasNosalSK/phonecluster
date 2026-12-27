"""What differs on an Android phone in Termux, found with the real Termux userland (tests/e2e_termux.py)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import pty
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from phonecluster import attention, cli, discovery, doctor, pairing, supervisor, sysinfo, telemetry, worker
from phonecluster.config import ClusterConfig, NodeConfig, save_config
from phonecluster.master import NodeSnapshot

REPO = Path(__file__).resolve().parents[1]
# What the worker reports when Android hides /sys/class/power_supply and the Termux:API app is missing.
BLIND = {"os_env": "termux", "has_battery": True, "battery_pct": None, "temp_c": None}


def _command(folder: Path, name: str, body: str) -> None:
    path = folder / name
    path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    path.chmod(0o755)


class BatteryWithoutReadings(unittest.TestCase):
    def test_a_phone_that_cannot_read_its_battery_still_has_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(telemetry, "read_battery_via_termux", return_value=None) as asked, \
                mock.patch.object(telemetry, "detect_os_environment", return_value="termux"):
            self.assertTrue(telemetry.detect_has_battery(Path(tmp)))
            asked.assert_not_called()  # it takes 4 s when nobody answers, and the reading was already tried

    def test_the_owner_hears_about_it(self) -> None:
        def ids(**node) -> list[str]:
            row = {"id": "pixel", "online": True, "health": BLIND, **node}
            return [i["id"] for i in attention.collect(login_required=True, now=1.8e9, nodes=[row])]

        self.assertEqual(ids(), ["node-blind:pixel"])
        self.assertEqual(ids(health={**BLIND, "battery_pct": 55}), [])
        self.assertEqual(ids(health={**BLIND, "has_battery": False}, no_battery=True), [])
        self.assertEqual(ids(health={**BLIND, "telemetry_stale": True}), [], "the first reading is still on its way")
        self.assertEqual(ids(health={**BLIND, "os_env": "debian-13", "has_battery": False}), [])

    def test_doctor_does_not_call_an_unread_battery_safe(self) -> None:
        cfg = ClusterConfig("t", "local-test-token-0123456789", [NodeConfig(id="pixel", host="192.0.2.1")])
        with tempfile.TemporaryDirectory() as tmp:
            save_config(cfg, Path(tmp, "cluster.json"))
            with mock.patch.object(doctor.MasterController, "poll_health", return_value=[
                        NodeSnapshot(node=cfg.nodes[0], online=True, health=dict(BLIND))]), \
                    mock.patch.object(doctor.AppManager, "audit_containers", return_value={}), \
                    mock.patch.object(doctor, "_adb_enrollment_check", return_value=None), \
                    mock.patch.object(doctor, "_release_check", return_value=doctor.CheckResult("Release", "ok", "")):
                checks = {c["name"]: c for c in doctor.run_doctor(Path(tmp, "cluster.json"))["checks"]}
        self.assertEqual(checks["Battery and Temperature Readings"]["status"], "warn")
        self.assertIn("Termux:API", checks["Battery and Temperature Readings"]["fix_hint"])
        self.assertNotIn("24/7 Battery Safety", checks)


class ScriptsAfterAReboot(unittest.TestCase):
    """Termux:Boot starts the worker without the login shell, and so without Termux's library for /bin/sh."""

    def _env_after(self, *, prefix: str = "com.termux/usr", loads: bool = True, **env: str) -> str | None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp, prefix)
            (root / "lib").mkdir(parents=True)
            (root / "lib" / "libtermux-exec-ld-preload.so").touch()
            clean = {k: v for k, v in os.environ.items() if k != "LD_PRELOAD"}
            done = subprocess.CompletedProcess([], 0 if loads else 1)
            with mock.patch.dict(os.environ, {**clean, "PREFIX": str(root), **env}, clear=True), \
                    mock.patch.object(worker.subprocess, "run", return_value=done):
                worker._use_termux_exec()
                got = os.environ.get("LD_PRELOAD")
            return got and got.replace(str(root), "$PREFIX")

    def test_the_worker_loads_it_itself(self) -> None:
        self.assertEqual(self._env_after(), "$PREFIX/lib/libtermux-exec-ld-preload.so")

    def test_not_where_it_is_wrong(self) -> None:
        self.assertEqual(self._env_after(LD_PRELOAD="mine.so"), "mine.so")
        self.assertIsNone(self._env_after(loads=False), "a phone that cannot load it could start nothing any more")
        self.assertIsNone(self._env_after(prefix="usr"), "not Termux")


class SetupScript(unittest.TestCase):
    def test_after_a_join_the_master_can_connect_at_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tools = root / "bin"
            tools.mkdir()
            # Like the real one without host keys, which are missing when the installation of openssh was cut off.
            _command(tools, "sshd", f"test -e '{root}/hostkey' && echo started >> '{root}/sshd.log'")
            _command(tools, "ssh-keygen", f"[ \"$1\" = -A ] && touch '{root}/hostkey'")
            _command(tools, "pgrep", f"test -e '{root}/sshd.log'")
            for name in ("termux-wake-lock", "termux-battery-status"):
                _command(tools, name, "exit 0")
            env = {**os.environ, "HOME": str(root), "PREFIX": "/data/data/com.termux/files/usr",
                   "PATH": f"{tools}:{os.environ['PATH']}"}
            cmd = ["bash", str(REPO / "scripts/02_termux_node_setup.sh"), "--boot-only", "--node-id", "node1",
                   "--repo-dir", str(root / "phonecluster")]
            for _ in range(2):  # the second time it runs already
                res = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
                self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual((root / "sshd.log").read_text(), "started\n")


class AppPackages(unittest.TestCase):
    def _install(self, *, apt_says: str = "", installed: tuple[str, ...] = ()) -> list[list[str]]:
        calls: list[list[str]] = []

        def run(cmd: list[str], **_kw) -> subprocess.CompletedProcess:
            calls.append(cmd)
            if cmd[0] == "dpkg-query":
                there = cmd[-1] in installed
                return subprocess.CompletedProcess(cmd, 0 if there else 1, "install ok installed\n" if there else "", "")
            return subprocess.CompletedProcess(cmd, 100 if apt_says and cmd[0] == "pkg" else 0, "", apt_says)

        with mock.patch.object(supervisor.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"):
            supervisor.bootstrap_script_requires({"pkg": ["mosquitto"]}, env={}, state_dir=Path("unused"), runner=run)
        return calls

    def test_a_phone_that_went_off_while_installing_is_repaired_first(self) -> None:
        calls = [c for c in self._install() if c[0] != "dpkg-query"]
        self.assertEqual([c[0] for c in calls], ["dpkg", "pkg"], "apt refuses all work until dpkg has finished")
        self.assertEqual(calls[0][-2:], ["--configure", "-a"])
        self.assertIn("-oDpkg::Options::=--force-confold", calls[1])  # nobody can answer a question about a file

    def test_a_new_app_gets_the_openssl_it_was_built_with(self) -> None:
        # Real case: mosquitto needed libssl.so.4, and a phone that had openssl 3 kept it.
        self.assertEqual(self._install(installed=("openssl",))[-1][-2:], ["mosquitto", "openssl"])
        self.assertEqual(self._install()[-1][-1], "mosquitto")
        self.assertFalse([c for c in self._install(installed=("openssl", "mosquitto")) if c[0] != "dpkg-query"],
                         "nothing to install, so nothing may be updated either")

    def test_the_error_is_the_reason_and_not_the_warnings(self) -> None:
        with self.assertRaises(RuntimeError) as ctx:
            self._install(apt_says="\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n" * 5
                                   + "E: Unable to locate package mosquitto")
        self.assertIn("Unable to locate package", str(ctx.exception))
        self.assertNotIn("stable CLI", str(ctx.exception))

    def test_the_llama_server_comes_ready_built(self) -> None:
        # It used to install a compiler, and then start a program that only you could have built.
        profile = json.loads((REPO / "apps/llama-server.json").read_text(encoding="utf-8"))["adapters"]["tier1_termux"]
        self.assertEqual(profile["pkg"], ["llama-cpp"])
        with tempfile.TemporaryDirectory() as tmp:
            tools, own = Path(tmp, "bin"), Path(tmp, "llama.cpp/build/bin")
            tools.mkdir()
            _command(tools, "llama-server", "echo package")

            def started() -> str:
                return subprocess.run(["sh", "-c", profile["start_cmd"]], env={"HOME": tmp, "PATH": f"{tools}:/usr/bin:/bin"},
                                      capture_output=True, text=True, timeout=30).stdout.strip()

            self.assertEqual(started(), "package")
            own.mkdir(parents=True)
            _command(own, "llama-server", "echo own build")
            self.assertEqual(started(), "own build", "who has built it keeps using that")


class ReadingsAndroidDenies(unittest.TestCase):
    """Android lets no app read /proc/loadavg, /proc/uptime or /proc/stat, and Termux's Python has no os.getloadavg."""

    def test_the_load_comes_from_the_kernel_and_not_as_zero(self) -> None:
        with mock.patch.object(telemetry.os, "getloadavg", side_effect=AttributeError, create=True), \
                mock.patch.object(telemetry.Path, "read_text", side_effect=PermissionError), \
                mock.patch("ctypes.CDLL") as libc:
            def sysinfo(ref) -> int:
                ref._obj[1:4] = [int(6.5 * 65536), 4 * 65536, 2 * 65536]
                return 0

            libc.return_value.sysinfo = sysinfo
            load = telemetry.read_load_average()
        self.assertEqual(load, (6.5, 4.0, 2.0))
        with mock.patch.object(telemetry, "_parse_proc_stat", return_value=None):
            self.assertEqual(telemetry.CpuSampler().sample(load_1m=load[0], cpu_cores=8)[0], 81.2)

    def test_the_real_call_agrees_with_the_system(self) -> None:
        # The load moves between two readings, so ask until both readings around ours are the same.
        def same() -> bool:
            before, ours, after = os.getloadavg(), telemetry._kernel_load_average(), os.getloadavg()
            return before == after and ours is not None and all(abs(a - b) < 0.02 for a, b in zip(ours, before))

        self.assertTrue(any(same() for _ in range(50)))

    def test_uptime_and_processes_are_still_known(self) -> None:
        with mock.patch.object(telemetry.Path, "read_text", side_effect=PermissionError):
            self.assertGreater(telemetry.read_uptime_sec() or 0, 0)
        real = sysinfo._read_small

        def denied(path: str) -> bytes:
            if path.endswith("/proc/uptime"):
                raise PermissionError(path)
            return real(path)

        with mock.patch.object(sysinfo, "_read_small", side_effect=denied):
            self.assertTrue(sysinfo._read_process_table_proc(5, Path("/proc")), "it would start `ps` every few seconds")

    def test_files_in_a_denied_folder_count_as_missing(self) -> None:
        # Path.exists() raises PermissionError here before Python 3.14, and that ended the worker at its start.
        denied = PermissionError(13, "Permission denied")
        with mock.patch.object(telemetry.Path, "exists", side_effect=denied), \
                mock.patch.object(telemetry.Path, "is_dir", side_effect=denied), \
                mock.patch.object(telemetry.Path, "read_text", side_effect=denied), \
                mock.patch.object(telemetry.Path, "iterdir", side_effect=denied), \
                mock.patch.object(telemetry.socket, "socket", side_effect=denied):
            self.assertIsNone(telemetry._read_net_bytes())
            self.assertFalse(telemetry._read_listening_tcp_map())
            telemetry.NetSampler()
            telemetry.read_memory_info()
            self.assertIsNone(discovery._detect_ipv4_via_sys_net())
            self.assertEqual(discovery._detect_interface_broadcasts(), [])


class JoiningAFreshPhone(unittest.TestCase):
    """Installing Termux's packages took 177 s on a fast laptop; a pairing window is open for 120 s."""

    def test_a_closed_window_is_noticed_before_the_pin_is_asked(self) -> None:
        cfg = ClusterConfig("t", "local-test-token-0123456789", [NodeConfig(id="node0", host="127.0.0.1", role="master")])
        with tempfile.TemporaryDirectory() as tmp:
            manager = pairing.PairingManager(config=cfg, config_path=Path(tmp, "master.json"), enable_beacon=False)
            server = pairing.StandalonePairingServer(("127.0.0.1", 0), manager)
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            port = server.server_address[1]

            def join(fingerprint: str) -> tuple[int, str]:
                err = io.StringIO()
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()), \
                        mock.patch("builtins.input", side_effect=AssertionError("asked for the PIN")):
                    rc = cli.main(["--config", str(Path(tmp, "phone.json")), "join", f"127.0.0.1:{port}/{fingerprint}"])
                return rc, err.getvalue()

            try:
                rc, said = join("ABCD-0123")
                self.assertEqual((rc, "window on the Master is closed" in said), (3, True), said)
                right = manager.open_session(ttl_sec=60, pair_port=port)["fingerprint"]
                rc, said = join("0000-0000" if right != "0000-0000" else "1111-1111")
                self.assertEqual((rc, "does not belong" in said), (3, True), said)
                self.assertEqual(pairing.pairing_window_problem("127.0.0.1", port, right), "")
            finally:
                server.shutdown()
                server.server_close()
            rc, said = join("ABCD-0123")
            self.assertEqual((rc, "pc pair" in said), (3, True), said)

    def test_the_installer_asks_for_a_new_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            code = root / "phonecluster"
            code.mkdir()
            (code / "install.sh").write_bytes((REPO / "install.sh").read_bytes())
            # Stands in for PhoneCluster: the first pairing window has closed, the second one is open.
            (code / "phonecluster_cli.py").write_text(
                f"import sys\nopen({str(root / 'calls')!r}, 'a').write(sys.argv[2] + '\\n')\n"
                "sys.exit(0 if 'FFFF' in sys.argv[2] else 3)\n")
            pid, fd = pty.fork()  # the installer asks on the terminal, like with `curl ... | bash`
            if pid == 0:
                os.environ.update(HOME=tmp, PREFIX="", TERMUX_VERSION="", PHONECLUSTER_NO_MODIFY_PATH="1")
                os.execvp("bash", ["bash", str(code / "install.sh"), "--join", "192.0.2.1:8767/AAAA-0000"])
            said, answered = b"", False
            while True:
                try:
                    chunk = os.read(fd, 4096)
                except OSError:  # the installer has ended
                    break
                if not chunk:
                    break
                said += chunk
                if b"New join code" in said and not answered:
                    answered = True
                    os.write(fd, b"192.0.2.1:8767/FFFF-0000\n")
            os.close(fd)
            self.assertEqual(os.waitpid(pid, 0)[1], 0, said.decode(errors="replace"))
            self.assertEqual((root / "calls").read_text().split(), ["192.0.2.1:8767/AAAA-0000", "192.0.2.1:8767/FFFF-0000"])

    @unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
    def test_a_master_without_an_ssh_key_gets_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"HOME": tmp}):
            pairing.ensure_master_ssh_key_for_pairing()
            key = pairing._read_master_ssh_pubkey()
            self.assertTrue(key.startswith("ssh-ed25519 "))
            pairing.ensure_master_ssh_key_for_pairing()
            self.assertEqual(pairing._read_master_ssh_pubkey(), key, "an existing key stays")


if __name__ == "__main__":
    unittest.main()
