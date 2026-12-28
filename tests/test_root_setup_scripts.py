"""Setup scripts that run as root, with fake system tools and their system folders moved to a temp folder."""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from free_ports import free_port  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]


class RootSetupScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "bin").mkdir()

    def _tool(self, name: str, text: str) -> None:
        path = self.dir / "bin" / name
        path.write_text(f"#!/bin/bash\n{text}\n")
        path.chmod(0o755)

    def _run(self, script: str, folders: dict[str, str], *args: str, texts: Optional[dict[str, str]] = None) -> subprocess.CompletedProcess:
        text = (REPO_ROOT / "scripts" / script).read_text(encoding="utf-8")
        for real, name in folders.items():
            self.assertIn(real, text)
            text = text.replace(real, str(self.dir / name))
        for old, new in (texts or {}).items():
            self.assertIn(old, text)
            text = text.replace(old, new)
        copy = self.dir / script
        copy.write_text(text, encoding="utf-8")
        env = {**os.environ, "PATH": f"{self.dir / 'bin'}:{os.environ['PATH']}", "HOME": str(self.dir), "T": str(self.dir)}
        return subprocess.run(["bash", str(copy), *args], env=env, capture_output=True, text=True, timeout=180)

    def test_the_update_service_starts_before_the_first_backup(self) -> None:
        self._tool("getent", 'echo "pi:x:1:1::$T/home:/bin/sh"')
        self._tool("systemctl", ":")
        self._tool("runuser", '[ "$1 $2 $3" = "-u pi --" ] || exit 1; shift 3; exec "$@"')
        (self.dir / "home").mkdir()
        (self.dir / "repo").mkdir()
        res = self._run("install_autoupdate_timer.sh", {"/etc/systemd/system": "units"}, "--system", "--user-account", "pi",
                        "--repo-dir", str(self.dir / "repo"), "--config", str(self.dir / "repo" / "cluster.json"))
        self.assertEqual(res.returncode, 0, res.stderr)
        unit = (self.dir / "units" / "phonecluster-autoupdate.service").read_text(encoding="utf-8")
        paths = next(line for line in unit.splitlines() if line.startswith("ReadWritePaths=")).split("=", 1)[1].split()
        self.assertIn(str(self.dir / "home" / ".phonecluster" / "backups"), [p.lstrip("-") for p in paths])
        for path in paths:  # systemd ends the service with 226/NAMESPACE for any other missing folder
            self.assertTrue(path.startswith("-") or Path(path).is_dir(), path)

    def test_debian_that_was_unpacked_only_halfway_is_unpacked_again(self) -> None:
        self._tool("id", "echo 0")
        self._tool("uname", "echo aarch64")
        self._tool("curl", 'while [ "$1" != -o ]; do shift; done; echo rootfs > "$2"; echo x >> "$T/downloads"')
        self._tool("xz", ":")  # the download itself is fine
        self._tool("tar", 'for d; do :; done; mkdir -p "$d/etc"; touch "$d/etc/group"\n'
                          'mkdir -p "$d/etc/ssh"; touch "$d/etc/ssh/ssh_host_rsa_key" "$d/etc/ssh/sshd_config"; echo same > "$d/etc/machine-id"\n'
                          'echo x >> "$T/unpacked"\n'
                          '[ -e "$T/full" ] && { echo "No space left on device" >&2; exit 2; }; mkdir -p "$d/usr"')
        chroot = self.dir / "chroot"

        def setup() -> int:
            return self._run("04_debian13_chroot_setup.sh", {"/data/local/linux": "linux"}, "--dir", str(chroot),
                             "--rootfs-url", "https://192.0.2.1/rootfs.tar.xz").returncode

        (self.dir / "full").touch()
        self.assertNotEqual(setup(), 0)
        (self.dir / "full").unlink()
        self.assertEqual(setup(), 0)
        self.assertTrue((chroot / "usr").is_dir(), "reported as installed, but only half of it is there")
        # Other phones use the same image, so nothing in it may identify this one.
        self.assertEqual([p.name for p in (chroot / "etc" / "ssh").iterdir()], ["sshd_config"])
        own_id = (chroot / "etc" / "machine-id").read_text()
        self.assertRegex(own_id, r"\A[0-9a-f]{32}\n\Z")
        self.assertEqual(setup(), 0)
        self.assertEqual((chroot / "etc" / "machine-id").read_text(), own_id)
        self.assertEqual((self.dir / "unpacked").read_text(), "x\n" * 2, "a complete Debian is not unpacked again")
        self.assertEqual((self.dir / "downloads").read_text(), "x\n", "a full disk does not cost the download")
        self.assertEqual(list((self.dir / "linux").glob("debian13-rootfs*")), [])
        self.assertEqual([p.name for p in chroot.glob(".phonecluster*")], [])

    @unittest.skipUnless(shutil.which("curl") and shutil.which("xz"), "needs curl and xz")
    def test_a_debian_download_that_stops_is_continued_and_checked(self) -> None:
        (self.dir / "root" / "etc").mkdir(parents=True)
        (self.dir / "root" / "etc" / "group").write_text("root:x:0:\n")
        (self.dir / "root" / "big").write_bytes(os.urandom(400_000))
        image = self.dir / "image.tar.xz"
        subprocess.run(["tar", "-cJf", str(image), "-C", str(self.dir / "root"), "etc", "big"], check=True)
        data = image.read_bytes()
        good = hashlib.sha256(data).hexdigest()
        state = {"sent": 0, "limit": 0, "builds": ["20260101_05:24"], "sha": good, "ranges": []}

        class Server(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                name = self.path.rsplit("/", 1)[-1]
                body = data
                if not name:
                    body = "".join(f'<a href="{b}/">{b}/</a>\n' for b in state["builds"]).encode()
                elif name == "SHA256SUMS":
                    body = f"{'0' * 64}  rootfs.squashfs\n{state['sha']}  rootfs.tar.xz\n".encode()
                start = int((self.headers.get("Range") or "bytes=0-")[6:-1])
                self.send_response(206 if start else 200)
                self.send_header("Content-Length", str(len(body) - start))
                if start:
                    self.send_header("Content-Range", f"bytes {start}-{len(body) - 1}/{len(body)}")
                self.end_headers()
                if body is data:
                    state["ranges"].append((self.path.split("/")[-2], start))
                    body = body[:start + state["limit"]] if state["limit"] else body  # then the connection drops
                    state["sent"] += len(body) - start
                self.wfile.write(body[start:])

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        for name, body in (("id", "echo 0"), ("uname", "echo aarch64"), ("sleep", ":")):
            self._tool(name, body)
        chroot = self.dir / "chroot"

        def setup() -> subprocess.CompletedProcess:
            return self._run("04_debian13_chroot_setup.sh", {"/data/local/linux": "linux"}, "--dir", str(chroot),
                             texts={"https://images.linuxcontainers.org": f"http://127.0.0.1:{server.server_port}"})

        state["limit"] = 50_000  # Wi-Fi that drops again and again: more than five attempts can make up for
        res = setup()
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("run this again", res.stderr)
        # A newer image has appeared meanwhile: the one that was begun is finished, not started over.
        state.update(limit=0, builds=["20260101_05:24", "20260102_05:24"])
        res = setup()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual({build for build, _ in state["ranges"]}, {"20260101_05:24"})
        self.assertEqual(state["sent"], len(data), "no part was sent twice")
        self.assertEqual((chroot / "big").read_bytes(), (self.dir / "root" / "big").read_bytes())
        # A damaged download is never unpacked, and not kept either.
        shutil.rmtree(chroot)
        state["sha"] = "1" * 64
        res = setup()
        self.assertEqual(res.returncode, 1)
        self.assertIn("damaged", res.stderr)
        self.assertFalse((chroot / "etc").exists())
        state["sha"] = good
        self.assertEqual(setup().returncode, 0)

    def test_debian_is_not_set_up_twice_at_the_same_time(self) -> None:
        self._tool("id", "echo 0")
        self._tool("uname", "echo aarch64")
        (self.dir / "linux").mkdir()
        other = subprocess.Popen(["sh", "-c", "read x", "04_debian13_chroot_setup.sh"], stdin=subprocess.PIPE)
        self.addCleanup(other.communicate)
        pid_file = self.dir / "linux" / "debian13-setup.pid"
        pid_file.write_text(f"{other.pid}\n")
        res = self._run("04_debian13_chroot_setup.sh", {"/data/local/linux": "linux"}, "--dir", str(self.dir / "chroot"),
                        "--rootfs-url", "https://192.0.2.1/rootfs.tar.xz")
        self.assertEqual(res.returncode, 1)
        self.assertIn("still working", res.stderr)
        self.assertEqual(pid_file.read_text(), f"{other.pid}\n")

    # Notes every start, and refuses all work after a power cut until `dpkg --configure -a` has run, like apt.
    APT = ('echo "$1" >> "$T/apt.log"; [ ! -e "$T/interrupted" ] || { echo "E: dpkg was interrupted" >&2; exit 100; }\n'
           '[ "$1" != install ] || touch "$T/installed"')

    def _apt_runs(self) -> list[str]:
        log = self.dir / "apt.log"
        runs = log.read_text().split() if log.exists() else []
        log.unlink(missing_ok=True)
        return runs

    def _fake_debian(self) -> None:
        self._tool("apt-get", self.APT)
        self._tool("dpkg", 'case "$*" in *"--configure -a") rm -f "$T/interrupted" ;; esac')
        self._tool("dpkg-query", 'shift 2; [ ! -e "$T/installed" ] || for p; do echo installed; done')
        (self.dir / "interrupted").touch()

    def test_the_pi_master_setup_continues_after_a_power_cut_and_fetches_nothing_twice(self) -> None:
        self._fake_debian()
        self._tool("systemctl", ":")
        self._tool("sleep", ":")
        self._tool("hostname", "echo 192.0.2.7")
        self._tool("getent", 'echo "root:x:0:0::$T/home:/bin/sh"')
        self._tool("id", "echo 0")
        self._tool("uname", "echo x86_64")
        port = free_port()
        listener = socket.create_server(("127.0.0.1", port))
        self.addCleanup(listener.close)
        # A configured Master whose dashboard answers.
        (self.dir / "config").mkdir()
        (self.dir / "config" / "cluster.json").write_text(
            json.dumps({"nodes": [{"id": "w1", "role": "worker"}, {"id": "boss", "role": "master"}], "dashboard_port": port}))
        # AdGuard Home: unpacked, but the power went before it was registered as a service.
        (self.dir / "opt" / "AdGuardHome").mkdir(parents=True)
        program = self.dir / "opt" / "AdGuardHome" / "AdGuardHome"
        program.write_text('#!/bin/sh\necho "$*" >> "$T/adguard.log"; touch "$T/units/AdGuardHome.service"\n')
        program.chmod(0o755)
        for name in ("local", "units"):
            (self.dir / name).mkdir()

        def setup() -> subprocess.CompletedProcess:
            return self._run("setup_pi_master.sh", {"/usr/local/bin": "local", "/etc/systemd/system": "units", "/opt": "opt"},
                             "--user", "root", "--with-adguard",
                             texts={'"${EUID}"': "0", 'dirname "${BASH_SOURCE[0]}")/..': 'dirname "${BASH_SOURCE[0]}")'})

        for wanted in (["update", "install"], []):
            res = setup()
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(self._apt_runs(), wanted)
            self.assertIn(f"Master Dashboard listening on 127.0.0.1:{port}", res.stdout)
            self.assertIn("--node-id boss ", (self.dir / "units" / "phonecluster-worker.service").read_text())
        self.assertEqual((self.dir / "adguard.log").read_text(), "-s install\n")

    def test_a_damaged_adguard_download_is_not_installed(self) -> None:
        self._tool("curl", 'while [ "$1" != -o ]; do shift; done; case "$2" in *checksums.txt) '
                           f'echo "{"0" * 64}  ./AdGuardHome_linux_amd64.tar.gz" ;; *) echo damaged ;; esac > "$2"')
        self._tool("tar", 'touch "$T/unpacked"')
        self._tool("uname", "echo x86_64")
        text = (REPO_ROOT / "scripts" / "setup_pi_master.sh").read_text(encoding="utf-8")
        part = text[text.index("# 5. Optional: Native AdGuard"):text.index("# 6. Optional:")].replace("/opt", f"{self.dir}/opt")
        res = subprocess.run(["bash", "-c", "set -euo pipefail\nWITH_ADGUARD=1 MASTER_IP=192.0.2.7\n" + part + "\ntouch \"$T/went-on\""],
                             env={**os.environ, "PATH": f"{self.dir / 'bin'}:{os.environ['PATH']}", "T": str(self.dir)},
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("The Master itself is ready", res.stderr)
        for name in ("unpacked", "went-on"):
            self.assertFalse((self.dir / name).exists(), name)
        self.assertEqual(list((self.dir / "opt").iterdir()), [])

    def test_the_android_terminal_setup_continues_after_an_interruption_and_fetches_nothing_twice(self) -> None:
        self._fake_debian()
        self._tool("sudo", 'exec "$@"')
        self._tool("systemctl", ":")
        self._tool("loginctl", ":")
        self._tool("id", 'case "$*" in -u) echo 1000 ;; *) echo droid ;; esac')
        for wanted in (["update", "install"], []):
            res = self._run("08_android16_avf_setup.sh", {}, "--repo-dir", str(self.dir / "repo"))
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(self._apt_runs(), wanted)

    def test_postmarketos_packages_are_fetched_only_when_one_is_missing(self) -> None:
        self._tool("id", 'case "$*" in "-u") echo 0 ;; "-u user") echo 1000 ;; *) echo user ;; esac')
        self._tool("apk", 'if [ "$1" = info ]; then shift 2; for p; do grep -xF "$p" "$T/have"; done; exit 0; fi\n'
                          'echo "$1" >> "$T/apk.log"; [ ! -e "$T/offline" ] || exit 1\n'
                          'shift 2; printf "%s\\n" "$@" | tee "$T/have" > "$T/world"')
        for name in ("rc-update", "rc-service", "addgroup"):
            self._tool(name, ":")
        for name in ("have", "world", "offline"):
            (self.dir / name).touch()
        folders = {"/etc/apk/world": "world", "/etc/init.d/phonecluster-worker": "worker-service"}

        def setup(*args: str) -> subprocess.CompletedProcess:
            return self._run("09_postmarketos_node_setup.sh", folders, "--user", "user", "--repo-dir", str(self.dir / "repo"),
                             "--rc-conf", str(self.dir / "rc.conf"), *args)

        res = setup("--no-docker")
        self.assertEqual(res.returncode, 1)
        self.assertIn("run this again", res.stderr)
        (self.dir / "offline").unlink()
        for args in (("--no-docker",), ("--no-docker",), (), ()):  # the third run adds Docker
            res = setup(*args)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual((self.dir / "apk.log").read_text().split(), ["add"] * 3)

    @unittest.skipIf(os.geteuid() == 0, "root can use every socket")
    def test_ubuntu_touch_does_not_restart_docker_for_a_group_that_needs_a_new_login(self) -> None:
        (self.dir / "snap").mkdir()
        self._tool("snap", 'echo "docker:home :home"')
        self._tool("sudo", 'echo "$*" >> "$T/sudo.log"; case "$1" in adduser) touch "$T/member" ;; esac')
        self._tool("id", 'case "$*" in "-nG "*) [ -e "$T/member" ] && echo "phablet docker" || echo phablet ;; -u) echo 1000 ;; *) echo phablet ;; esac')
        self._tool("stat", "echo docker")
        for name in ("systemctl", "loginctl"):
            self._tool(name, "exit 0")
        docker = self.dir / "snap" / "docker"
        docker.write_text("#!/bin/sh\n")
        docker.chmod(0o755)
        sock = socket.socket(socket.AF_UNIX)
        self.addCleanup(sock.close)
        sock.bind(str(self.dir / "docker.sock"))
        (self.dir / "docker.sock").chmod(0)  # this login is not in the group yet, before and after the first run
        for wanted in (1, 0):
            (self.dir / "sudo.log").write_text("")
            res = self._run("06_ubuntu_touch_node_setup.sh", {"/snap/bin": "snap", "/var/run/docker.sock": "docker.sock"},
                            "--node-id", "node1", "--repo-dir", str(self.dir / "repo"))
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual((self.dir / "sudo.log").read_text().count("snap disable docker"), wanted, res.stdout)
        self.assertIn("Restart the phone", res.stdout)


if __name__ == "__main__":
    unittest.main()
