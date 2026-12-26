"""Setup scripts that run as root, with fake system tools and their system folders moved to a temp folder."""

from __future__ import annotations

import hashlib
import http.server
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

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

    def _run(self, script: str, folders: dict[str, str], *args: str, server: str = "") -> subprocess.CompletedProcess:
        text = (REPO_ROOT / "scripts" / script).read_text(encoding="utf-8")
        for real, name in folders.items():
            self.assertIn(real, text)
            text = text.replace(real, str(self.dir / name))
        if server:
            text = text.replace("https://images.linuxcontainers.org", server)
        copy = self.dir / script
        copy.write_text(text, encoding="utf-8")
        env = {**os.environ, "PATH": f"{self.dir / 'bin'}:{os.environ['PATH']}", "HOME": str(self.dir), "T": str(self.dir)}
        return subprocess.run(["bash", str(copy), *args], env=env, capture_output=True, text=True, timeout=60)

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
        self.assertEqual(setup(), 0)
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
                             server=f"http://127.0.0.1:{server.server_port}")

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


if __name__ == "__main__":
    unittest.main()
