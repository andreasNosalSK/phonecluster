"""Setup scripts that run as root, with fake system tools and their system folders moved to a temp folder."""

from __future__ import annotations

import os
import subprocess
import tempfile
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

    def _run(self, script: str, folders: dict[str, str], *args: str) -> subprocess.CompletedProcess:
        text = (REPO_ROOT / "scripts" / script).read_text(encoding="utf-8")
        for real, name in folders.items():
            self.assertIn(real, text)
            text = text.replace(real, str(self.dir / name))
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
        self._tool("tar", 'for d; do :; done; mkdir -p "$d/etc"; touch "$d/etc/group"\n'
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
        self.assertEqual((self.dir / "downloads").read_text(), "x\n" * 2, "a complete Debian is not downloaded again")
        self.assertEqual([p.name for p in chroot.glob(".phonecluster*")], [])


if __name__ == "__main__":
    unittest.main()
