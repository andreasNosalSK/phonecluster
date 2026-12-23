"""scripts/03_sync_cluster.sh: one SSH connection and one compressed archive per phone."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

from phonecluster.config import create_default_config, save_config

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
                              "--skip-node", "node0"], env=env, capture_output=True, text=True, timeout=60)
        calls = [json.loads(line) for line in (root / "calls").read_text().splitlines()]
        self.assertEqual(list((root / tmp_name).iterdir()), [], "temporary files or sockets were left behind")
        return res.returncode, calls

    def test_each_phone_gets_one_connection_that_is_closed_again(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, calls = self._sync(Path(tmp))
            self.assertEqual(code, 0)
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


if __name__ == "__main__":
    unittest.main()
