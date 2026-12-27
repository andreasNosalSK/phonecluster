"""Game servers outside Steam keep the world: the start commands in their profiles let them save when they stop."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from waiting import wait_until  # noqa: E402

APPS = Path(__file__).resolve().parent.parent / "apps"


class TestGameSaves(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="pc-game-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        (self.tmp / "bin").mkdir()

    def command(self, app: str, *moved: tuple[str, str]) -> list[str]:
        cfg = json.loads((APPS / f"{app}.json").read_text(encoding="utf-8"))["adapters"]["tier3_docker"]
        flag, text = cfg["command"]
        for old, new in moved:
            self.assertIn(old, text)
            text = text.replace(old, new)
        return [cfg["entrypoint"], flag, text]

    def script(self, name: str, body: str) -> None:
        path = self.tmp / name
        path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def test_terraria_gets_ctrl_c_when_the_container_is_stopped(self) -> None:
        self.script("bootstrap.sh", f'"{sys.executable}" -c \'import os, signal, sys\n'
                                    'signal.signal(signal.SIGINT, lambda *_: (open("saved", "w").close(), sys.exit(0)))\n'
                                    'open("starting", "w").write(str(os.getpid())); os.rename("starting", "started")\n'
                                    'signal.pause()\'\n')
        self.script("bin/pidof", f'cat "{self.tmp}/started"\n')
        proc = subprocess.Popen(self.command("terraria-tshock"), cwd=self.tmp, start_new_session=True, stdin=subprocess.DEVNULL,
                                env={**os.environ, "PATH": f"{self.tmp}/bin:{os.environ['PATH']}"})
        try:
            wait_until(lambda: (self.tmp / "started").exists(), "the game starts", timeout=30)
            proc.send_signal(signal.SIGTERM)
            self.assertEqual(proc.wait(timeout=30), 0)
            self.assertTrue((self.tmp / "saved").exists())
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)  # also the game, when only the shell ended
            proc.wait()

    def test_openttd_saves_at_the_end_and_goes_on_with_the_newest_save(self) -> None:
        config = self.tmp / "config"
        config.mkdir()
        self.script("entrypoint", 'echo "$loadgame"\n')
        command = self.command("openttd", ("/config", str(config)), ("/usr/local/bin/entrypoint", str(self.tmp / "entrypoint")))

        def start(loadgame: str) -> str:
            res = subprocess.run(command, env={**os.environ, "loadgame": loadgame}, capture_output=True, text=True, timeout=30)
            self.assertEqual((res.returncode, res.stderr), (0, ""))
            self.assertIn("autosave_on_exit = true\n", (config / "openttd.cfg").read_text(encoding="utf-8"))
            return res.stdout.strip()

        self.assertEqual(start("exit"), "exit")  # the image then begins a new game
        (config / "openttd.cfg").write_text("[gui]\nautosave_interval = 10\nautosave_on_exit = false\n", encoding="utf-8")
        (config / "save/autosave").mkdir(parents=True)
        (config / "save/autosave/autosave3.sav").touch()
        self.assertEqual(start("exit"), "last-autosave")
        self.assertEqual(start("my.sav"), "my.sav")

    def test_mindustry_saves_at_the_end_and_goes_on_with_the_newest_save(self) -> None:
        (self.tmp / "server-v1.jar").write_bytes(b"jar")
        self.script("bin/java", 'shift 2\necho "$*" > asked\nwhile read -r line; do\n  echo "$line" >> console\n'
                                '  [ "$line" != exit ] || exit 0\ndone\n')
        env = {**os.environ, "PATH": f"{self.tmp}/bin:{os.environ['PATH']}", "MINDUSTRY_DATA": str(self.tmp), "JAVA_OPTS": "",
               "MINDUSTRY_VERSION": "v1", "MINDUSTRY_SHA256": hashlib.sha256(b"jar").hexdigest()}

        def run() -> str:
            (self.tmp / "asked").unlink(missing_ok=True)
            proc = subprocess.Popen(["sh", str(APPS.parent / "scripts/apps/mindustry_start.sh"), "host"], env=env,
                                    stdin=subprocess.DEVNULL, start_new_session=True)
            try:
                wait_until(lambda: (self.tmp / "asked").exists() and (self.tmp / "asked").read_text(encoding="utf-8"), "the start", 30)
                proc.send_signal(signal.SIGTERM)
                self.assertEqual(proc.wait(timeout=30), 0)
            finally:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            return (self.tmp / "asked").read_text(encoding="utf-8").strip()

        self.assertEqual(run(), "config autosave true,host")
        self.assertEqual((self.tmp / "console").read_text(encoding="utf-8"), "save phonecluster\nexit\n")
        saves = self.tmp / "config/saves"
        saves.mkdir(parents=True)
        for age, name in enumerate(("auto_maze_1.msav", "phonecluster.msav")):
            (saves / name).touch()
            os.utime(saves / name, (1000 - age, 1000 - age))
        self.assertEqual(run(), "load auto_maze_1")


if __name__ == "__main__":
    unittest.main()
