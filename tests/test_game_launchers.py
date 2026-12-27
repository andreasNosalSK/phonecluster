"""The Steam launchers let a game save before it stops, and do not read all its files again at every start."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from free_ports import free_port  # noqa: E402

APPS_DIR = Path(__file__).resolve().parent.parent / "scripts" / "apps"

# Saves on Ctrl-C or on a console command, like the real servers, and on nothing else.
GAME = """
import os, signal, sys
out = os.environ["STEAM_DATA"]
def save(*_):
    open(out + "/saved", "w").close()
    sys.exit(0)
signal.signal(signal.SIGINT, save if os.environ["GAME_SAVES_ON"] == "ctrl-c" else signal.SIG_DFL)
with open(out + "/starting", "w") as fh:
    fh.write(str(os.getpid()))
os.rename(out + "/starting", out + "/started")
for line in sys.stdin:
    if line.strip() == os.environ["GAME_SAVES_ON"]:
        save()
while True:
    signal.pause()
"""

# Like Palworld: only its REST API saves, with the admin password from its settings; Ctrl-C just ends it.
PALWORLD = """
import base64, http.server, os, re, signal
signal.signal(signal.SIGINT, signal.SIG_DFL)
out = os.environ["STEAM_DATA"]
ini = open(out + "/server/Pal/Saved/Config/LinuxServer/PalWorldSettings.ini").read()
login = "Basic " + base64.b64encode(("admin:" + re.search('AdminPassword="(.+?)"', ini).group(1)).encode()).decode()
assert "RESTAPIEnabled=True" in ini and "PALWORLD_ADMIN_PASSWORD" not in os.environ
class Api(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        good = self.path == "/v1/api/save" and self.headers["Authorization"] == login
        if good:
            open(out + "/saved", "w").close()
        self.send_response(200 if good else 401)
        self.end_headers()
    def log_message(self, *args):
        pass
server = http.server.HTTPServer(("127.0.0.1", int(re.search("RESTAPIPort=([0-9]+)", ini).group(1))), Api)
with open(out + "/starting", "w") as fh:
    fh.write(str(os.getpid()))
os.rename(out + "/starting", out + "/started")
server.serve_forever()
"""


class TestSteamLaunchers(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="pc-game-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.data = self.tmp / "data"
        for folder in ("bin", "data/server", "data/steamcmd"):
            (self.tmp / folder).mkdir(parents=True)
        (self.tmp / "game.py").write_text(GAME, encoding="utf-8")
        self.script("bin/uname", "echo x86_64\n")
        self.script("bin/sync", "exit 0\n")
        self.script("data/steamcmd/steamcmd.sh", f'echo "$*" >> "{self.tmp}/steamcmd.log"\n[ ! -e "{self.tmp}/offline" ]\n')

    def script(self, name: str, body: str) -> None:
        path = self.tmp / name
        path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def env(self, app_id: str, exe: str, saves_on: str = "") -> dict[str, str]:
        return {**os.environ, "PATH": f"{self.tmp}/bin:{os.environ['PATH']}", "STEAM_DATA": str(self.data), "STEAM_APP_ID": app_id,
                "STEAM_SERVER_BIN": exe, "STEAM_SERVER_ARGS": "", "STEAM_UPDATE": "1", "GAME_SAVES_ON": saves_on}

    def stop_running_game(self, launcher: str, app_id: str, exe: str, saves_on: str) -> None:
        proc = subprocess.Popen(["sh", str(APPS_DIR / launcher)], env=self.env(app_id, exe, saves_on), stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, start_new_session=True)
        try:
            deadline = time.monotonic() + 30
            while not (self.data / "started").exists():
                self.assertIsNone(proc.poll(), "the launcher ended before the game started")
                self.assertLess(time.monotonic(), deadline, "the game did not start")
                time.sleep(0.02)
            proc.send_signal(signal.SIGTERM)  # to the first process only, as `docker stop` does
            self.assertEqual(proc.wait(timeout=30), 0)
            self.assertTrue((self.data / "saved").exists(), "the game was stopped before it saved")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if not (self.data / "saved").exists() and (self.data / "started").exists():
                os.kill(int((self.data / "started").read_text(encoding="utf-8")), signal.SIGKILL)

    def test_a_game_behind_its_own_start_script_saves_when_it_is_stopped(self) -> None:
        self.script("data/server/start.sh", f'"{sys.executable}" "{self.tmp}/game.py"\nexit 0\n')
        for app_id, saves_on in (("896660", "ctrl-c"), ("380870", "quit"), ("1169370", "stop")):
            with self.subTest(app_id=app_id):
                self.stop_running_game("steamcmd_server.sh", app_id, "start.sh", saves_on)
                for name in ("started", "saved"):
                    (self.data / name).unlink()

    def test_palworld_is_told_to_save_through_its_own_api(self) -> None:
        (self.tmp / "palworld.py").write_text(PALWORLD, encoding="utf-8")
        self.script("data/server/start.sh", f'"{sys.executable}" "{self.tmp}/palworld.py"\n')
        ini = self.data / "server/Pal/Saved/Config/LinuxServer/PalWorldSettings.ini"
        ini.parent.mkdir(parents=True)
        for settings, password in (("Exp=2,RESTAPIPort=%d", "drawn-by-lot"), ('AdminPassword="",RESTAPIEnabled=False,RESTAPIPort=%d', "drawn-by-lot"),
                                   ('AdminPassword="my own",RESTAPIPort=%d,RESTAPIEnabled=True', "my own")):
            with self.subTest(settings), mock.patch.dict(os.environ, {"PALWORLD_ADMIN_PASSWORD": "drawn-by-lot"}):
                ini.write_text(f"[/Script/Pal.PalGameWorldSettings]\nOptionSettings=({settings % free_port()})\n", encoding="utf-8")
                self.stop_running_game("steamcmd_server.sh", "2394010", "start.sh", "")
                self.assertIn(f'AdminPassword="{password}"', ini.read_text(encoding="utf-8"))
                for name in ("started", "saved"):
                    (self.data / name).unlink()
        self.script("data/server/start.sh", "exit 0\n")
        ini.write_text("\n", encoding="utf-8")  # what the game leaves after its first start
        subprocess.run(["sh", str(APPS_DIR / "steamcmd_server.sh")], env={**self.env("2394010", "start.sh"), "PALWORLD_ADMIN_PASSWORD": "x1"},
                       capture_output=True, timeout=30)
        self.assertIn('OptionSettings=(AdminPassword="x1",RESTAPIEnabled=True)', ini.read_text(encoding="utf-8"))

    def test_satisfactory_is_claimed_with_our_password_and_told_to_save(self) -> None:
        # Stands in for the server's API: a claimed server gives no login without the admin password
        self.script("bin/curl", f"""cd "{self.tmp}"
body="$(cat)"; login="$(cat <&4)"
case "$body" in
  *PasswordlessLogin*) if [ -e claimed ]; then echo '{{"errorCode":"passwordless_login_not_possible"}}'; else echo '{{"data":{{"authenticationToken":"first=="}}}}'; fi ;;
  *ClaimServer*'"AdminPassword":"drawn by lot"'*) [ "$login" = 'header = "Authorization: Bearer first=="' ] && touch claimed && until [ -e data/starting ]; do sleep 1; done && mv data/starting data/started ;;
  *PasswordLogin*'"Password":"drawn by lot"'*) echo '{{"data":{{"authenticationToken":"admin=="}}}}' ;;
  *) [ "$login" = 'header = "Authorization: Bearer admin=="' ] || exit 22
     case "$body" in
       *QueryServerState*) echo '{{"data":{{"serverGameState":{{"activeSessionName":"Our factory","isGameRunning":true}}}}}}' ;;
       *'"SaveName":"Our factory_stopped"'*) touch data/saved ;;
     esac ;;
esac
""")
        self.script("bin/sleep", "exec /bin/sleep 0.1\n")
        self.script("data/server/start.sh", 'trap "exit 0" INT\n[ -z "${SATISFACTORY_ADMIN_PASSWORD+x}" ] || exit 1\n'
                                            'echo $$ > "$STEAM_DATA/starting"\nwhile :; do sleep 1; done\n')
        with mock.patch.dict(os.environ, {"SATISFACTORY_ADMIN_PASSWORD": "drawn by lot"}):
            self.stop_running_game("steamcmd_server.sh", "1690800", "start.sh", "")

    def test_project_zomboid_gets_its_first_password_from_us(self) -> None:
        self.script("data/server/start.sh", f'read -r a; read -r b; echo "$a $b" > "{self.tmp}/asked"; echo "[$ZOMBOID_ADMIN_PASSWORD]"\n')
        env = {**self.env("380870", "start.sh"), "ZOMBOID_ADMIN_PASSWORD": "drawn-by-lot"}
        res = subprocess.run(["sh", str(APPS_DIR / "steamcmd_server.sh")], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual((self.tmp / "asked").read_text(encoding="utf-8"), "drawn-by-lot drawn-by-lot\n")
        self.assertIn("[]", res.stdout)
        (self.data / "home/Zomboid/db").mkdir(parents=True)
        (self.data / "home/Zomboid/db/phonecluster.db").touch()
        self.script("data/server/start.sh", f'read -r -t 0.3 a; echo "got:$a" > "{self.tmp}/asked"\n')
        subprocess.run(["sh", str(APPS_DIR / "steamcmd_server.sh")], env=env, capture_output=True, timeout=30)
        self.assertEqual((self.tmp / "asked").read_text(encoding="utf-8"), "got:\n")

    def test_a_windows_game_gets_ctrl_c_and_its_display_does_not(self) -> None:
        # Wine shows the path of the game as the program name. Here Python runs under that name.
        self.script("bin/wine", f'PYTHONHOME="{sys.base_prefix}" exec -a "$1" "{sys.executable}" -S "{self.tmp}/game.py"\n')
        self.script("bin/xvfb-run", f'trap \'touch "{self.tmp}/display-stopped"\' INT TERM\n'
                                    'while [ "$1" != wine ]; do shift; done\n"$@"\n')
        (self.data / "server" / "Game.exe").write_text("MZ", encoding="utf-8")
        self.stop_running_game("steamcmd_wine_server.sh", "1829350", "Game.exe", "ctrl-c")
        self.assertFalse((self.tmp / "display-stopped").exists())

    def test_the_exit_code_of_the_game_is_kept(self) -> None:
        self.script("data/server/start.sh", "exit 7\n")
        for launcher, exe in (("steamcmd_server.sh", "start.sh"), ("steamcmd_wine_server.sh", "Game.exe")):
            (self.data / "server" / "Game.exe").write_text("MZ", encoding="utf-8")
            self.script("bin/wine", "exit 0\n")
            self.script("bin/xvfb-run", "exit 7\n")
            res = subprocess.run(["sh", str(APPS_DIR / launcher)], env=self.env("1", exe), capture_output=True, timeout=30)
            self.assertEqual(res.returncode, 7, res.stderr)

    def test_all_files_are_only_checked_when_an_install_may_be_incomplete(self) -> None:
        self.script("data/server/start.sh", "exit 0\n")
        self.script("data/server/game.exe", "exit 0\n")
        self.script("bin/wine", "exit 0\n")
        self.script("bin/xvfb-run", "exit 0\n")
        log = self.tmp / "steamcmd.log"

        def start(launcher: str, exe: str) -> list[bool]:
            log.unlink(missing_ok=True)
            subprocess.run(["sh", str(APPS_DIR / launcher)], env=self.env("1", exe), capture_output=True, timeout=30)
            return ["validate" in line.split() for line in log.read_text(encoding="utf-8").splitlines()]

        for launcher, exe in (("steamcmd_server.sh", "start.sh"), ("steamcmd_wine_server.sh", "game.exe")):
            with self.subTest(launcher=launcher):
                self.assertEqual(start(launcher, exe), [True])
                self.assertEqual(start(launcher, exe), [False])
                (self.tmp / "offline").touch()
                self.assertEqual(start(launcher, exe), [False, True, True])
                (self.tmp / "offline").unlink()
                self.assertEqual(start(launcher, exe), [True])  # the last update did not finish
                self.assertEqual(start(launcher, exe), [False])
                (self.data / "steam-app-1.complete").unlink()


if __name__ == "__main__":
    unittest.main()
