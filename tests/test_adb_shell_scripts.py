"""The two shell scripts for phones on USB read a phone's facts in one adb call; the shell on the phone is a real one."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

ADB = r"""#!/bin/sh
echo "$*" | tr '\n' ' ' >> "$FAKE/calls"; echo >> "$FAKE/calls"
[ "$1" = devices ] && { printf 'List of devices attached\nSER1\tdevice\nSER2\tdevice\nSER3\tunauthorized\n'; exit 0; }
[ "$1" = -s ] && { SERIAL=$2; shift 2; }
[ "$1" = shell ] || exit 0
[ -e "$FAKE/gone-$SERIAL" ] && exit 1
shift
export SERIAL PATH="$FAKE/phone:$PATH"
exec sh -c "$(echo "$*" | sed "s|/proc/meminfo|$FAKE/meminfo|g; s|/system/bin/||g")" | sed 's/$/\r/'
"""
PHONE = {
    "getprop": 'case "$1" in *.model) echo "Redmi Note 9";; *.device) [ "$SERIAL" = SER2 ] && echo merlin || echo cannon;; '
               '*.release) echo 13;; *.sdk) echo 33;; esac',
    "ip": '[ "$SERIAL" = SER2 ] && exit 1; echo "9: wlan0: <UP> mtu 1500"; echo "    inet 127.0.0.9/24 brd 127.0.0.255 scope global wlan0"; '
          'echo "    inet 127.0.0.10/24 scope global secondary wlan0"',
    "pm": '[ "$SERIAL $2" = "SER2 com.termux" ] && exit 1; echo "package:/data/app/$2/base.apk"',
    "dumpsys": 'echo "$SERIAL $*" >> "$FAKE/dumpsys"',
    "settings": 'echo "$SERIAL $*" >> "$FAKE/settings"',
}


class AdbScriptsTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        for name, text in {"bin/adb": ADB, **{f"phone/{n}": f"#!/bin/sh\n{t}\n" for n, t in PHONE.items()}}.items():
            path = self.dir / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(text)
            path.chmod(0o755)
        (self.dir / "meminfo").write_text("MemTotal:        5767168 kB\nMemFree:          100 kB\nMemAvailable:     200 kB\nBuffers: 1 kB\n")

    def _run(self, script: str, *args: str) -> str:
        env = {**os.environ, "PATH": f"{self.dir}/bin:{os.environ['PATH']}", "FAKE": str(self.dir), "HOME": str(self.dir)}
        res = subprocess.run(["bash", str(REPO_ROOT / "scripts" / script), *args], cwd=self.dir, env=env,
                             capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL)
        self.assertEqual(res.returncode, 0, res.stderr)
        return res.stdout

    def _calls(self, serial: str) -> int:
        return sum(1 for c in (self.dir / "calls").read_text().splitlines() if c.startswith(f"-s {serial} "))

    def test_fleet_script_reads_every_phone_and_writes_the_config(self) -> None:
        out = self._run("setup_all_via_adb.sh", "cluster.json")
        self.assertIn(">>> Device SER1: Redmi Note 9 (cannon) | Android 13 | 5632 MB RAM | Wi-Fi IP: 127.0.0.9\n", out)
        self.assertIn(">>> Device SER2: Redmi Note 9 (merlin) | Android 13 | 5632 MB RAM | Wi-Fi IP: NOT CONNECTED\n", out)
        self.assertIn("never Google Play): com.termux\n", out)
        self.assertEqual(out.count("[OK] Termux + Termux:Boot + Termux:API installed"), 1)
        self.assertEqual((self.dir / "dumpsys").read_text().splitlines(), [
            "SER1 deviceidle whitelist +com.termux", "SER1 deviceidle whitelist +com.termux.boot",
            "SER1 deviceidle whitelist +com.termux.api", "SER2 deviceidle whitelist +com.termux.boot",
            "SER2 deviceidle whitelist +com.termux.api"])
        nodes = json.loads((self.dir / "cluster.json").read_text())["nodes"]
        self.assertEqual([(n["role"], n["tags"][1]) for n in nodes], [("master", "ufs"), ("worker", "emmc")])
        self.assertEqual(nodes[0]["host"], "127.0.0.9")
        self.assertEqual(self._calls("SER1"), 3)

    def test_phone_that_does_not_answer_counts_as_having_no_apps(self) -> None:
        (self.dir / "gone-SER1").touch()
        out = self._run("setup_all_via_adb.sh", "cluster.json")
        self.assertIn(">>> Device SER1: Linux/Unknown (usb) | Android n/a | 0 MB RAM | Wi-Fi IP: NOT CONNECTED\n", out)
        self.assertIn("never Google Play): com.termux com.termux.boot com.termux.api\n", out)

    def test_a_phone_cannot_control_the_terminal_or_stop_the_others(self) -> None:
        (self.dir / "phone" / "getprop").write_text(
            "#!/bin/sh\n[ $SERIAL = SER2 ] && { echo Good; exit; }\n"
            "case $1 in *.release) echo 09;; *) printf 'Bad\\033]52;c;ZXZpbA==\\007\\302\\2332J\\n';; esac\n")
        (self.dir / "meminfo").write_text("MemTotal: 0999 kB\n")
        out = self._run("setup_all_via_adb.sh", "cluster.json") + self._run("01_adb_prep.sh", "-s", "SER1", "--audit-only")
        self.assertIn(">>> Device SER2: Good", out)
        self.assertIn("Bad]52;c;ZXZpbA==2J", out)
        for char in ("\x1b", "\x07", "\x9b"):
            self.assertNotIn(char, out)

    def test_audit_script(self) -> None:
        out = self._run("01_adb_prep.sh", "-s", "SER1", "--audit-only")
        self.assertIn("Model          : Redmi Note 9\nCodename       : cannon\nAndroid / SDK  : 13 (API 33)\n--- Memory ---\n"
                      "MemTotal:        5767168 kB\nMemFree:          100 kB\nMemAvailable:     200 kB\n====", out)
        self.assertEqual(self._calls("SER1"), 2)


if __name__ == "__main__":
    unittest.main()
