"""`pc adb setup`, `pc join <code>` and the worker-setup doctor checks, against fake adb phones.

The fake adb (tests/fake_adb.py) simulates Android phones with a real bash "Termux" fed by
`input text`, and Ubuntu Touch phones that run `adb shell` commands in a sandboxed HOME. The
end-to-end tests install the real code bundle on them, pair with a real pairing server, start
real workers and check them over pinned TLS.
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import io
import json
import os
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR))

import fake_adb  # noqa: E402

from phonecluster import adb_setup  # noqa: E402
from phonecluster.adb_setup import (  # noqa: E402
    AdbClient,
    AdbSetupError,
    AdbSetupOptions,
    build_code_bundle,
    encode_input_text,
    list_phones,
    probe_phone,
    render_magisk_worker_hook,
    render_phone_setup_script,
    render_typed_command,
    setup_phones,
    validate_host_port,
)
from phonecluster.config import ClusterConfig, NodeConfig, load_config, save_config  # noqa: E402
from phonecluster.usbhub import probe_adb_device_profile  # noqa: E402

ALL_APPS = ["com.termux", "com.termux.boot", "com.termux.api"]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _fast_sleep(sec: float) -> None:
    time.sleep(min(sec, 0.2))


class FakePhones:
    """A temp world with a fake adb on disk and some fake phones."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="pc-adb-test-")
        self.base = Path(self._tmp.name)
        self.state = self.base / "adb"
        self.state.mkdir()
        self.adb_bin = self.base / "bin" / "adb"
        self.adb_bin.parent.mkdir()
        self.adb_bin.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{TESTS_DIR / "fake_adb.py"}" "$@"\n')
        self.adb_bin.chmod(0o755)
        self.config = self.base / "master" / "cluster.json"
        self.devices: dict = {}
        self._env = mock.patch.dict(os.environ, {"FAKE_ADB_DIR": str(self.state)})
        self._env.start()

    def add_android(self, serial: str, **kw: object) -> Path:
        root = self.base / f"phone-{serial}"
        fake_adb.install_fake_termux_prefix(root)
        dev = {
            "kind": "android",
            "state": "device",
            "model": "Pixel 4a",
            "sdk": 33,
            "release": "13",
            "wifi": "127.0.0.1",
            "hwserial": f"HW{serial}",
            "packages": list(ALL_APPS),
            "root": str(root),
        }
        dev.update(kw)
        self.devices[serial] = dev
        fake_adb.save(self.devices)
        return root

    def add_ut(self, serial: str, **kw: object) -> Path:
        root = self.base / f"phone-{serial}"
        (root / "home").mkdir(parents=True)
        dev = {"kind": "ut", "state": "device", "wifi": "127.0.0.1", "hwserial": f"UT{serial}", "root": str(root)}
        dev.update(kw)
        self.devices[serial] = dev
        fake_adb.save(self.devices)
        return root

    def set_state(self, serial: str, state: str) -> None:
        self.devices[serial]["state"] = state
        fake_adb.save(self.devices)

    def calls(self) -> list[dict]:
        path = self.state / "calls.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def options(self, **kw: object) -> AdbSetupOptions:
        base = dict(
            config_path=str(self.config),
            master_host="127.0.0.1",
            pair_port=_free_port(),
            worker_port=_free_port(),
            adb_binary=str(self.adb_bin),
            termux_timeout=15.0,
            setup_timeout=180.0,
            health_timeout=30.0,
        )
        base.update(kw)
        return AdbSetupOptions(**base)  # type: ignore[arg-type]

    def client(self) -> AdbClient:
        return AdbClient(str(self.adb_bin))

    def close(self) -> None:
        if any([fake_adb.stop_phone(Path(dev["root"])) for dev in self.devices.values()]):
            time.sleep(0.2)  # let them exit before their folders go away
        self._env.stop()
        self._tmp.cleanup()


class ScriptAndHelpersTest(unittest.TestCase):
    def _script(self, channel: str = "termux") -> str:
        return render_phone_setup_script(
            run_key="0123456789abcdef",
            channel=channel,
            master="192.168.1.20:8767",
            bundle_sha256="a" * 64,
            hub_url="http://127.0.0.1:41234" if channel == "termux" else "",
            bundle_path="/tmp/pc-setup/phonecluster.tar.gz" if channel == "shell" else "",
        )

    def test_setup_script_is_valid_bash_and_has_no_pin(self) -> None:
        for channel in ("termux", "shell"):
            script = self._script(channel)
            res = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("--pin-stdin", script)
            self.assertNotIn("--pin ", script)

    def test_setup_script_rejects_unsafe_values(self) -> None:
        with self.assertRaises(ValueError):
            render_phone_setup_script(run_key="x;rm", channel="termux", master="h:1", bundle_sha256="a" * 64, hub_url="http://127.0.0.1:1")
        with self.assertRaises(ValueError):
            render_phone_setup_script(run_key="0123456789abcdef", channel="termux", master="h:1", bundle_sha256="a" * 64, hub_url="http://evil.example:1")
        with self.assertRaises(ValueError):
            render_phone_setup_script(run_key="0123456789abcdef", channel="shell", master="h:1", bundle_sha256="a" * 64, bundle_path="/tmp/../etc")
        script = render_phone_setup_script(
            run_key="0123456789abcdef", channel="termux", master="h:1;reboot", bundle_sha256="a" * 64, hub_url="http://127.0.0.1:1"
        )
        self.assertIn("MASTER='h:1;reboot'", script)

    def test_typed_command_and_input_encoding(self) -> None:
        typed = render_typed_command("http://127.0.0.1:5000", "0123456789abcdef")
        self.assertTrue(typed.startswith("curl -fsS"))
        enc = encode_input_text(typed)
        self.assertNotIn(" ", enc.strip("'"))
        self.assertIn("%s", enc)
        with self.assertRaises(ValueError):
            encode_input_text("bad\ntext")

    def test_magisk_hook_is_valid_sh(self) -> None:
        hook = render_magisk_worker_hook("/data/local/debian", "node3")
        res = subprocess.run(["sh", "-n"], input=hook, text=True, capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--node-id node3", hook)
        with self.assertRaises(ValueError):
            render_magisk_worker_hook("/data/../x", "node3")
        with self.assertRaises(ValueError):
            render_magisk_worker_hook("/data/local/debian", "n;id")

    def test_code_bundle_is_deterministic_and_has_no_config(self) -> None:
        a = build_code_bundle()
        b = build_code_bundle()
        self.assertEqual(hashlib.sha256(a).hexdigest(), hashlib.sha256(b).hexdigest())
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(a))) as tar:
            names = tar.getnames()
        self.assertIn("phonecluster/phonecluster_cli.py", names)
        self.assertIn("phonecluster/phonecluster/cli.py", names)
        self.assertIn("phonecluster/scripts/02_termux_node_setup.sh", names)
        self.assertFalse(any("/config/" in n or n.endswith("cluster.json") for n in names), names[:5])
        self.assertFalse(any("__pycache__" in n or "/apps/custom/" in n for n in names))

    def test_host_port_validation(self) -> None:
        self.assertEqual(validate_host_port("192.168.1.5:37123"), "192.168.1.5:37123")
        for bad in ("-o:1", "1.2.3.4", "1.2.3.4:0", "a b:1", "1.2.3.4:99999"):
            with self.assertRaises(ValueError):
                validate_host_port(bad)


class AdbClientTest(unittest.TestCase):
    def setUp(self) -> None:
        self.w = FakePhones()

    def tearDown(self) -> None:
        self.w.close()

    def test_wireless_pair_sends_code_on_stdin_only(self) -> None:
        self.w.add_android("SER1", pair_code="482913")
        res = self.w.client().pair("192.168.1.50:37123", "482 913")
        self.assertEqual(res.returncode, 0)
        self.assertIn("Successfully paired", res.stdout)
        call = [c for c in self.w.calls() if c["argv"][:1] == ["pair"]][-1]
        self.assertEqual(call["argv"], ["pair", "192.168.1.50:37123"])
        self.assertEqual(call["stdin"].strip(), "482913")
        with self.assertRaises(ValueError):
            self.w.client().pair("192.168.1.50:37123", "12")

    def test_connect_wireless_phone_then_probe(self) -> None:
        devs = {"_wireless": {"192.168.1.50:41000": {"kind": "android", "state": "device", "model": "Redmi", "sdk": 30, "wifi": "192.168.1.50", "root": str(self.w.base / "w"), "packages": []}}}
        fake_adb.save(devs)
        res = self.w.client().connect("192.168.1.50:41000")
        self.assertIn("connected", res.stdout)
        serials = [d["serial"] for d in self.w.client().devices()]
        self.assertIn("192.168.1.50:41000", serials)
        info = probe_phone(self.w.client(), "192.168.1.50:41000")
        self.assertEqual(info.os, "android")
        self.assertEqual(info.sdk, 30)
        self.assertEqual(info.packages, {"termux": False, "termux-boot": False, "termux-api": False})

    def test_probe_identifies_ubuntu_touch(self) -> None:
        self.w.add_ut("UT1", wifi="192.168.1.77")
        info = probe_phone(self.w.client(), "UT1")
        self.assertEqual(info.os, "ubuntu-touch")
        self.assertEqual(info.wifi_ip, "192.168.1.77")
        self.assertEqual(info.hw_serial, "UTUT1")

    def test_a_phone_that_answers_nonsense_does_not_hide_the_others(self) -> None:
        self.w.adb_bin.write_text("""#!/bin/sh
case "$*" in
  "devices -l") printf 'List of devices attached\\nGOOD1 device model:Good\\nBAD1 device model:Bad\\nBAD2 device model:Bad\\n' ;;
  *GOOD1*) printf 'sdk=33\\nmodel=Good\\n' ;;
  *BAD1*) printf 'sdk=33\\nmodel=B\\377d\\nOS=termux\\n' ;;
  *BAD2*) printf 'sdk=\\302\\262\\nuid=%05000d\\nmodel=x\\nOS=termux\\nBAT_PCT=%05000d\\n' 7 7 ;;
esac
""")
        with mock.patch.object(sys, "stderr", io.StringIO()) as err:  # an uncaught error in a thread ends up there
            rows = list_phones(self.w.options(), self.w.client())
        self.assertEqual(err.getvalue(), "")
        self.assertEqual([(r["serial"], r["model"], r.get("sdk")) for r in rows],
                         [("GOOD1", "Good", 33), ("BAD1", "B\ufffdd", 33), ("BAD2", "x", 0)])
        for serial in ("BAD1", "BAD2"):
            self.assertEqual(probe_adb_device_profile(serial, adb_bin=str(self.w.adb_bin))["os_env"], "termux")

    def test_serial_injection_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.w.client().run(["shell", "id"], serial="-H evil")


class SetupFailurePathsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.w = FakePhones()

    def tearDown(self) -> None:
        self.w.close()

    def test_no_devices_gives_fix(self) -> None:
        res = setup_phones(self.w.options(), say=lambda _m: None)
        self.assertFalse(res["ok"])
        self.assertIn("USB debugging", res["fix"])
        self.assertFalse(self.w.config.exists())

    def test_unauthorized_phone_reported_with_fix(self) -> None:
        self.w.add_android("SER1", state="unauthorized")
        res = setup_phones(self.w.options(), say=lambda _m: None)
        self.assertFalse(res["ok"])
        self.assertEqual(res["results"][0]["status"], "failed")
        self.assertIn("Allow USB debugging", res["results"][0]["fix"])

    def test_dry_run_plans_without_touching_anything(self) -> None:
        self.w.add_android("SER1")
        self.w.add_ut("UT1")
        res = setup_phones(self.w.options(dry_run=True), say=lambda _m: None)
        self.assertTrue(res["ok"], res)
        self.assertEqual({r["status"] for r in res["results"]}, {"planned"})
        self.assertEqual({r["method"] for r in res["results"]}, {"termux", "shell"})
        self.assertFalse(self.w.config.exists())
        self.assertFalse(any(c["argv"][2:3] == ["reverse"] for c in self.w.calls()))

    def test_missing_termux_without_install_fails_closed(self) -> None:
        self.w.add_android("SER1", packages=["com.termux"])
        res = setup_phones(self.w.options(install_apps=False), say=lambda _m: None)
        r = res["results"][0]
        self.assertEqual(r["status"], "failed")
        self.assertIn("com.termux.boot", r["message"])
        self.assertIn("F-Droid", r["fix"])
        cfg = load_config(self.w.config)
        self.assertEqual([n.role for n in cfg.nodes], ["master"])

    def test_missing_apps_installed_from_apk_resolver(self) -> None:
        self.w.add_android("SER1", packages=[], locked=True)
        apk_dir = self.w.base / "apks"
        apk_dir.mkdir()
        names = {"termux": "termux.apk", "termux-boot": "boot.apk", "termux-api": "api.apk"}
        for n in names.values():
            (apk_dir / n).write_bytes(b"apk")

        def fake_resolve(kind: str, **_kw: object) -> dict:
            return {"ok": True, "path": str(apk_dir / names[kind])}

        with mock.patch("phonecluster.onboard.resolve_cached_apk", side_effect=fake_resolve):
            res = setup_phones(self.w.options(), say=lambda _m: None)
        r = res["results"][0]
        installs = [c["argv"] for c in self.w.calls() if c["argv"][2:3] == ["install"]]
        self.assertEqual(len(installs), 3)
        # Then the locked screen stops it, with a fix, before anything is typed.
        self.assertEqual(r["status"], "failed")
        self.assertIn("locked", r["message"])
        self.assertIn("Unlock", r["fix"])
        self.assertFalse(any("input text" in " ".join(c["argv"]) for c in self.w.calls()))

    def test_phone_without_wifi_fails_closed(self) -> None:
        self.w.add_android("SER1", wifi="")
        res = setup_phones(self.w.options(), say=lambda _m: None)
        self.assertEqual(res["results"][0]["status"], "failed")
        self.assertIn("Wi-Fi", res["results"][0]["fix"])

    def test_tier2_without_chroot_explains(self) -> None:
        self.w.add_android("SER1")
        res = setup_phones(self.w.options(tier=2), say=lambda _m: None)
        r = res["results"][0]
        self.assertEqual(r["status"], "failed")
        self.assertIn("pc onboard --mode tier2-debian --serial SER1", r["fix"])

    def test_termux_never_starts_setup(self) -> None:
        root = self.w.add_android("SER1")
        # Termux whose terminal swallows input: replace bash with `cat > /dev/null` by breaking PATH.
        (root / "home").chmod(0o500)  # setup script cannot even be saved
        try:
            res = setup_phones(self.w.options(termux_timeout=0.5), say=lambda _m: None, sleep=_fast_sleep)
        finally:
            (root / "home").chmod(0o700)
        r = res["results"][0]
        self.assertEqual(r["status"], "failed")
        self.assertIn("Open Termux on the phone once", r["fix"])


class EndToEndTest(unittest.TestCase):
    """Real setup script, real pairing, real workers; only adb and the phones are fake."""

    def setUp(self) -> None:
        self.w = FakePhones()

    def tearDown(self) -> None:
        self.w.close()

    def test_termux_and_ubuntu_touch_phones_end_to_end_and_rerun(self) -> None:
        root_a = self.w.add_android("SERA", model="Redmi Note 9")
        root_b = self.w.add_ut("UTB")
        lines: list[str] = []

        # Phone A alone first (the others stay attached).
        port_a = _free_port()
        res = setup_phones(self.w.options(serials=["SERA"], worker_port=port_a), say=lines.append, sleep=_fast_sleep)
        self.assertTrue(res["ok"], json.dumps(res, indent=1) + (root_a / "terminal.log").read_text()[-2000:])
        r_a = res["results"][0]
        self.assertEqual((r_a["status"], r_a["method"]), ("ok", "termux"))
        self.assertTrue(any("answers over pinned TLS" in s for s in r_a["steps"]))
        self.assertTrue(any(line.startswith("[1/1] Redmi Note 9 (SERA): ") for line in lines))

        cfg = load_config(self.w.config)
        node_a = next(n for n in cfg.nodes if n.id == r_a["node_id"])
        self.assertTrue(node_a.tls_fingerprint)
        self.assertTrue(node_a.auth_token and node_a.auth_token != cfg.auth_token)
        self.assertIn("hw-serial:HWSERA", node_a.tags)
        self.assertEqual(node_a.worker_port, port_a)

        # The phone got the code, a scoped config with only its own token, and Termux:Boot.
        home_a = root_a / "home"
        self.assertTrue((home_a / "phonecluster/phonecluster_cli.py").is_file())
        worker_cfg = load_config(home_a / "phonecluster/config/cluster.json")
        self.assertEqual(worker_cfg.auth_token, node_a.auth_token)
        self.assertTrue((home_a / ".termux/boot/00-start-cluster.sh").is_file())
        self.assertTrue((home_a / "../data/data/com.termux/files/usr/bin/pc").exists())

        # The PIN only ever travelled on stdin, and Termux:Boot was opened plus hardening applied.
        calls = self.w.calls()
        pin_calls = [c for c in calls if "input text" in c["stdin"]]
        self.assertEqual(len(pin_calls), 1)
        pin = pin_calls[0]["stdin"].split("input text ", 1)[1].split()[0]
        self.assertRegex(pin, r"^\d{6}$")
        self.assertFalse(any(pin in " ".join(c["argv"]) for c in calls))
        argv_text = [" ".join(c["argv"]) for c in calls]
        self.assertTrue(any("com.termux.boot/.BootActivity" in a for a in argv_text))
        self.assertTrue(any("deviceidle whitelist +com.termux" in a for a in argv_text))
        self.assertTrue(any("reverse --remove tcp:" in a for a in argv_text))

        # Now all phones: A is healthy and skipped, B (Ubuntu Touch) is set up through adb shell.
        port_b = _free_port()
        res2 = setup_phones(self.w.options(worker_port=port_b), say=lambda _m: None, sleep=_fast_sleep)
        self.assertTrue(res2["ok"], json.dumps(res2, indent=1))
        by_serial = {r["serial"]: r for r in res2["results"]}
        self.assertEqual(by_serial["SERA"]["status"], "skipped")
        self.assertEqual((by_serial["UTB"]["status"], by_serial["UTB"]["method"]), ("ok", "shell"))
        self.assertTrue((root_b / "home/phonecluster/config/cluster.json").is_file())
        self.assertFalse((root_b / "tmp/pc-setup").exists())  # staging cleaned up
        self.assertFalse(any(re.search(r"\b\d{6}\b", " ".join(c["argv"])) for c in self.w.calls() if c["argv"][:2] == ["-s", "UTB"]))

        cfg = load_config(self.w.config)
        workers = [n for n in cfg.nodes if n.role != "master"]
        self.assertEqual(len(workers), 2)
        self.assertEqual(len({n.auth_token for n in workers}), 2)
        self.assertTrue(all(n.tls_fingerprint for n in workers))

        # Third run: nothing to do, nothing changes.
        before = self.w.config.read_text()
        res3 = setup_phones(self.w.options(worker_port=port_b), say=lambda _m: None, sleep=_fast_sleep)
        self.assertTrue(res3["ok"])
        self.assertEqual({r["status"] for r in res3["results"]}, {"skipped"})
        self.assertEqual(before, self.w.config.read_text())

        # `pc adb list` shows both as members.
        rows = {r["serial"]: r for r in list_phones(AdbSetupOptions(config_path=str(self.w.config), adb_binary=str(self.w.adb_bin)))}
        self.assertEqual(rows["SERA"]["node_id"], node_a.id)
        self.assertEqual(rows["UTB"]["node_id"], by_serial["UTB"]["node_id"])

    def test_force_repairs_same_node_after_worker_stops(self) -> None:
        root = self.w.add_android("SERA")
        port = _free_port()
        res = setup_phones(self.w.options(worker_port=port), say=lambda _m: None, sleep=_fast_sleep)
        self.assertTrue(res["ok"], res)
        node_id = res["results"][0]["node_id"]
        token_before = next(n for n in load_config(self.w.config).nodes if n.id == node_id).auth_token
        fake_adb.stop_phone(root)  # worker and Termux stop (phone rebooted without Termux:Boot)
        time.sleep(0.5)
        res2 = setup_phones(self.w.options(worker_port=port), say=lambda _m: None, sleep=_fast_sleep)
        self.assertTrue(res2["ok"], res2)
        r = res2["results"][0]
        self.assertEqual((r["status"], r["node_id"]), ("ok", node_id))
        self.assertTrue(any("repairing" in s for s in r["steps"]))
        cfg = load_config(self.w.config)
        self.assertEqual(len([n for n in cfg.nodes if n.role != "master"]), 1)
        self.assertNotEqual(next(n for n in cfg.nodes if n.id == node_id).auth_token, token_before)


class CliTest(unittest.TestCase):
    def _run(self, *argv: str, stdin: str = "") -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if not k.startswith("PHONECLUSTER")}
        return subprocess.run(
            [sys.executable, str(TESTS_DIR.parent / "phonecluster_cli.py"), *argv],
            input=stdin,
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )

    def test_adb_without_action_prints_usage(self) -> None:
        res = self._run("adb")
        self.assertEqual(res.returncode, 2)
        self.assertIn("pc adb setup", res.stderr)

    def test_join_code_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = str(Path(tmp) / "c.json")
            res = self._run("-c", cfg, "join", "not-a-code")
            self.assertEqual(res.returncode, 2)
            self.assertIn("join code", res.stderr)
            res = self._run("-c", cfg, "join", "127.0.0.1:1/ZZZZ-0000")
            self.assertEqual(res.returncode, 2)
            res = self._run("-c", cfg, "join", "127.0.0.1:1/ABCD-0000", "--master", "1.2.3.4")
            self.assertEqual(res.returncode, 2)

    def test_join_code_pins_fingerprint_before_sending_proof(self) -> None:
        from phonecluster.pairing import PairingManager, StandalonePairingServer

        with tempfile.TemporaryDirectory() as tmp:
            master_cfg = Path(tmp) / "master.json"
            save_config(
                ClusterConfig(
                    cluster_name="t",
                    auth_token="m" * 40,
                    nodes=[NodeConfig(id="node0", host="127.0.0.1", role="master")],
                ),
                master_cfg,
            )
            mgr = PairingManager(config=load_config(master_cfg), config_path=master_cfg, enable_beacon=False, fail_delay_sec=0)
            srv = StandalonePairingServer(("127.0.0.1", 0), mgr)
            port = srv.server_address[1]
            import threading

            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
            t.start()
            try:
                info = mgr.open_session(ttl_sec=60, pair_port=port)
                pin = info["pin"].replace("-", "")
                wrong_fp = "0000-0000" if info["fingerprint"] != "0000-0000" else "1111-1111"
                res = self._run("-c", str(Path(tmp) / "w.json"), "join", f"127.0.0.1:{port}/{wrong_fp}", "--pin-stdin", "--no-start", "--no-ssh-key", stdin=pin + "\n")
                self.assertEqual(res.returncode, 1)
                self.assertIn("fingerprint mismatch", res.stderr)
                self.assertEqual(mgr.admin_status()["attempts_left"], 5)  # no PIN proof was sent
                self.assertFalse((Path(tmp) / "w.json").exists())
            finally:
                mgr.close_session()
                srv.shutdown()
                srv.server_close()

    def test_pair_prints_join_code(self) -> None:
        from phonecluster import pairing

        cfg = ClusterConfig(cluster_name="t", auth_token="m" * 40, nodes=[NodeConfig(id="node0", host="127.0.0.1", role="master")])
        out = io.StringIO()
        real_status = pairing.PairingManager.admin_status
        calls = {"n": 0}

        def status_once(self: object) -> dict:
            calls["n"] += 1
            return real_status(self) if calls["n"] == 1 else {"active": False, "recent_paired": []}

        with mock.patch.object(pairing, "detect_local_ip", return_value="192.168.1.20"), mock.patch.object(
            pairing.PairingManager, "admin_status", status_once
        ), contextlib.redirect_stdout(out):
            with tempfile.TemporaryDirectory() as tmp:
                rc = pairing.run_cli_pairing_host(cfg, Path(tmp) / "c.json", port=0, ttl_sec=30)
        self.assertEqual(rc, 1)
        text = out.getvalue()
        self.assertRegex(text, r"pc join 192\.168\.1\.20:\d+/[0-9A-F]{4}-[0-9A-F]{4}")
        self.assertIn("bash -s -- --join 192.168.1.20:", text)

    def test_install_sh_rejects_bad_join_code(self) -> None:
        res = subprocess.run(
            ["bash", str(TESTS_DIR.parent / "install.sh"), "--join", "1.2.3.4:1/AB$(id)"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("Invalid --join code", res.stderr)


class DoctorChecksTest(unittest.TestCase):
    def test_offline_worker_gets_setup_specific_fix(self) -> None:
        from phonecluster import doctor

        termux = NodeConfig(id="node1", host="192.168.1.5", tags=["worker", "adb-setup"], notes="Pixel via pc adb setup (termux)")
        chroot = NodeConfig(id="node2", host="192.168.1.6", tier=2, notes="Redmi via pc adb setup (chroot /data/local/debian)")
        ut = NodeConfig(id="node3", host="192.168.1.7", notes="Volla via pc adb setup (shell) ubuntu-touch")
        snaps = [
            SimpleNamespace(node=termux, online=False, error="connection refused"),
            SimpleNamespace(node=chroot, online=False, error="timed out"),
            SimpleNamespace(node=ut, online=False, error="timed out"),
            SimpleNamespace(node=NodeConfig(id="node4", host="1.1.1.1"), online=False, error="TLS handshake failed"),
            SimpleNamespace(node=NodeConfig(id="node5", host="1.1.1.2"), online=True, error=""),
        ]
        cfg = ClusterConfig(cluster_name="t", auth_token="m" * 40, nodes=[])
        checks = {c.name: c for c in doctor._worker_setup_checks(cfg, snaps)}
        self.assertEqual(set(checks), {"Worker Setup: node1", "Worker Setup: node2", "Worker Setup: node3"})
        self.assertIn("Termux:Boot", checks["Worker Setup: node1"].fix_hint)
        self.assertIn("pc adb setup", checks["Worker Setup: node1"].fix_hint)
        self.assertIn("Magisk", checks["Worker Setup: node2"].fix_hint)
        self.assertIn("systemctl --user", checks["Worker Setup: node3"].fix_hint)

    def test_unenrolled_adb_phone_suggests_adb_setup(self) -> None:
        from phonecluster import doctor

        w = FakePhones()
        try:
            w.add_android("NEW1", model="Moto G")
            w.add_android("BAD1", state="unauthorized")
            cfg = ClusterConfig(cluster_name="t", auth_token="m" * 40, nodes=[NodeConfig(id="node0", host="127.0.0.1", role="master")])
            with mock.patch.dict(os.environ, {"PHONECLUSTER_ADB": str(w.adb_bin)}):
                check = doctor._adb_enrollment_check(cfg)
                self.assertIsNotNone(check)
                assert check is not None
                self.assertEqual(check.status, "warn")
                self.assertIn("BAD1", check.detail)
                w.devices.pop("BAD1")
                fake_adb.save(w.devices)
                check = doctor._adb_enrollment_check(cfg)
                assert check is not None
                self.assertEqual(check.status, "info")
                self.assertIn("NEW1 (Moto G)", check.detail)
                self.assertIn("pc adb setup", check.fix_hint)
                # Worker-only configs never probe adb.
                self.assertIsNone(doctor._adb_enrollment_check(ClusterConfig(cluster_name="t", auth_token="m" * 40, nodes=[NodeConfig(id="node1", host="1.2.3.4")])))
        finally:
            w.close()


if __name__ == "__main__":
    unittest.main()
