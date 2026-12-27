"""Mistakes the container checks found in older profiles, pinned so they cannot come back."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from phonecluster.appsecrets import SECRET_REF_RE

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tests"))

import container_apps as ca  # noqa: E402

PROFILES = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted((REPO / "apps").glob("*.json"))}


class TestCatalogRules(unittest.TestCase):
    def test_every_app_has_a_container_check(self) -> None:
        apps = {name for name, raw in PROFILES.items() if raw.get("adapters")}
        self.assertEqual(sorted(apps - set(ca.SPECS)), [], "add an AppSpec in tests/container_apps.py")
        self.assertEqual(sorted(set(ca.SPECS) - apps), [], "a check without a profile")

    def test_known_issues_are_documented(self) -> None:
        text = (REPO / "docs" / "SECURITY.md").read_text(encoding="utf-8").lower()
        for name, spec in ca.SPECS.items():
            if spec.known_issue:
                with self.subTest(name):
                    self.assertIn(name.split("-")[0], text.split("### known limitations", 1)[1])

    def test_a_secret_placeholder_is_the_whole_value(self) -> None:
        # Only a value that is nothing but {{secret:...}} is filled in; "user:{{secret:x}}" reaches the app as is.
        for name, raw in PROFILES.items():
            envs = [raw.get("env_defaults") or {}]
            envs += [(adapter or {}).get("env") or {} for adapter in (raw.get("adapters") or {}).values()]
            for env in envs:
                for key, value in env.items():
                    if "{{secret:" in str(value):
                        with self.subTest(app=name, key=key):
                            self.assertRegex(str(value), SECRET_REF_RE.pattern)
                            self.assertTrue(str(value).startswith("{{secret:") and str(value).endswith("}}"))


    def test_apps_that_others_can_control_without_a_login_say_so(self) -> None:
        for name in ("spoolman", "llama-server", "matter-server", "ros2-foxglove-edge", "ddns-updater"):
            with self.subTest(app=name):
                self.assertIn("no login", PROFILES[name]["hardware_notes"].lower())

    def test_no_running_app_shows_its_password_in_the_process_list(self) -> None:
        # Every program on the phone can read the arguments of all others. What comes after the last `exec` stays there
        # for as long as the app runs.
        exceptions = {
            "owncast",  # has no other setting for them
            "redis-cache", "valkey",  # both replace their arguments with "redis-server *:6379" as they start
        }
        for name, raw in PROFILES.items():
            for kind, adapter in (raw.get("adapters") or {}).items():
                env = {**(raw.get("env_defaults") or {}), **(adapter.get("env") or {})}
                secrets = [key for key, value in env.items() if "{{secret:" in str(value)]
                for field in ("command", "start_cmd"):
                    value = adapter.get(field) or ""
                    script = value if isinstance(value, str) else " ".join(value)
                    with self.subTest(app=name, adapter=kind):
                        shown = [key for key in secrets if re.search(r"\$\{?" + key + r"\b", script.rpartition("exec ")[2])]
                        if name not in exceptions:
                            self.assertEqual(shown, [])

    def test_the_passwords_still_reach_the_apps(self) -> None:
        show = 'for a in "$@"; do case "$a" in @/*) cat "${a#@}";; /*/login*) cat "$a";; esac; done\n'
        secret = "s3cret-" + "x" * 20
        with tempfile.TemporaryDirectory() as td:
            for app, key, program, expected in (
                ("marimo", "MARIMO_PW", "marimo", secret),
                ("reposilite", "REPO_TOKEN", "java", f'"--token=phonecluster:{secret}"'),
                ("copyparty", "COPYPARTY_ADMIN_PASSWORD", "/bin/ash", f"[accounts]\n  admin: {secret}"),
            ):
                with self.subTest(app=app):
                    script = PROFILES[app]["adapters"]["tier3_docker"]["command"][1]
                    stub = Path(td) / Path(program).name
                    stub.write_text("#!/bin/sh\n" + show, encoding="utf-8")
                    stub.chmod(0o755)
                    script = script.replace("/tmp/login", f"{td}/login").replace("/bin/ash", str(stub)).replace("cd /work", "cd /")
                    res = subprocess.run(["/bin/sh", "-c", script], env={"PATH": f"{td}:{os.environ['PATH']}", key: secret},
                                         capture_output=True, text=True, timeout=180)
                    self.assertEqual(res.stdout.strip(), expected, res.stderr)
                    for file in Path(td).glob("login*"):
                        self.assertEqual(file.stat().st_mode & 0o777, 0o600)
                        file.unlink()


class TestGeneratedLoginsAreUsed(unittest.TestCase):
    def _launch(self, app: str, env: dict[str, str], stubs: dict[str, str]) -> subprocess.CompletedProcess[str]:
        """Run an app's start command with stand-ins for its programs."""
        adapter = PROFILES[app]["adapters"]["tier3_docker"]
        self.assertEqual(adapter["entrypoint"], "/bin/sh")
        flag, script = adapter["command"]
        self.assertEqual(flag, "-c")
        with tempfile.TemporaryDirectory() as td:
            for path, body in stubs.items():
                stub = Path(td) / Path(path).name
                stub.write_text("#!/bin/sh\n" + body, encoding="utf-8")
                stub.chmod(0o755)
                script = script.replace(path, str(stub))
            return subprocess.run(["/bin/sh", "-c", script], env={"PATH": f"{td}:{os.environ['PATH']}", **env},
                                  capture_output=True, text=True, timeout=180)

    def test_owncast_never_starts_with_its_public_default_login(self) -> None:
        stub = {"/app/owncast": 'echo "$@"'}
        good = self._launch("owncast", {"OWNCAST_ADMIN_PASSWORD": "adm1n", "OWNCAST_STREAM_KEY": "k3y"}, stub)
        self.assertEqual(good.stdout.split(), ["-adminpassword", "adm1n", "-streamkey", "k3y"])
        for env in ({}, {"OWNCAST_ADMIN_PASSWORD": "{{secret:owncast-admin}}", "OWNCAST_STREAM_KEY": "k3y"}):
            with self.subTest(env=env):
                bad = self._launch("owncast", env, stub)
                self.assertNotEqual(bad.returncode, 0)
                self.assertIn("refusing", bad.stderr)

    def test_logins_come_from_generated_secrets(self) -> None:
        for app, key in (("owncast", "OWNCAST_ADMIN_PASSWORD"), ("owncast", "OWNCAST_STREAM_KEY"), ("tinyauth", "LOGIN_PASSWORD"),
                         ("minecraft-paper", "RCON_PASSWORD")):
            with self.subTest(app=app, key=key):
                self.assertRegex(PROFILES[app]["env_defaults"][key], SECRET_REF_RE.pattern)

    def test_victoria_metrics_and_radicale_set_their_login_at_start(self) -> None:
        for app, needle in (("victoria-metrics", "httpAuth"), ("radicale", "htpasswd")):
            with self.subTest(app):
                self.assertIn(needle, " ".join(PROFILES[app]["adapters"]["tier3_docker"]["command"]))


class TestImagesAndFolders(unittest.TestCase):
    def test_apps_with_saved_data_run_as_the_worker_account(self) -> None:
        # The worker owns the data folder; with every right dropped, any other account cannot write to it.
        for app in ("actual-budget", "audiobookshelf", "changedetection", "engineering-jupyter-lab", "grafana", "homepage-portal", "mealie", "nocodb",
                    "nodered-plc-lab", "obsidian-livesync", "pocket-id", "pocketbase", "prometheus", "radicale", "searxng", "spoolman", "tinyauth",
                    "unbound-dns", "victoria-metrics", "vikunja", "woodpecker-agent"):
            with self.subTest(app):
                self.assertIs(PROFILES[app]["adapters"]["tier3_docker"].get("run_as_worker_user"), True)

    def test_debian_13_packages_that_do_not_exist_stay_out(self) -> None:
        for app, raw in PROFILES.items():
            packages = ((raw.get("adapters") or {}).get("tier2_debian") or {}).get("apt") or []
            with self.subTest(app):
                self.assertFalse({"calculix-ccx", "kicad-cli"} & set(packages))

    def test_vhdl_lab_installs_a_compiler_for_cocotb(self) -> None:
        # cocotb publishes no ARM64 wheel, so pip compiles it on the phone (PCs get a wheel, which hides a missing compiler).
        self.assertLessEqual({"g++", "python3-dev"}, set(PROFILES["vhdl-fpga-lab"]["adapters"]["tier2_debian"]["apt"]))

    def test_velocity_is_told_its_port(self) -> None:
        # Its own default is 25565. The settings file with 25577 is a download that can fail, and Debian never gets it.
        raw = PROFILES["velocity-proxy"]
        port = str(raw["ports"][0]["internal"])
        self.assertEqual(raw["adapters"]["tier3_docker"]["command"][-2:], ["--port", port])
        self.assertTrue(raw["adapters"]["tier2_debian"]["start_cmd"].endswith(f"--port {port}"))
        self.assertIn("openjdk-25-jre-headless", raw["adapters"]["tier2_debian"]["apt"], "Velocity 4.4 does not start on Java 21")

    def test_calculix_download_is_pinned_and_verified(self) -> None:
        text = (REPO / "scripts" / "apps" / "install_calculix.sh").read_text(encoding="utf-8")
        self.assertRegex(text, r'MICROMAMBA_VERSION="[0-9.]+-[0-9]+"')
        self.assertEqual(len(set(re.findall(r'MM_SHA256="([0-9a-f]{64})"', text))), 2)
        self.assertLess(text.index("sha256sum -c"), text.index('"${TMP}" create'), "checked before it runs")


class TestArtemisStart(unittest.TestCase):
    """The data folder holds start scripts that name the program's folder, and the new image has another one."""

    def _start(self, profile_line: str | None) -> list[str]:
        command = PROFILES["activemq-artemis"]["adapters"]["tier3_docker"]["command"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("opt/artemis/bin/artemis", "docker-run.sh"):
                tool = root / name
                tool.parent.mkdir(parents=True, exist_ok=True)
                tool.write_text(f'#!/bin/sh\necho "{tool.name} $*" >> {root}/calls\n', encoding="utf-8")
                tool.chmod(0o755)
            instance = root / "instance"
            (instance / "etc").mkdir(parents=True)
            (instance / "bin").mkdir()
            if profile_line is not None:
                (instance / "etc" / "broker.xml").write_text("<configuration/>", encoding="utf-8")
                (instance / "etc" / "artemis.profile").write_text(profile_line, encoding="utf-8")
                (instance / "bin" / "artemis").write_text("#!/bin/sh\n", encoding="utf-8")
            script = command[1].replace("/opt/artemis/bin/artemis", f"{root}/opt/artemis/bin/artemis").replace(
                "/docker-run.sh", f"{root}/docker-run.sh")
            subprocess.run(["sh", "-c", script], cwd=instance, check=True, timeout=30)
            return (root / "calls").read_text(encoding="utf-8").splitlines()

    def test_an_instance_of_the_old_image_is_upgraded_once(self) -> None:
        self.assertEqual(self._start("ARTEMIS_HOME='/opt/activemq-artemis'\n"), ["artemis upgrade --silent .", "docker-run.sh run"])

    def test_other_starts_leave_the_instance_alone(self) -> None:
        self.assertEqual(self._start(None), ["docker-run.sh run"])
        self.assertEqual(self._start("ARTEMIS_HOME='/opt/artemis'\n"), ["docker-run.sh run"])


class TestFirstPassword(unittest.TestCase):
    """Apps with a public first login in their own code get a generated one, and an existing database is left alone."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _run(self, script: str, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["sh", str(REPO / "scripts" / "apps" / script), *args], env={"PATH": os.environ["PATH"], **env},
                              capture_output=True, text=True, timeout=30)

    def test_the_text_of_each_profile_is_replaced(self) -> None:
        users = [name for name, raw in PROFILES.items() if "first_password_start.sh" in json.dumps(raw)]
        self.assertEqual(users, ["babybuddy", "calibre-web", "grocy"])
        for name in users:
            _, _, old, new, init = PROFILES[name]["adapters"]["tier3_docker"]["command"]
            code = self.root / name
            code.write_text(f"before {old} after\nlast & line\n", encoding="utf-8")
            with self.subTest(name):
                self.assertEqual((init, PROFILES[name]["env_defaults"]["FIRST_PASSWORD"]), ("/init", "{{secret:%s}}" % name))
                for _ in range(2):  # a restart finds the changed file
                    done = self._run("first_password_start.sh", str(code), old, new, "echo", "started", FIRST_PASSWORD="s3cret")
                    self.assertEqual((done.returncode, done.stdout.splitlines()[-1]), (0, "started"), done.stderr)
                self.assertEqual(code.read_text(encoding="utf-8"), f"before {new} after\nlast & line\n")

    def test_it_refuses_to_start_with_the_public_login(self) -> None:
        code = self.root / "code"
        code.write_text("password=admin\n", encoding="utf-8")
        for text, password in (("password=admin", ""), ("password=admin", "{{secret:x}}"), ("moved elsewhere", "s3cret")):
            with self.subTest(text, password=password):
                done = self._run("first_password_start.sh", str(code), text, "env", "echo", "started", FIRST_PASSWORD=password)
                self.assertEqual((done.returncode, done.stdout), (1, ""))

    def test_kanboard_keeps_an_existing_database(self) -> None:
        (self.root / "data").mkdir()
        env = {"KANBOARD_APP_DIR": str(self.root)}
        self.assertEqual(self._run("kanboard_start.sh", "echo", "started", **env).returncode, 1)
        (self.root / "data" / "db.sqlite").write_text("mine", encoding="utf-8")
        self.assertEqual(self._run("kanboard_start.sh", "echo", "started", **env).stdout, "started\n")
        self.assertEqual((self.root / "data" / "db.sqlite").read_text(encoding="utf-8"), "mine")


if __name__ == "__main__":
    unittest.main()
