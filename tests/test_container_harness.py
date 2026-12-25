"""Always-on checks for the real-container test harness (tests/container_apps.py) itself."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import container_apps as ca  # noqa: E402

REPO = Path(__file__).resolve().parent.parent


class TestSpecs(unittest.TestCase):
    def test_every_spec_matches_a_catalog_app_and_its_adapters(self) -> None:
        adapter_for = {3: "tier3_docker", 2: "tier2_debian"}
        for app, spec in ca.SPECS.items():
            with self.subTest(app=app):
                profile = ca.load_profile(app)
                self.assertEqual(profile["name"], app)
                self.assertTrue(spec.tiers, "a spec needs at least one tier")
                for tier in spec.tiers:
                    self.assertIn(adapter_for[tier], profile["adapters"], f"{app} has no {adapter_for[tier]} adapter")
                if spec.needs:
                    self.assertIn(spec.needs, ca.SPECS)
                    self.assertIn(3, ca.SPECS[spec.needs].tiers)
                for port in spec.ready or ():
                    self.assertIn(port, {int(p["internal"]) for p in profile.get("ports") or []})
                if spec.tier2_refusal:
                    self.assertIn(2, spec.tiers, "a Tier 2 refusal needs Tier 2 in the spec")
                    script = profile["adapters"]["tier2_debian"].get("install_script", "")
                    self.assertIn(spec.tier2_refusal, (REPO / script).read_text(encoding="utf-8"),
                                  "the refusal message must come from the app's own Tier 2 installer")

    def test_master_payload_resolves_secrets_and_ships_the_install_script(self) -> None:
        for app in ca.SPECS:
            profile = ca.load_profile(app)
            for adapter in ("tier3_docker", "tier2_debian"):
                if adapter not in profile["adapters"]:
                    continue
                with self.subTest(app=app, adapter=adapter):
                    payload = ca.master_payload(profile, adapter)
                    self.assertNotIn("{{secret", json.dumps(payload["env"]))
                    if profile["adapters"][adapter].get("install_script"):
                        self.assertTrue(payload["_install_script_content"])


class TestSelection(unittest.TestCase):
    def test_profile_and_script_changes_pick_their_apps(self) -> None:
        self.assertEqual(ca.apps_for_paths(["apps/filebrowser.json", "README.md"]), ["filebrowser"])
        self.assertEqual(ca.apps_for_paths(["scripts/apps/install_adguard.sh"]), ["adguard-home"])
        self.assertEqual(ca.apps_for_paths(["docs/SECURITY.md", "README.md"]), [])
        self.assertEqual(ca.apps_for_paths(["apps/grafana.json"]), ["grafana"])

    def test_an_app_another_one_needs_also_tests_the_dependent(self) -> None:
        self.assertEqual(ca.apps_for_paths(["apps/devops-forgejo.json"]), ["devops-forgejo", "forgejo-runner"])

    def test_core_changes_test_everything(self) -> None:
        for path in ("phonecluster/apps.py", "phonecluster/supervisor.py", "tests/container_apps.py", "tests/container_shim/docker",
                     "tests/test_container_apps.py", ".github/workflows/container-tests.yml"):
            with self.subTest(path=path):
                self.assertIsNone(ca.apps_for_paths([path]))

    def test_environment_picks_apps_and_tiers(self) -> None:
        env = {ca.APPS_ENV: "filebrowser,homebox", ca.TIERS_ENV: "3,2"}
        with mock.patch.dict(os.environ, env):
            self.assertEqual(ca.selected_cases(), [("filebrowser", 3), ("filebrowser", 2), ("homebox", 3)])
        with mock.patch.dict(os.environ, {ca.APPS_ENV: "no-such-app"}), self.assertRaises(ValueError):
            ca.selected_cases()
        with mock.patch.dict(os.environ, {ca.TIERS_ENV: "1"}), self.assertRaises(ValueError):
            ca.selected_cases()
        with mock.patch.dict(os.environ, {ca.APPS_ENV: "homebox", ca.TIERS_ENV: "2"}):
            with self.assertRaisesRegex(ValueError, "No container checks match"):
                ca.selected_cases()


class TestShards(unittest.TestCase):
    """The ARM64 job is split into shards; together they must run exactly what one job would."""

    def assert_same_cases(self, apps: str, tiers: str) -> list[list[str]]:
        want = ca.pick_cases(apps, tiers)
        shards = ca.split_into_shards(want)
        # Read each shard back the way its CI job does.
        got = [case for shard in shards for case in ca.pick_cases(",".join(shard), tiers)]
        self.assertEqual(sorted(got), sorted(want))
        self.assertEqual(len(got), len(set(got)), "no app may be tested twice")
        self.assertEqual(shards, ca.split_into_shards(want), "the split must not change between runs")
        return shards

    def test_shards_cover_every_app_exactly_once(self) -> None:
        arm64 = ",".join(ca.filter_apps_for_arch(sorted(ca.SPECS), arch="arm64"))
        for apps in ("all", arm64):
            for tiers in ("3,2", "3", "2"):
                with self.subTest(apps=apps[:20], tiers=tiers):
                    self.assert_same_cases(apps, tiers)
        self.assertEqual(len(self.assert_same_cases(arm64, "3,2")), ca.MAX_SHARDS)

    def test_small_selections_use_one_shard(self) -> None:
        for apps in ("grafana", "filebrowser,homebox,grafana"):
            for tiers in ("3,2", "3"):
                with self.subTest(apps=apps, tiers=tiers):
                    self.assertEqual(len(self.assert_same_cases(apps, tiers)), 1)
        self.assertEqual(self.assert_same_cases("filebrowser,homebox", "2"), [["filebrowser"]])

    def test_whole_templates_can_be_picked(self) -> None:
        names = ca.spread_templates()
        self.assertGreaterEqual(len(names), 300)
        arm = ca.filter_apps_for_arch(names, arch="arm64")
        self.assertEqual(ca.pick_cases("grafana,quiz-night-stack", "3,2")[-1], ("quiz-night-stack", 3), "templates only on Tier 3")
        shards = ca.split_into_shards(ca.pick_cases(",".join(arm), "3"))
        self.assertEqual(sorted(name for shard in shards for name in shard), sorted(arm))
        self.assertLessEqual(len(shards), ca.MAX_TEMPLATE_SHARDS)
        with self.assertRaises(ValueError):
            ca.pick_cases("no-such-stack", "3")

    def test_shards_take_about_equally_long(self) -> None:
        cases = ca.pick_cases("all", "3,2")
        seconds = ca.expected_seconds(cases)
        self.assertEqual(set(seconds), {app for app, _tier in cases})
        loads = [sum(seconds[app] for app in shard) for shard in ca.split_into_shards(cases)]
        self.assertLessEqual(max(loads) - min(loads), max(seconds.values()))

    def test_slow_apps_exist(self) -> None:
        self.assertEqual(set(ca.SLOW_APP_SEC) - set(ca.SPECS), set())

    def test_command_prints_the_matrix_and_refuses_what_a_test_run_would(self) -> None:
        def shards(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run([sys.executable, str(REPO / "tests" / "container_apps.py"), "shards", *args],
                                  capture_output=True, text=True)

        self.assertEqual(json.loads(shards("homebox,grafana", "3").stdout), [{"part": 1, "apps": "grafana,homebox"}])
        for args in (("no-such-app", "3"), ("homebox", "2"), ("homebox", "1")):
            with self.subTest(args=args):
                res = shards(*args)
                self.assertEqual((res.returncode, res.stdout), (1, ""))


    @unittest.skipIf(os.name != "posix", "the workflow step is a POSIX shell script")
    def test_the_summary_job_passes_only_when_every_shard_passed(self) -> None:
        workflow = (REPO / ".github" / "workflows" / "container-tests.yml").read_text(encoding="utf-8")
        job = workflow.split("\n  containers:\n", 1)[1].split("\n  containers-amd64:\n", 1)[0]
        self.assertIn("    name: ARM64 containers\n", job, "branch protection may refer to this name")
        self.assertIn("    needs: [pick-arm64, shards-arm64]\n    if: always()\n", job)
        script = textwrap.dedent(job.split("        run: |\n", 1)[1])
        results = ("success", "failure", "cancelled", "skipped", "")
        passed = {(picked, tested, shards) for picked in results for tested in results for shards in ("[]", "[{}]", "")
                  if subprocess.run(["bash", "-e", "-c", script], capture_output=True,
                                    env={**os.environ, "PICKED": picked, "TESTED": tested, "SHARDS": shards}).returncode == 0}
        self.assertEqual({case for case in passed if case[1] != "success"}, {("success", "skipped", "[]")})
        self.assertEqual({case[0] for case in passed}, {"success"})


@unittest.skipIf(os.name != "posix", "the shim is a POSIX shell script")
class TestPodmanShim(unittest.TestCase):
    def run_shim(self, *args: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "podman"
            fake.write_text('#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done\n', encoding="utf-8")
            fake.chmod(0o755)
            env = {**os.environ, "PATH": f"{tmp}{os.pathsep}{os.environ.get('PATH', '')}", "PHONECLUSTER_SHIM_IMAGE_USER": "1000"}
            res = subprocess.run(["sh", str(ca.SHIM_DIR / "docker"), *args], capture_output=True, text=True, env=env, check=True)
        return res.stdout.splitlines()

    def test_run_maps_the_worker_like_a_phone(self) -> None:
        me = f"{os.getuid()}:{os.getgid()}"
        argv = self.run_shim("run", "-d", "--name", "pc-app-x", "--user", me, "-e", "A=b c", "image:1", "cmd")
        self.assertEqual(argv[:10], ["run", "--userns=keep-id:uid=32011,gid=32011", "--user", "1000", "--passwd=false",
                                     "--pull=never", "--security-opt", "label=disable", "-d", "--name"])
        self.assertEqual(argv[argv.index("32011:32011") - 1], "--user", "the worker's own --user becomes uid 32011")
        self.assertNotIn(me, argv)
        self.assertIn("A=b c", argv, "arguments with spaces must survive intact")
        self.assertEqual(argv[-2:], ["image:1", "cmd"])

    def test_temporary_folders_cannot_run_code_unless_the_profile_says_so(self) -> None:
        for spec, seen in (("/tmp:rw,nosuid,nodev", "/tmp:rw,nosuid,nodev,noexec"), ("/tmp", "/tmp:noexec"),
                           ("/tmp:rw,exec", "/tmp:rw,exec"), ("/tmp:rw,noexec", "/tmp:rw,noexec")):
            argv = self.run_shim("run", "--tmpfs", spec, "image:1")
            self.assertEqual(argv[argv.index("--tmpfs") + 1], seen)

    def test_other_commands_pass_through(self) -> None:
        self.assertEqual(self.run_shim("rm", "-f", "pc-app-x"), ["rm", "-f", "pc-app-x"])

    def test_shim_is_executable(self) -> None:
        self.assertTrue(os.access(ca.SHIM_DIR / "docker", os.X_OK))


class TestHelpers(unittest.TestCase):
    def test_podman_qualifies_short_image_names(self) -> None:
        podman, docker = ca.Engine("podman"), ca.Engine("docker")
        self.assertEqual(podman.qualified("caddy:2.8.4-alpine"), "docker.io/library/caddy:2.8.4-alpine")
        self.assertEqual(podman.qualified("adguard/adguardhome:v1"), "docker.io/adguard/adguardhome:v1")
        self.assertEqual(podman.qualified("ghcr.io/kiwix/kiwix-serve:3.7.0"), "ghcr.io/kiwix/kiwix-serve:3.7.0")
        self.assertEqual(docker.qualified("caddy:2.8.4-alpine"), "caddy:2.8.4-alpine")

    def test_permission_errors_are_found_case_insensitively(self) -> None:
        self.assertEqual(ca.permission_errors("open /data/x: Permission denied\nok"), ["permission denied"])
        self.assertEqual(ca.permission_errors("all good"), [])
        # whole words only (itzg/minecraft-server unpacks failureaccess-1.0.1.jar)
        self.assertEqual(ca.permission_errors("Unpacking com/google/guava/failureaccess/1.0.1/failureaccess-1.0.1.jar"), [])
        self.assertEqual(ca.permission_errors("open(): EACCES (13)"), ["eacces"])
        # benign sudo audit-socket notice when CAP_AUDIT_WRITE is dropped (e.g. crafty-controller)
        self.assertEqual(ca.permission_errors("sudo: unable to send audit message: Operation not permitted\n"), [])
        # real filesystem Operation not permitted must still fail
        self.assertEqual(ca.permission_errors("chown: /data: Operation not permitted"), ["operation not permitted"])

    def test_arch_filtering_separates_arm64_and_amd64_apps(self) -> None:
        self.assertTrue(ca.app_supports_arch("flowise", arch="arm64"))
        self.assertFalse(ca.app_supports_arch("bambustudio", arch="arm64"))
        self.assertTrue(ca.app_supports_arch("bambustudio", arch="amd64"))
        self.assertEqual(
            ca.filter_apps_for_arch(["flowise", "bambustudio", "steam-cs2"], arch="arm64"),
            ["flowise"],
        )
        self.assertEqual(
            ca.filter_apps_for_arch(["flowise", "bambustudio", "steam-cs2"], arch="amd64", exclusive=True, skip_steam=True),
            ["bambustudio"],
        )
        self.assertEqual(
            ca.filter_apps_for_arch(["flowise", "bambustudio", "steam-cs2"], arch="amd64", exclusive=True, skip_steam=False),
            ["bambustudio", "steam-cs2"],
        )

    def test_ensure_image_retries_transient_rate_limits_but_not_missing_manifests(self) -> None:
        eng = ca.Engine("docker")
        calls: list[tuple[str, ...]] = []

        def fake_cli(*args: str, timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
            calls.append(args)
            if args[:2] == ("image", "inspect"):
                return subprocess.CompletedProcess(list(args), 1, "", "")
            if len(calls) == 2:
                return subprocess.CompletedProcess(list(args), 1, "", "toomanyrequests: You have reached your pull rate limit")
            return subprocess.CompletedProcess(list(args), 0, "Pulled", "")

        with mock.patch.object(eng, "cli", side_effect=fake_cli), mock.patch.object(ca.time, "sleep") as sleep_mock:
            eng.ensure_image("lscr.io/linuxserver/prowlarr:3.1.0.5799-ls172")
        self.assertEqual(len(calls), 3)
        sleep_mock.assert_called_once()

        calls.clear()

        def fake_throttled(*args: str, timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
            calls.append(args)
            if args[:2] == ("image", "inspect"):
                return subprocess.CompletedProcess(list(args), 1, "", "")
            if len(calls) == 2:
                return subprocess.CompletedProcess(
                    list(args), 1, "", "error from registry: retry-after: 1.204609ms, allowed: 44000/minute")
            return subprocess.CompletedProcess(list(args), 0, "Pulled", "")

        with mock.patch.object(eng, "cli", side_effect=fake_throttled), mock.patch.object(ca.time, "sleep") as sleep_mock:
            eng.ensure_image("lscr.io/linuxserver/azahar:2127.1-ls54")
        self.assertEqual(len(calls), 3)
        sleep_mock.assert_called_once()

        calls.clear()

        def fake_missing_manifest(*args: str, timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
            calls.append(args)
            if args[:2] == ("image", "inspect"):
                return subprocess.CompletedProcess(list(args), 1, "", "")
            return subprocess.CompletedProcess(list(args), 1, "", "no matching manifest for linux/arm64/v8")

        with mock.patch.object(eng, "cli", side_effect=fake_missing_manifest), mock.patch.object(ca.time, "sleep") as sleep_mock:
            with self.assertRaisesRegex(RuntimeError, "no matching manifest"):
                eng.ensure_image("teamspeak:3.13.9")
        self.assertEqual(len(calls), 2)
        sleep_mock.assert_not_called()

    def test_a_removed_container_leaves_no_unnamed_volume(self) -> None:
        eng = ca.Engine("podman")
        with mock.patch.object(eng, "cli") as cli:
            eng.remove("pc-app-check")
        self.assertEqual(cli.call_args.args, ("rm", "-f", "-v", "pc-app-check"))


if __name__ == "__main__":
    unittest.main()
