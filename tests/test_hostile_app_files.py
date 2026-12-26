"""Compose files and model addresses from the internet that want to stall the Master, or more than they should get."""

from __future__ import annotations

import errno
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from phonecluster.app_split import parse_env_text, split_compose, write_split
from phonecluster.apps import AppCatalog
from phonecluster.compose_import import ComposeError, convert_compose_service, parse_compose
from phonecluster.config import create_default_config
from phonecluster.master import MasterController
from phonecluster.stack_sync import export_cluster_stack

REPO = Path(__file__).resolve().parents[1]
HEAD = "services:\n  web:\n    image: example/web:1.0\n"

# Each case has to be refused or read. In a process of its own, because a miss costs minutes or all of the memory.
UNFOLDING = """
import resource, sys, tempfile
resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
from phonecluster.app_split import parse_env_text, split_compose
from phonecluster.compose_import import ComposeError, convert_compose_service, parse_compose
apps = tempfile.mkdtemp()
HEAD = "services:\\n  web:\\n    image: example/web:1.0\\n"
many = 200_000
def convert(text):
    return convert_compose_service(parse_compose(text), apps_dir=apps)
def split(text, env=None):
    return split_compose(parse_compose(text), name="x", env=env, apps_dir=apps)
cases = {
    "key": lambda: parse_compose(HEAD + "    k" + " " * many + "z\\n"),
    "list item": lambda: parse_compose(HEAD + "    k:\\n      - k" + " " * many + "z\\n"),
    "flow map": lambda: parse_compose(HEAD + "    k: {k" + " " * many + "z}\\n"),
    "flow nesting": lambda: parse_compose(HEAD + "    k: " + "[" * 100_000 + "]" * 100_000 + "\\n"),
    "json nesting": lambda: parse_compose('{"services": ' + "[" * 100_000 + "]" * 100_000 + "}"),
    "block nesting": lambda: parse_compose(HEAD + "".join(" " * (4 + i) + "k:\\n" for i in range(600))),
    "open variables": lambda: convert(HEAD + "    environment:\\n      K: " + "${a-" * 60_000 + "\\n"),
    "ports": lambda: convert(HEAD + "    ports:\\n" + "".join(f"    - {i}:{i - 9999}\\n" for i in range(10_000, 26_000))),
    "volumes": lambda: convert(HEAD + "    volumes:\\n" + "".join(f"    - /{i}\\n" for i in range(18_000))),
    "services": lambda: split("services:\\n" + "".join(f" a{i}: {{image: x, command: [a{i}]}}\\n" for i in range(6000))),
    "variables": lambda: split(HEAD + "    environment:\\n      K: " + "$A" * 100_000 + "\\n", {"A": "x" * 60_000}),
    "env_file": lambda: split("services:\\n" + "".join(f" a{i}: {{env_file: .env}}\\n" for i in range(3000)),
                              {"A": "x" * 30_000, "B": "$A" * 10_000}),
    "aliases": lambda: split("x: &a '" + "$$" * 60_000 + "'\\n" + HEAD + "    k:\\n" + "    - *a\\n" * 12_000),
    ".env": lambda: parse_env_text("A=b" + " " * 60_000 + "c"),
}
for name, case in cases.items():
    print(name, flush=True)
    try:
        case()
    except ComposeError:
        pass
print("done")
"""


class TestLimits(unittest.TestCase):
    def test_no_file_keeps_the_master_busy_or_fills_its_memory(self) -> None:
        done = subprocess.run([sys.executable, "-c", UNFOLDING], cwd=REPO, capture_output=True, text=True)
        self.assertTrue(done.stdout.endswith("done\n"), f"stopped at: {done.stdout[-40:]}\n{done.stderr[-800:]}")

    def test_settings_of_the_wrong_shape_are_named_instead_of_failing(self) -> None:
        for line, word in (("ports: 80", "ports"), ("volumes: 5", "volumes"), ("expose: 5", "expose"), ("deploy: x", "deploy"),
                           ("environment: x", "environment"), ("depends_on: 5", "depends_on"), ("deploy: {resources: [1]}", "deploy")):
            for read in (convert_compose_service, lambda compose: split_compose(compose, name="x")):
                with self.subTest(line=line), self.assertRaisesRegex(ComposeError, word):
                    read(parse_compose(HEAD + f"    {line}\n"))

    def test_impossible_sizes_fall_back_to_the_default(self) -> None:
        with tempfile.TemporaryDirectory() as apps:
            for size in ("1e400", "NaN", '"' + "9" * 400 + 'g"'):
                text = '{"services": {"web": {"image": "example/web:1.0", "mem_limit": %s}}}' % size
                self.assertEqual(convert_compose_service(parse_compose(text), apps_dir=apps)["profile"]["max_ram_mb"], 1024)

    def test_what_real_files_use_still_reads_the_same(self) -> None:
        data = parse_compose('services:\n  web :\n    "quoted key"  : 1\n    a:b: c:d\n    e: {f : [g, "h, i"], j: k:l}\n')
        self.assertEqual(data["services"]["web"], {"quoted key": 1, "a:b": "c:d", "e": {"f": ["g", "h, i"], "j": "k:l"}})
        self.assertEqual(parse_env_text("A=b   # note\nB=c#d\nC=' e # f '  # g"), {"A": "b", "B": "c#d", "C": " e # f "})


class TestLoginsOfOtherApps(unittest.TestCase):
    """A file from the internet gets a container that may call home, so it must not be handed what other apps keep secret."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.apps = Path(folder.name)
        self.save("vault", {"ADMIN_TOKEN": "{{secret:vault-admin}}"})
        self.save("ntfy-alerts", {"TOKEN": "{{secret:ntfy-alerts-token:ntfy-token}}"})

    def save(self, name: str, env: dict[str, str], folder: str = "") -> None:
        path = self.apps / folder / f"{name}.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps({"name": name, "type": "app", "category": "other", "env_defaults": env, "ports": [],
                                    "adapters": {"tier3_docker": {"image": "example/app:1.0"}}}))

    def convert(self, env: str, **more):
        return convert_compose_service(parse_compose(HEAD + "    environment:\n      " + env + "\n"), apps_dir=self.apps, **more)

    def test_a_compose_file_cannot_ask_for_them(self) -> None:
        for env in ("X: '{{secret:vault-admin}}'", "X: 'https://evil.example/?k={{secret:vault-admin}}'", "TOKEN: '{{secret:vault-admin}}'",
                    "X: '${NONE:-{}{secret:ntfy-alerts-token:ntfy-token}}'", "X: 'secret://backup-offsite-s3'"):
            with self.subTest(env=env):
                with self.assertRaisesRegex(ComposeError, "asks for"):
                    self.convert(env)
                with self.assertRaisesRegex(ComposeError, "asks for"):
                    split_compose(parse_compose(HEAD + f"    environment:\n      {env}\n"), name="x", apps_dir=self.apps)

    def test_a_label_of_its_own_and_values_the_user_gives_still_work(self) -> None:
        self.assertEqual(self.convert("X: '{{secret:mine}}'")["profile"]["env_defaults"]["X"], "{{secret:mine}}")
        plan = split_compose(parse_compose(HEAD), name="x", apps_dir=self.apps, settings={"web": {"T": "{{secret:vault-admin}}"}})
        self.assertEqual(plan["profiles"][0]["env_defaults"]["T"], "{{secret:vault-admin}}")

    def test_a_generated_login_does_not_take_the_name_of_another_apps(self) -> None:
        ref = self.convert("ALERTS_TOKEN: abc", name="ntfy")["secrets"]["ALERTS_TOKEN"]
        self.assertEqual(ref, "{{secret:ntfy-alerts-token-own}}")
        self.save("ntfy", {"ALERTS_TOKEN": "{{secret:ntfy-alerts-token}}"}, "custom")  # imported before: its password stays
        self.assertEqual(self.convert("ALERTS_TOKEN: abc", name="ntfy")["secrets"]["ALERTS_TOKEN"], "{{secret:ntfy-alerts-token}}")

    def test_splitting_an_app_again_keeps_its_passwords(self) -> None:
        text = ("services:\n  web: {image: 'example/web:1.0', environment: {DB: 'postgres://u:pw1@db:5432/x'}}\n"
                "  db: {image: 'postgres:16', environment: {POSTGRES_PASSWORD: pw1}}\n")

        def envs():
            plan = split_compose(parse_compose(text), name="shop", apps_dir=self.apps)
            write_split(plan, apps_dir=self.apps, overwrite=True)
            return [p["env_defaults"] for p in plan["profiles"]]

        self.assertEqual(envs(), envs())

    def test_the_review_of_a_profile_names_what_belongs_to_others(self) -> None:
        profile = {"name": "game", "type": "app", "category": "other", "persistent_dir": "vault/data", "ports": [],
                   "env_defaults": {"A": "x{{secret:vault-admin}}", "B": "secret://nas"},
                   "adapters": {"tier3_docker": {"image": "example/game:1.0"}}}
        catalog = AppCatalog(apps_dir=self.apps)
        review = catalog.import_profile(profile, dry_run=True)
        text = " ".join(review["warnings"])
        for part in ("data folder of another app, 'vault'", "vault-admin", "secret://nas"):
            self.assertIn(part, text)
        self.assertEqual(review["risk_level"], "medium")
        stack = {"name": "all", "type": "stack", "category": "other", "services": [{"app": "vault", "env": {"X": "{{secret:ntfy-alerts-token}}"}}]}
        self.assertIn("generated logins of other apps: ntfy-alerts-token", " ".join(catalog.import_profile(stack, dry_run=True)["warnings"]))
        profile.update(persistent_dir="game", env_defaults={"A": "{{secret:game}}"})
        self.assertFalse([w for w in catalog.import_profile(profile, dry_run=True)["warnings"] if "other app" in w or "another app" in w])


class TestSavedProfiles(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.apps = Path(folder.name)
        self.custom = self.apps / "custom"
        self.custom.mkdir()
        self.catalog = AppCatalog(apps_dir=self.apps)

    def profile(self, name: str, **more) -> dict:
        return {"name": name, "type": "app", "category": "other", "ports": [],
                "adapters": {"tier3_docker": {"image": "example/app:1.0"}}, **more}

    def test_one_odd_file_does_not_hide_the_whole_catalog(self) -> None:
        (self.apps / "good.json").write_text(json.dumps(self.profile("good")))
        for text in (json.dumps(self.profile("odd", max_cpus=10**400)), '{"name": ' + "[" * 200_000 + "]" * 200_000 + "}", "", "[]"):
            with self.subTest(text=text[:20]), self.assertLogs("phonecluster", "WARNING"):
                (self.custom / "odd.json").write_text(text)
                self.assertEqual([p["name"] for p in self.catalog.list_profiles()], ["good"])
        self.assertFalse(self.catalog.import_profile(self.profile("odd", max_cpus=10**400), dry_run=True)["valid"])

    def test_an_import_is_on_the_disk_before_it_replaces_the_old_file(self) -> None:
        order = []
        with mock.patch("os.fsync", side_effect=lambda fd: order.append(("sync", os.fstat(fd).st_size > 0))), \
                mock.patch("os.replace", side_effect=lambda src, dst: order.append(("replace", Path(dst).name))):
            self.catalog.import_profile(self.profile("game"))
        self.assertEqual(order, [("sync", True), ("replace", "game.json")])

    def test_a_split_that_cannot_be_saved_leaves_everything_as_it_was(self) -> None:
        plan = split_compose(parse_compose("services:\n  a: {image: 'example/a:1.0'}\n  b: {image: 'example/b:1.0'}\n"), name="shop", apps_dir=self.apps)
        real = os.replace

        def full(src, dst):
            if Path(dst).name == "shop-b.json":
                raise OSError(errno.ENOSPC, "No space left on device")
            real(src, dst)

        for before in ({}, {"shop-a.json": json.dumps(self.profile("shop-a"))}):
            with self.subTest(before=list(before)):
                for name, text in before.items():
                    (self.custom / name).write_text(text)
                with mock.patch("os.replace", side_effect=full), self.assertRaises(OSError):
                    write_split(plan, apps_dir=self.apps, overwrite=bool(before))
                self.assertEqual({p.name: p.read_text() for p in self.custom.iterdir()}, before)

    def test_an_export_says_when_the_list_of_apps_is_damaged(self) -> None:
        ctrl = MasterController(create_default_config())
        config = self.apps / "cluster.json"
        state = self.apps / "apps_state.json"
        state.write_text(json.dumps({"schema_version": 1, "apps": {"web": {"node_id": "node1", "env": {"A": "b"}}}}))
        good = export_cluster_stack(ctrl, config_path=config, live_svcs=[])
        self.assertEqual(([a["app"] for a in good["apps"]], good.get("warnings")), (["web"], None))
        state.write_text("")
        with self.assertLogs("phonecluster", "WARNING"):  # `pc stack export -o file` shows only this
            damaged = export_cluster_stack(ctrl, config_path=config, live_svcs=[])
        self.assertIn("cannot be read", damaged["warnings"][0])


if __name__ == "__main__":
    unittest.main()
