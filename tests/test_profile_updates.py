"""`pc apps update-pins`: bump image pins safely, touching nothing but the image text."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from phonecluster import cli, pin_updates, profile_updates
from phonecluster.profile_updates import apply_update, bump_kind, plan_updates, update_pins

REPO = Path(__file__).resolve().parent.parent


def _row(app: str, pinned: str, newest: str, *, kind: str = "image", status: str = "outdated", image: str = "") -> dict:
    return {"app": app, "kind": kind, "file": f"apps/{app}.json", "reference": image or f"example/{app}:{pinned}",
            "pinned": pinned, "newest": newest, "status": status, "note": ""}


class BumpKindTests(unittest.TestCase):
    def test_sizes(self):
        self.assertEqual(bump_kind("1.2.3", "1.2.4"), "patch")
        self.assertEqual(bump_kind("v1.2.3", "v1.3.0"), "minor")
        self.assertEqual(bump_kind("1.9.0", "2.0.0"), "major")
        self.assertEqual(bump_kind("0.31.0", "0.32.0"), "major")  # below 1.0 a minor bump may break things
        self.assertEqual(bump_kind("0.31.0", "0.31.2"), "patch")
        self.assertEqual(bump_kind("v5.1-ls376", "v5.1-ls380"), "rebuild")
        self.assertEqual(bump_kind("2.9.0-r0-ls195", "2.9.0-r0-ls199"), "rebuild")
        self.assertEqual(bump_kind("latest", "1.0.0"), "unknown")


class PlanTests(unittest.TestCase):
    def report(self):
        return {"results": [
            _row("web", "1.2.3", "1.2.9"),
            _row("db", "1.4.0", "2.0.0"),
            _row("ca", "0.31.0", "0.32.0"),
            _row("cache", "7.2.1", "7.2.1", status="current"),
            _row("tool", "1.0", "1.1", kind="installer"),
        ]}

    def test_minor_and_patch_only_by_default(self):
        plan = plan_updates(self.report())
        self.assertEqual([(i["app"], i["kind"], bool(i.get("skipped"))) for i in plan],
                         [("web", "patch", False), ("ca", "major", True), ("db", "major", True)])
        self.assertFalse(any(i.get("skipped") for i in plan_updates(self.report(), allow_major=True)))

    def test_only_and_exclude(self):
        self.assertEqual([i["app"] for i in plan_updates(self.report(), apps=["db"], allow_major=True)], ["db"])
        self.assertEqual([i["app"] for i in plan_updates(self.report(), exclude=["web"])], ["ca", "db"])


class ApplyTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        (self.root / "apps").mkdir()
        for name in ("healthchecks", "step-ca"):
            shutil.copy(REPO / "apps" / f"{name}.json", self.root / "apps" / f"{name}.json")

    def item(self, app: str, to: str) -> dict:
        data = json.loads((self.root / "apps" / f"{app}.json").read_text())
        image = data["adapters"]["tier3_docker"]["image"]
        return {"app": app, "file": f"apps/{app}.json", "image": image, "from": image.rsplit(":", 1)[1], "to": to}

    def test_only_the_image_text_changes(self):
        path = self.root / "apps" / "healthchecks.json"
        before = path.read_text()
        new = apply_update(self.root, self.item("healthchecks", "v5.1-ls399"))
        self.assertEqual(new, "lscr.io/linuxserver/healthchecks:v5.1-ls399")
        after = path.read_text()
        changed = [(a, b) for a, b in zip(before.splitlines(), after.splitlines()) if a != b]
        self.assertEqual(len(changed), 1)
        self.assertIn("v5.1-ls399", changed[0][1])
        self.assertEqual(len(before.splitlines()), len(after.splitlines()))
        old, now = json.loads(before), json.loads(after)
        now["adapters"]["tier3_docker"]["image"] = old["adapters"]["tier3_docker"]["image"]
        self.assertEqual(now, old)  # capabilities, env, mounts: all as they were

    def test_refuses_unsafe_rewrites(self):
        path = self.root / "apps" / "step-ca.json"
        data = json.loads(path.read_text())
        image = data["adapters"]["tier3_docker"]["image"]
        data["description"] = image  # the exact same value twice: which one is the pin is unclear
        path.write_text(json.dumps(data, indent=2) + "\n")
        before = path.read_text()
        with self.assertRaisesRegex(ValueError, "appears 2 times"):
            apply_update(self.root, self.item("step-ca", "0.31.2"))
        stale = {**self.item("healthchecks", "v5.1-ls399"), "image": "lscr.io/linuxserver/healthchecks:v1"}
        with self.assertRaisesRegex(ValueError, "changed since the check"):
            apply_update(self.root, stale)
        outside = {**self.item("healthchecks", "v5.1-ls399"), "file": "../healthchecks.json"}
        with self.assertRaisesRegex(ValueError, "not a profile"):
            apply_update(self.root, outside)
        self.assertEqual(path.read_text(), before)

    def test_update_pins_applies_the_safe_bumps_and_reports(self):
        hc = self.item("healthchecks", "v5.1-ls399")
        ca = self.item("step-ca", "1.0.0")
        report = {"apps_dir": str(self.root / "apps"), "results": [
            _row("healthchecks", hc["from"], "v5.1-ls399", image=hc["image"]),
            _row("step-ca", ca["from"], "1.0.0", image=ca["image"]),
            {"app": "broken", "kind": "image", "status": "error", "note": "registry down"},
        ]}
        with mock.patch.object(profile_updates, "check_pin_updates", return_value=report):
            dry = update_pins(self.root / "apps")
            self.assertEqual((dry["applied"], dry["planned"], dry["held_back"]), ([], ["healthchecks"], ["step-ca"]))
            res = update_pins(self.root / "apps", apply=True)
        self.assertEqual(res["applied"], ["healthchecks"])
        self.assertEqual(res["check_errors"], [{"app": "broken", "note": "registry down"}])
        self.assertIn("v5.1-ls399", (self.root / "apps" / "healthchecks.json").read_text())
        self.assertIn(ca["from"], (self.root / "apps" / "step-ca.json").read_text())  # major: held back
        text = profile_updates.render_text(res)
        self.assertIn("updated", text)
        self.assertIn("PHONECLUSTER_CONTAINER_APPS=healthchecks", text)
        self.assertIn("--allow-major", text)

    def test_cli_shows_the_plan_without_changing_anything(self):
        with mock.patch.object(profile_updates, "check_pin_updates", return_value={
                "apps_dir": str(self.root / "apps"),
                "results": [_row("healthchecks", "v5.1-ls376", "v5.1-ls399",
                                 image="lscr.io/linuxserver/healthchecks:v5.1-ls376")]}):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = cli.main(["apps", "update-pins", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["planned"], ["healthchecks"])
        self.assertIn("v5.1-ls376", (self.root / "apps" / "healthchecks.json").read_text())


class FasterCheckTests(unittest.TestCase):
    """Only the pins being updated are looked up, and a dry run followed by --apply looks up once."""

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        (self.root / "apps").mkdir()
        for name in ("healthchecks", "step-ca", "duplicati"):
            shutil.copy(REPO / "apps" / f"{name}.json", self.root / "apps" / f"{name}.json")
        self.fetched: list[str] = []

        def fake_fetch(_http, key, _token):
            self.fetched.append("|".join(key))
            if "duplicati" in key[2]:
                return pin_updates.SourceError("registry timed out")
            return ["v5.1-ls376", "v5.1-ls399", "0.31.0", "0.31.2"]

        patcher = mock.patch.object(pin_updates, "_fetch", side_effect=fake_fetch)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_only_the_chosen_apps_images_are_looked_up(self):
        report = pin_updates.check_pin_updates(self.root / "apps", kinds=("image",), apps=["step-ca"])
        self.assertEqual(self.fetched, ["registry|docker.io|smallstep/step-ca"])
        self.assertEqual([r["app"] for r in report["results"]], ["step-ca"])
        self.fetched.clear()
        pin_updates.check_pin_updates(self.root / "apps", kinds=("image",), exclude=["step-ca", "duplicati"])
        self.assertEqual(self.fetched, ["registry|lscr.io|linuxserver/healthchecks"])

    def test_the_cache_answers_a_second_run_including_failed_sources(self):
        cache_path = self.root / "cache" / "image-tags.json"
        first = update_pins(self.root / "apps", cache=profile_updates.TagCache(cache_path))
        self.assertEqual(len(self.fetched), 3)
        self.fetched.clear()
        second = update_pins(self.root / "apps", apply=True, cache=profile_updates.TagCache(cache_path))
        self.assertEqual(self.fetched, [])  # nothing asked again, not even the source that failed
        self.assertEqual(first["planned"], second["applied"])
        self.assertEqual(second["check_errors"], [{"app": "duplicati", "note": "registry timed out"}])

    def test_an_old_or_broken_cache_is_ignored(self):
        cache_path = self.root / "image-tags.json"
        cache_path.write_text(json.dumps({"saved_at": 1000, "tags": {"registry|docker.io|smallstep/step-ca": ["9.9.9"]}}))
        self.assertEqual(dict(profile_updates.TagCache(cache_path, now=1000 + 7 * 3600)), {})  # older than 6 hours
        self.assertEqual(len(profile_updates.TagCache(cache_path, now=1000 + 60)), 1)
        cache_path.write_text("{not json")
        self.assertEqual(dict(profile_updates.TagCache(cache_path)), {})
        self.assertEqual(dict(profile_updates.TagCache(cache_path, ttl_sec=0, now=1000)), {})  # --refresh


if __name__ == "__main__":
    unittest.main()
