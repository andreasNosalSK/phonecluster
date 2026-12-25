"""The saved catalog summary behind `pc apps list` and `pc apps search` never shows an old or wrong catalog."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phonecluster import apps, catalog_index, cli
from phonecluster.apps import AppCatalog


def _profile(name: str, description: str = "first text", **extra: object) -> dict:
    return {"name": name, "description": description, "category": "media", "type": "app", "mode": "toolchain",
            "adapters": {"tier2_debian": {"packages": ["curl"]}}, **extra}


class CatalogIndexTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.apps_dir = self.root / "apps"
        self.apps_dir.mkdir()
        env = mock.patch.dict(os.environ, {"XDG_CACHE_HOME": str(self.root / "cache")})
        env.start()
        self.addCleanup(env.stop)
        settle = mock.patch.object(catalog_index, "SETTLE_SEC", -60.0)  # test files are always new
        settle.start()
        self.addCleanup(settle.stop)
        self._write("alpha")
        self._write("beta")

    def _write(self, name: str, folder: str = "", **fields: object) -> Path:
        path = self.apps_dir / folder / f"{name}.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(_profile(name, **fields)), encoding="utf-8")
        return path

    def _browse(self) -> tuple[dict[str, str], bool]:
        """What a new `pc` process would list, and whether it had to read the catalog for it."""
        apps._PROFILE_CACHE.clear()
        real = AppCatalog.list_profiles
        with mock.patch.object(AppCatalog, "list_profiles", autospec=True, side_effect=real) as read:
            rows = catalog_index.browse_profiles(self.apps_dir)
        return {r["name"]: r["description"] for r in rows}, read.called

    def test_second_command_does_not_read_the_catalog(self) -> None:
        first = self._browse()
        self.assertEqual(first, ({"alpha": "first text", "beta": "first text"}, True))
        self.assertEqual(self._browse(), (first[0], False))
        self.assertEqual(stat.S_IMODE(catalog_index.index_path().stat().st_mode), 0o600)

    def test_every_change_is_seen(self) -> None:
        self._browse()
        path = self.apps_dir / "alpha.json"
        before = path.stat()
        # In place, same length, and the old modification time put back.
        with path.open("r+", encoding="utf-8") as fh:
            text = fh.read().replace("first text", "other text")
            fh.seek(0)
            fh.write(text)
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertEqual(self._browse(), ({"alpha": "other text", "beta": "first text"}, True))
        self._write("mine", "custom")
        self.assertEqual(self._browse(), ({"alpha": "other text", "beta": "first text", "mine": "first text"}, True))
        self._write("beta", "custom", description="my own beta")
        self.assertEqual(self._browse(), ({"alpha": "other text", "beta": "my own beta", "mine": "first text"}, True))
        path.unlink()
        self.assertEqual(self._browse(), ({"beta": "my own beta", "mine": "first text"}, True))
        self.assertFalse(self._browse()[1])

    def test_a_new_phonecluster_version_reads_the_catalog_again(self) -> None:
        self._browse()
        real = catalog_index._fingerprint
        folders: list[tuple[Path, str]] = []
        with mock.patch.object(catalog_index, "_fingerprint", side_effect=lambda *f: folders.extend(f) or real(*f)):
            self.assertFalse(self._browse()[1])
        self.assertIn((Path(catalog_index.__file__).resolve().parent, ".py"), folders)

    def test_files_changed_just_now_are_not_summarised_yet(self) -> None:
        with mock.patch.object(catalog_index, "SETTLE_SEC", 60.0):
            self._browse()
        self.assertFalse(catalog_index.index_path().exists())

    def test_a_broken_profile_is_reported_every_time(self) -> None:
        (self.apps_dir / "custom").mkdir()
        (self.apps_dir / "custom" / "broken.json").write_text("{", encoding="utf-8")
        for _ in range(2):
            with self.assertLogs("phonecluster.apps", "WARNING") as logs:
                self.assertEqual(sorted(self._browse()[0]), ["alpha", "beta"])
            self.assertIn("broken.json", logs.output[0])

    def test_an_unusable_summary_or_folder_does_no_harm(self) -> None:
        self._browse()
        for content in ("", "[]", "{\"key\": 1}", "\udcff"):
            catalog_index.index_path().write_bytes(content.encode("utf-8", "surrogateescape"))
            self.assertEqual(self._browse(), ({"alpha": "first text", "beta": "first text"}, True))
        (self.root / "file").write_text("")
        with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": str(self.root / "file")}):  # cannot be created
            self.assertEqual(len(self._browse()[0]), 2)
            self.assertEqual(len(self._browse()[0]), 2)

    def test_root_leaves_no_file_in_the_home_of_a_user(self) -> None:
        with mock.patch.object(catalog_index.os, "geteuid", return_value=os.geteuid() + 1):
            self._browse()
        self.assertFalse(catalog_index.index_path().exists())


class BrowseOutputTest(unittest.TestCase):
    def test_commands_print_the_same_from_the_summary_as_from_the_catalog(self) -> None:
        def run(*argv: str) -> tuple[int, str, str]:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["apps", *argv])
            return code, out.getvalue(), err.getvalue()

        commands = [[], ["list"], ["list", "--category", "databases"], ["list", "--type", "stack"], ["list", "--tag", "mqtt"],
                    ["search", "photo"], ["search", "home", "assistant"], ["tags"], ["categories"],
                    ["categories", "--json"], ["search", "mqtt", "--json"], ["info", "mosquito", "--no-placement"]]
        full = AppCatalog().list_profiles()
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmp}), \
                mock.patch.object(catalog_index, "SETTLE_SEC", -60.0):
            with mock.patch.object(catalog_index, "browse_profiles", return_value=full):
                want = [run(*argv) for argv in commands]
            run()
            self.assertTrue(catalog_index.index_path().is_file())
            with mock.patch.object(catalog_index, "_write", side_effect=AssertionError("the summary was not used")):
                got = [run(*argv) for argv in commands]
        for argv, a, b in zip(commands, want, got):
            self.assertEqual(a, b, argv)
        self.assertIn("Did you mean: mosquitto", got[-1][2])


if __name__ == "__main__":
    unittest.main()
