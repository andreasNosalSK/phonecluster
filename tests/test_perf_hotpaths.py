"""Regression tests for the worker/Master hot-path optimizations.

Covers the cached app catalog, the gzip-encoded dashboard page and catalog, the executable lookup
cache used by the worker health sampler, the CPU thermal-zone filter, and the event-driven
(non-polling) sampler and supervisor loops. No test asserts a tight wall-clock limit.
"""

from __future__ import annotations

import argparse
import contextlib
import gzip
import io
import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from phonecluster import cli, sysinfo, telemetry
from phonecluster.apps import AppCatalog, default_apps_dir
from phonecluster.auth import build_auth_headers
from phonecluster.config import ClusterConfig, NodeConfig, SafetyConfig, save_config
from phonecluster.dashboard import DASHBOARD_HTML, DashboardHTTPServer, _accepts_gzip
from phonecluster.master import MasterController
from phonecluster.worker import WorkerState


def _write_profile(path: Path, name: str, description: str) -> None:
    src = json.loads((default_apps_dir() / "actual-budget.json").read_text(encoding="utf-8"))
    src["name"] = name
    src["description"] = description
    path.write_text(json.dumps(src), encoding="utf-8")


def _bump_mtime(path: Path, step_ns: int = 10_000_000_000) -> None:
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + step_ns))


class TestCatalogCache(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.builtin = root / "apps"
        self.custom = self.builtin / "custom"
        self.custom.mkdir(parents=True)
        _write_profile(self.builtin / "alpha-app.json", "alpha-app", "first")
        _write_profile(self.builtin / "beta-app.json", "beta-app", "second")
        self.catalog = AppCatalog(apps_dir=self.builtin, custom_dir=self.custom)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_results_are_independent_copies(self) -> None:
        first = self.catalog.list_profiles()
        first[0]["description"] = "mutated"
        first[0]["tags"].append("mutated")
        prof = self.catalog.get_profile("alpha-app")
        prof["ports"].clear()
        again = self.catalog.list_profiles()
        self.assertEqual(again[0]["description"], "first")
        self.assertNotIn("mutated", again[0]["tags"])
        self.assertTrue(self.catalog.get_profile("alpha-app")["ports"])
        self.assertEqual([p["source"] for p in again], ["builtin", "builtin"])

    def test_read_only_listing_has_the_same_content_without_copies(self) -> None:
        shared = self.catalog.list_profiles(read_only=True)
        self.assertEqual(shared, self.catalog.list_profiles())
        self.assertIs(shared[0]["adapters"], self.catalog.list_profiles(read_only=True)[0]["adapters"])
        self.assertIsNot(shared[0]["adapters"], self.catalog.list_profiles()[0]["adapters"])

    def test_a_profile_file_is_refused_exactly_when_its_content_is(self) -> None:
        """The size check looks at the encoded profile, which can be much longer than the file."""
        from phonecluster.apps import MAX_PROFILE_BYTES, validate_profile

        profile = json.loads((self.builtin / "alpha-app.json").read_text(encoding="utf-8"))
        target = self.custom / "big-app.json"
        for ch, count in (("x", 65000), ("x", 66000), ("\x7f", 10800), ("\x7f", 11000), ("\U0001f600", 5300), ("\U0001f600", 5500)):
            raw = {**profile, "name": "big-app", "extra": ch * count}
            target.write_text(json.dumps(raw, ensure_ascii=False), encoding="utf-8")
            _bump_mtime(target)
            with self.subTest(char=ch, count=count):
                if len(json.dumps(raw)) > MAX_PROFILE_BYTES:
                    with self.assertRaisesRegex(ValueError, "maximum allowed size"):
                        self.catalog.get_profile("big-app")
                else:
                    self.assertEqual(self.catalog.get_profile("big-app"), {**validate_profile(raw), "source": "custom"})
        for data in (b"[]", b"\xff{}", b"\xef\xbb\xbf{}", b"{}"):
            target.write_bytes(data)
            _bump_mtime(target)
            with self.assertRaises(ValueError):
                self.catalog.get_profile("big-app")

    def test_edits_additions_overrides_and_deletions_are_picked_up(self) -> None:
        self.assertEqual(self.catalog.get_profile("beta-app")["description"], "second")
        token = self.catalog.listing_token()

        _write_profile(self.builtin / "beta-app.json", "beta-app", "second, edited")
        _bump_mtime(self.builtin / "beta-app.json")
        self.assertNotEqual(self.catalog.listing_token(), token)
        self.assertEqual(self.catalog.get_profile("beta-app")["description"], "second, edited")
        self.assertEqual({p["name"]: p["description"] for p in self.catalog.list_profiles()}["beta-app"], "second, edited")

        _write_profile(self.custom / "alpha-app.json", "alpha-app", "custom override")
        listed = {p["name"]: p for p in self.catalog.list_profiles()}
        self.assertEqual((listed["alpha-app"]["description"], listed["alpha-app"]["source"]), ("custom override", "custom"))
        self.assertEqual(self.catalog.get_profile("alpha-app")["source"], "custom")

        self.assertTrue(self.catalog.delete_custom_profile("alpha-app"))
        listed = {p["name"]: p for p in self.catalog.list_profiles()}
        self.assertEqual((listed["alpha-app"]["description"], listed["alpha-app"]["source"]), ("first", "builtin"))

        (self.builtin / "beta-app.json").unlink()
        self.assertEqual([p["name"] for p in self.catalog.list_profiles()], ["alpha-app"])
        with self.assertRaises(KeyError):
            self.catalog.get_profile("beta-app")

    def test_invalid_profile_is_skipped_and_warned_once_per_change(self) -> None:
        bad = self.custom / "broken.json"
        bad.write_text("{not json", encoding="utf-8")
        with self.assertLogs("phonecluster.apps", level="WARNING") as logs:
            self.assertEqual(len(self.catalog.list_profiles()), 2)
            self.assertEqual(len(self.catalog.list_profiles()), 2)
        self.assertEqual(sum("broken.json" in line for line in logs.output), 1)
        with self.assertRaises(ValueError):
            self.catalog.get_profile("broken")
        bad.write_text("{still not json", encoding="utf-8")
        _bump_mtime(bad)
        with self.assertLogs("phonecluster.apps", level="WARNING") as logs:
            self.catalog.list_profiles()
        self.assertEqual(sum("broken.json" in line for line in logs.output), 1)

    def test_matches_an_uncached_parse_of_the_real_catalog(self) -> None:
        from phonecluster.apps import validate_profile

        cat = AppCatalog()
        expected = {}
        for p in sorted(cat.apps_dir.glob("*.json")):
            clean = validate_profile(json.loads(p.read_text(encoding="utf-8")))
            expected[clean["name"]] = {**clean, "source": "builtin"}
        listed = [p for p in cat.list_profiles() if p["source"] == "builtin"]
        self.assertEqual(listed, [expected[k] for k in sorted(expected) if k in {p["name"] for p in listed}])
        self.assertGreater(len(listed), 200)


class TestDashboardGzip(unittest.TestCase):
    def test_accept_encoding_parsing(self) -> None:
        self.assertTrue(_accepts_gzip("gzip, deflate, br"))
        self.assertTrue(_accepts_gzip("br;q=1.0, GZIP;q=0.5"))
        self.assertTrue(_accepts_gzip("x-gzip"))
        self.assertFalse(_accepts_gzip("gzip;q=0"))
        self.assertFalse(_accepts_gzip("gzip;q=0.0, identity"))
        self.assertFalse(_accepts_gzip("identity"))
        self.assertFalse(_accepts_gzip(""))
        self.assertFalse(_accepts_gzip(None))
        self.assertFalse(_accepts_gzip("gzipx, deflate"))

    def test_page_and_catalog_are_served_gzip_only_when_accepted(self) -> None:
        token = "gzip-test-token-1234567890abcdef"
        with tempfile.TemporaryDirectory() as td:
            cfg_p = Path(td) / "cluster.json"
            cfg = ClusterConfig(
                cluster_name="gz",
                auth_token=token,
                nodes=[NodeConfig(id="node0", host="127.0.0.1", role="master", auth_token=token)],
            )
            save_config(cfg, cfg_p)
            ctrl = MasterController(cfg)
            apps_dir = Path(td) / "apps"
            (apps_dir / "custom").mkdir(parents=True)
            _write_profile(apps_dir / "alpha-app.json", "alpha-app", "first")
            ctrl.apps.catalog = AppCatalog(apps_dir=apps_dir)
            srv = DashboardHTTPServer(
                ("127.0.0.1", 0),
                ctrl,
                config_path=cfg_p,
                enable_pairing_beacon=False,
                enable_usb_watchdog=False,
                enable_transport_prober=False,
                enable_ingress=False,
            )
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()

            def get(path: str, accept: str | None, method: str = "GET") -> tuple[dict[str, str], bytes]:
                hdrs = build_auth_headers(token)
                if accept is not None:
                    hdrs["Accept-Encoding"] = accept
                req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=hdrs, method=method)
                with urllib.request.urlopen(req, timeout=10) as resp:
                    return {k.lower(): v for k, v in resp.headers.items()}, resp.read()

            try:
                h, body = get("/", "gzip, deflate")
                self.assertEqual(h.get("content-encoding"), "gzip")
                self.assertEqual(h.get("vary"), "Accept-Encoding")
                self.assertEqual(int(h["content-length"]), len(body))
                self.assertEqual(gzip.decompress(body).decode("utf-8"), DASHBOARD_HTML)
                self.assertIn("Content-Security-Policy".lower(), h)
                self.assertEqual(h.get("cache-control"), "private, no-cache")

                h_head, head_body = get("/", "gzip", method="HEAD")
                self.assertEqual((h_head.get("content-encoding"), h_head["content-length"], head_body),
                                 ("gzip", h["content-length"], b""))

                h, body = get("/", None)  # urllib sends `Accept-Encoding: identity`
                self.assertNotIn("content-encoding", h)
                self.assertEqual(body.decode("utf-8"), DASHBOARD_HTML)
                h, body = get("/", "gzip;q=0")
                self.assertNotIn("content-encoding", h)

                h, body = get("/api/apps/catalog", "gzip")
                self.assertEqual(h.get("content-encoding"), "gzip")
                data = json.loads(gzip.decompress(body))
                self.assertEqual(([p["name"] for p in data["profiles"]], data["count"]), (["alpha-app"], 1))
                h, body = get("/api/apps/catalog", None)
                self.assertEqual(json.loads(body), data)

                # The cached body follows file changes
                _write_profile(apps_dir / "custom" / "beta-app.json", "beta-app", "added")
                h, body = get("/api/apps/catalog", "gzip")
                self.assertEqual([p["name"] for p in json.loads(gzip.decompress(body))["profiles"]], ["alpha-app", "beta-app"])

                # Filtered queries still work and are not served from the full-catalog cache
                h, body = get("/api/apps/catalog?search=added", "gzip")
                self.assertNotIn("content-encoding", h)
                self.assertEqual([p["name"] for p in json.loads(body)["profiles"]], ["beta-app"])

                # Authentication is still required for the catalog
                req = urllib.request.Request(f"http://127.0.0.1:{port}/api/apps/catalog", headers={"Accept-Encoding": "gzip"})
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    urllib.request.urlopen(req, timeout=10)
                self.assertEqual(cm.exception.code, 401)
                cm.exception.close()
            finally:
                srv.shutdown()
                srv.server_close()


class TestExecutableCache(unittest.TestCase):
    def test_reuses_lookups_until_a_search_directory_changes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_dir = Path(td) / "bin"
            bin_dir.mkdir()
            cache = telemetry.ExecutableCache(max_age_sec=3600)
            with mock.patch.dict(os.environ, {"PATH": str(bin_dir)}), \
                    mock.patch.object(telemetry, "SNAP_BIN_DIR", Path(td) / "no-snap"), \
                    mock.patch.object(telemetry.shutil, "which", wraps=shutil.which) as which:
                cache.refresh()
                self.assertIsNone(cache.find("pc-fake-tool"))
                calls = which.call_count
                cache.refresh()
                self.assertIsNone(cache.find("pc-fake-tool"))
                self.assertEqual(which.call_count, calls)  # served from the cache

                tool = bin_dir / "pc-fake-tool"
                tool.write_text("#!/bin/sh\n", encoding="utf-8")
                tool.chmod(0o755)
                _bump_mtime(bin_dir)  # coarse-timestamp filesystems: make the change visible
                cache.refresh()
                self.assertEqual(cache.find("pc-fake-tool"), str(tool))

                cache.max_age_sec = 0.0  # age-based expiry covers chmod +x on an existing file
                cache.refresh()
                cache.find("pc-fake-tool")
                self.assertGreater(which.call_count, calls + 1)

    def test_detect_capabilities_matches_uncached_result(self) -> None:
        cache = telemetry.ExecutableCache()
        plain = telemetry.detect_capabilities(listening_map={22: True})
        cached_first = telemetry.detect_capabilities(listening_map={22: True}, exec_cache=cache)
        cached_again = telemetry.detect_capabilities(listening_map={22: True}, exec_cache=cache)
        self.assertEqual(plain, cached_first)
        self.assertEqual(plain, cached_again)


class TestCpuThermalZones(unittest.TestCase):
    def test_non_cpu_zone_temperatures_are_not_read(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            thermal = Path(td) / "thermal"
            for idx, (ztype, temp) in enumerate([("battery", "31000"), ("cpu-1-0-usr", "52000"), ("pm8150b-ibat-lvl0", "0")]):
                z = thermal / f"thermal_zone{idx}"
                z.mkdir(parents=True)
                (z / "type").write_text(ztype + "\n", encoding="utf-8")
                (z / "temp").write_text(temp + "\n", encoding="utf-8")
            seen: list[str] = []
            real_read = sysinfo._read

            def spy(path: Path) -> str:
                seen.append(str(path))
                return real_read(path)

            with mock.patch.object(sysinfo, "_read", side_effect=spy):
                info = sysinfo.read_cpu_info(Path(td) / "cpuinfo", Path(td) / "cpu", thermal, Path(td) / "hwmon")
        self.assertEqual(info["cpu_temp_c"], 52.0)
        temps_read = sorted(Path(p).parent.name for p in seen if p.endswith("/temp"))
        self.assertEqual(temps_read, ["thermal_zone1"])


class TestEventDrivenLoops(unittest.TestCase):
    def test_health_sampler_waits_whole_interval_and_stops_on_wakeup(self) -> None:
        worker = WorkerState("node0", "worker", "local-test-token", SafetyConfig())
        stop = threading.Event()
        sampled = threading.Event()
        sampler_threads: list[threading.Thread] = []
        waits: list[float | None] = []
        real_wait = worker._health_wakeup.wait

        def recording_wait(timeout: float | None = None) -> bool:
            waits.append(timeout)
            return real_wait(timeout)

        def collect() -> dict:
            sampler_threads.append(threading.current_thread())
            sampled.set()
            return {"ready_for_jobs": True, "not_ready_reasons": []}

        with mock.patch.object(worker, "_collect_health", side_effect=collect), \
                mock.patch.object(worker._health_wakeup, "wait", side_effect=recording_wait):
            worker.start_health_sampler(stop)
            self.assertTrue(sampled.wait(10))
            thread = sampler_threads[0]
            stop.set()
            worker.stop_health_sampler()
            thread.join(10)
            self.assertFalse(thread.is_alive())
        # One timed wait per sample for the full interval, never short polling slices
        self.assertTrue(waits)
        self.assertTrue(all(w is not None and w >= 1.0 for w in waits), waits)


class TestLazyCliParser(unittest.TestCase):
    @staticmethod
    def _sub_action(parser: argparse.ArgumentParser) -> argparse._SubParsersAction:
        return next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))

    @classmethod
    def _all_help(cls, parser: argparse.ArgumentParser) -> list[str]:
        out = [parser.format_help()]
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                for child in action._name_parser_map.values():
                    out += cls._all_help(child)
        return out

    def test_each_subcommand_parser_matches_the_full_build(self) -> None:
        with mock.patch.dict(os.environ, {"COLUMNS": "100"}):
            full_sub = self._sub_action(cli.build_parser())
            names = list(full_sub._name_parser_map)
            self.assertIn("app", names)  # aliases are selectable too
            for name in names:
                lazy_sub = self._sub_action(cli.build_parser(only_subcommand=(name,)))
                self.assertEqual(list(lazy_sub._name_parser_map), names)
                self.assertEqual(self._all_help(lazy_sub._name_parser_map[name]),
                                 self._all_help(full_sub._name_parser_map[name]), name)

    def test_parsed_args_and_errors_match_the_full_build(self) -> None:
        cases = [
            ["-v", "-c", "/tmp/x.json", "status"],
            ["--config=/tmp/x.json", "apps", "list"],
            ["app", "list"],
            ["apps", "deploy", "mosquitto", "--dry-run"],
            ["ingress", "tls", "init"],
            ["-c/tmp/x.json", "run", "--target", "node1", "--", "echo", "hi"],
        ]
        for argv in cases:
            wanted = cli._subcommand_from_argv(argv)
            self.assertTrue(wanted, argv)
            self.assertEqual(vars(cli.build_parser(only_subcommand=wanted).parse_args(argv)),
                             vars(cli.build_parser().parse_args(argv)), argv)

        def stderr_of(parser: argparse.ArgumentParser, argv: list[str]) -> str:
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
                parser.parse_args(argv)
            return err.getvalue()

        with mock.patch.dict(os.environ, {"COLUMNS": "100"}):
            for argv in (["status", "--bogus"], ["no-such-command"], ["apps", "no-such-action"],
                         ["apps", "deploy", "--bogus"], ["apps", "deploy", "x", "y", "z"], ["ingress", "tls", "no-such-action"]):
                self.assertEqual(stderr_of(cli.build_parser(cli._subcommand_from_argv(argv)), argv),
                                 stderr_of(cli.build_parser(), argv), argv)

    def test_unpredictable_argv_uses_the_full_parser(self) -> None:
        for argv in ([], ["-h"], ["--version"], ["--conf", "x.json", "status"], ["-vc", "x.json", "status"], ["--", "status"]):
            self.assertEqual(cli._subcommand_from_argv(argv), (), argv)
        self.assertEqual(cli._subcommand_from_argv(["-v", "apps", "deploy", "--dry-run", "x"]), ("apps", "deploy"))
        # If argparse ever picks a skipped command, main() rebuilds the full parser instead of misparsing
        with self.assertRaises(cli._NeedFullParser):
            cli.build_parser(only_subcommand=("status",)).parse_args(["jobs"])


if __name__ == "__main__":
    unittest.main()
