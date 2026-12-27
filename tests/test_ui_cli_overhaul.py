"""Dashboard login (`pc dashboard-login`), app browsing (`pc apps info/search`), btop-style `pc top`.

Covers: the login command and its status text, `--require-auth` staying in force across config reloads
and web edits, the public `/api/auth/status` and authenticated `/api/apps/info` endpoints, catalog
search/ranking and the `pc apps info` explanation (never revealing generated secrets), placement
previews, swap and managed-service telemetry, and the curses-free btop renderer at several sizes.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from phonecluster import dashboard_login
from phonecluster.app_browser import (
    build_app_info,
    category_summary,
    filter_profiles,
    render_app_info,
    render_profile_rows,
    summarize_deploy,
    tag_counts,
)
from phonecluster.apps import AppCatalog
from phonecluster.appsecrets import derive_app_secret
from phonecluster.btop import (
    Canvas,
    Poller,
    TopModel,
    UIState,
    canvas_to_ansi,
    combined_metrics,
    handle_key,
    node_metrics,
    proc_rows,
    render_screen,
    draw_mini_graph,
)
from phonecluster.cli import main as cli_main
from phonecluster.config import ConfigAutoReloader, create_default_config, load_config, save_config
from phonecluster.dashboard import DASHBOARD_HTML, DashboardHTTPServer
from phonecluster.master import MasterController, NodeSnapshot
from phonecluster.supervisor import ServiceSupervisor
from phonecluster.sysinfo import (
    DiskIoSampler,
    NetIfaceSampler,
    read_cpu_info,
    read_disk_mounts,
    read_memory_detail,
    read_process_table,
)
from phonecluster.telemetry import read_swap_info


def _run_cli(argv: list[str], stdin_tty: bool = False) -> tuple[int, str, str]:
    out_b, err_b = io.StringIO(), io.StringIO()
    with redirect_stdout(out_b), redirect_stderr(err_b), mock.patch("sys.stdin.isatty", return_value=stdin_tty):
        rc = cli_main(argv)
    return rc, out_b.getvalue(), err_b.getvalue()


def _http(port: int, path: str, token: str = "", method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
    headers = {"Host": f"127.0.0.1:{port}"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Origin"] = f"http://127.0.0.1:{port}"
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=20.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        exc.close()
        return exc.code, json.loads(raw) if raw.startswith("{") else {"raw": raw}


class TestDashboardLoginCommand(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg_path = Path(self.tmp.name) / "cluster.json"
        cfg = create_default_config(master_host="192.168.1.10", worker_hosts=["192.168.1.11"])
        save_config(cfg, self.cfg_path)
        self.no_unit = Path(self.tmp.name) / "missing.service"
        patcher = mock.patch.object(dashboard_login, "DEFAULT_DASHBOARD_UNIT", self.no_unit)
        patcher.start()
        self.addCleanup(patcher.stop)

    def cli(self, *args: str, tty: bool = False) -> tuple[int, str, str]:
        return _run_cli(["--config", str(self.cfg_path), "dashboard-login", *args], stdin_tty=tty)

    def test_status_on_off_show_rotate(self) -> None:
        token = load_config(self.cfg_path).auth_token
        rc, out, _ = self.cli()
        self.assertEqual(rc, 0)
        self.assertIn("Dashboard login: OFF", out)
        self.assertIn("pc dashboard-login on", out)
        self.assertIn("http://192.168.1.10:8080", out)
        self.assertNotIn(token, out)  # status shows only the last 4 characters
        self.assertIn(token[-4:], out)

        rc, out, _ = self.cli("on")
        self.assertEqual(rc, 0)
        self.assertIn("now ON", out)
        self.assertTrue(load_config(self.cfg_path).dashboard_require_auth)
        rc, out, _ = self.cli("on")
        self.assertIn("already ON", out)
        rc, out, _ = self.cli("status", "--json")
        st = json.loads(out)
        self.assertTrue(st["login_required"])
        self.assertTrue(st["config_setting"])
        self.assertNotIn(token, out)

        # Turning it off needs confirmation: refused without a terminal unless --yes is given
        rc, _, err = self.cli("off")
        self.assertEqual(rc, 2)
        self.assertIn("--yes", err)
        self.assertTrue(load_config(self.cfg_path).dashboard_require_auth)
        with mock.patch("builtins.input", return_value="n"):
            rc, out, _ = self.cli("off", tty=True)
        self.assertEqual(rc, 1)
        self.assertTrue(load_config(self.cfg_path).dashboard_require_auth)
        rc, out, _ = self.cli("off", "--yes")
        self.assertEqual(rc, 0)
        self.assertFalse(load_config(self.cfg_path).dashboard_require_auth)

        rc, out, err = self.cli("show")
        self.assertEqual(out.strip(), token)
        self.assertIn("Keep it secret", err)

        rc, out, err = self.cli("rotate")
        self.assertEqual(rc, 0)
        new_cfg = load_config(self.cfg_path)
        self.assertNotEqual(new_cfg.auth_token, token)
        self.assertEqual(out.strip(), new_cfg.auth_token)
        self.assertIn("pc sync", err)
        # Workers keep a credential the Master knows (own token, never the retired shared one)
        self.assertTrue(all(n.auth_token and n.auth_token != token for n in new_cfg.nodes if n.role == "worker"))

    def test_systemd_unit_flag_is_reported(self) -> None:
        unit = Path(self.tmp.name) / "phonecluster-dashboard.service"
        unit.write_text("[Service]\nExecStart=/usr/bin/python3 pc dashboard --port 8080 --require-auth\n", encoding="utf-8")
        st = dashboard_login.login_status(load_config(self.cfg_path), unit_path=unit)
        self.assertTrue(st["login_required"])
        self.assertFalse(st["config_setting"])
        self.assertTrue(st["service_forces_login"])
        text = "\n".join(dashboard_login.render_status(st))
        self.assertIn("starts with --require-auth", text)
        self.assertIn("cannot override", text)
        unit.write_text("[Service]\nExecStart=/usr/bin/python3 pc dashboard --port 8080\n", encoding="utf-8")
        st = dashboard_login.login_status(load_config(self.cfg_path), unit_path=unit)
        self.assertFalse(st["login_required"])
        self.assertIn("follows cluster.json", "\n".join(dashboard_login.render_status(st)))

    def test_pc_token_rotate_still_works(self) -> None:
        old = load_config(self.cfg_path).auth_token
        rc, out, err = _run_cli(["--config", str(self.cfg_path), "token", "--rotate"])
        self.assertEqual(rc, 0)
        self.assertNotEqual(out.strip(), old)
        self.assertIn("Rotated auth_token", err)


class TestDashboardLoginServer(unittest.TestCase):
    def start(self, *, force: bool, require: bool = False) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg_path = Path(self.tmp.name) / "cluster.json"
        cfg = create_default_config(master_host="127.0.0.1", worker_hosts=["192.168.1.50"])
        cfg.dashboard_require_auth = require
        save_config(cfg, self.cfg_path)
        self.cfg = load_config(self.cfg_path)
        self.token = self.cfg.auth_token
        self.ctrl = MasterController(self.cfg)
        snaps = [NodeSnapshot(node=n, online=True, health={"ready_for_jobs": True, "mem_available_mb": 2048}) for n in self.cfg.nodes]
        for name, value in (("poll_health", snaps), ("get_all_jobs", []), ("push_config_to_all", {"ok_count": 0, "total": 0})):
            patcher = mock.patch.object(self.ctrl, name, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.dash = DashboardHTTPServer(
            ("127.0.0.1", 0),
            self.ctrl,
            config_path=self.cfg_path,
            enable_pairing_beacon=False,
            enable_usb_watchdog=False,
            enable_transport_prober=False,
            enable_ingress=False,
            enable_alerts=False,
            force_require_auth=force,
        )
        self.port = self.dash.server_address[1]
        thread = threading.Thread(target=self.dash.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()

        def _stop() -> None:
            self.dash.shutdown()
            self.dash.server_close()
            thread.join(timeout=20.0)

        self.addCleanup(_stop)

    def test_public_status_and_login_off(self) -> None:
        self.start(force=False)
        code, st = _http(self.port, "/api/auth/status")
        self.assertEqual(code, 200)
        self.assertFalse(st["login_required"])
        self.assertEqual(st["enable_command"], "pc dashboard-login on")
        self.assertNotIn(self.token, json.dumps(st))
        self.assertEqual(_http(self.port, "/api/status")[0], 200)  # read-only stays open when login is off
        # Changes still need the token
        self.assertEqual(_http(self.port, "/api/network/hardening", method="POST", body={"dashboard_require_auth": True})[0], 401)

    def test_turning_login_on_from_the_web_ui(self) -> None:
        self.start(force=False)
        code, res = _http(self.port, "/api/network/hardening", token=self.token, method="POST", body={"dashboard_require_auth": True})
        self.assertEqual(code, 200, res)
        self.assertTrue(load_config(self.cfg_path).dashboard_require_auth)
        self.assertTrue(_http(self.port, "/api/auth/status")[1]["login_required"])
        self.assertEqual(_http(self.port, "/api/status")[0], 401)
        self.assertEqual(_http(self.port, "/api/status", token=self.token)[0], 200)

    def test_cli_change_is_picked_up_without_restart(self) -> None:
        self.start(force=False)
        self.assertEqual(_http(self.port, "/api/status")[0], 200)
        cfg = load_config(self.cfg_path)
        dashboard_login.set_login(cfg, self.cfg_path, True)
        self.assertEqual(_http(self.port, "/api/status")[0], 401)

    def test_require_auth_flag_survives_reload_and_web_edits(self) -> None:
        self.start(force=True, require=False)
        self.assertTrue(_http(self.port, "/api/auth/status")[1]["forced_by_flag"])
        self.assertEqual(_http(self.port, "/api/status")[0], 401)
        # cluster.json edited on disk with login off: the reloaded config keeps login on
        disk = load_config(self.cfg_path)
        disk.dashboard_require_auth = False
        disk.cluster_name = "reloaded"
        save_config(disk, self.cfg_path)
        self.assertEqual(_http(self.port, "/api/status")[0], 401)
        self.assertEqual(self.ctrl.config.cluster_name, "reloaded")
        self.assertTrue(self.ctrl.config.dashboard_require_auth)
        # The hardening form cannot switch it off either
        code, res = _http(self.port, "/api/network/hardening", token=self.token, method="POST", body={"dashboard_require_auth": False})
        self.assertEqual(code, 200, res)
        self.assertTrue(res["dashboard_require_auth"])
        self.assertEqual(_http(self.port, "/api/status")[0], 401)
        # Even if some other code path clears the in-memory setting, enforcement follows the flag
        self.ctrl.config.dashboard_require_auth = False
        self.assertTrue(self.dash.login_required())
        self.assertEqual(_http(self.port, "/api/status")[0], 401)

    def test_apps_info_endpoint(self) -> None:
        self.start(force=False)
        self.assertEqual(_http(self.port, "/api/apps/info?name=code-server")[0], 401)
        self.assertEqual(_http(self.port, "/api/apps/info?name=no-such-app", token=self.token)[0], 404)
        self.assertEqual(_http(self.port, "/api/apps/info?name=Bad%20Name", token=self.token)[0], 400)
        self.assertEqual(_http(self.port, "/api/apps/info?name=code-server&tier=9", token=self.token)[0], 400)
        code, info = _http(self.port, "/api/apps/info?name=code-server", token=self.token)
        self.assertEqual(code, 200, info)
        self.assertEqual(info["name"], "code-server")
        self.assertEqual([c["env"] for c in info["credentials"]], ["PASSWORD"])
        self.assertIsInstance(info["placement"], list)
        self.assertEqual(info["placement"][0]["app"], "code-server")


class TestDashboardPortInUse(unittest.TestCase):
    def test_busy_port_gives_a_clear_message_not_a_traceback(self) -> None:
        import socket

        from phonecluster.cli import _dashboard_port_help

        cfg = create_default_config(master_host="127.0.0.1", worker_hosts=[])
        blocker = socket.socket()
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        self.addCleanup(blocker.close)
        port = blocker.getsockname()[1]
        # The server must fail with the OSError itself (server_close used to raise AttributeError)
        with self.assertRaises(OSError) as ctx:
            DashboardHTTPServer(("127.0.0.1", port), MasterController(cfg), enable_pairing_beacon=False,
                                enable_usb_watchdog=False, enable_transport_prober=False, enable_ingress=False,
                                enable_alerts=False)
        msg = _dashboard_port_help(ctx.exception, port, Path("/tmp/cluster.json"))
        self.assertIn(f"port {port} is already used by another program", msg)
        self.assertIn("pc dashboard --port 8081", msg)
        self.assertIn('"dashboard_port": 8081', msg)
        with mock.patch("phonecluster.cli._phonecluster_dashboard_answers", return_value=True):
            msg = _dashboard_port_help(ctx.exception, port, Path("/tmp/cluster.json"))
        self.assertIn("A PhoneCluster dashboard is already running", msg)
        self.assertIn("systemctl restart phonecluster-dashboard", msg)
        # The silent program above already took the full 1.5 s wait for an answer; don't sit it out twice.
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("phonecluster.cli._phonecluster_dashboard_answers", return_value=False):
            cfg_path = Path(tmp) / "cluster.json"
            save_config(cfg, cfg_path)
            rc, out, err = _run_cli(["--config", str(cfg_path), "dashboard", "--bind", "127.0.0.1", "--port", str(port),
                                     "--no-usb-watchdog"])
        self.assertEqual(rc, 1)
        self.assertIn("already used by another program", err)
        self.assertNotIn("Traceback", err)


class TestReloaderPrepareHook(unittest.TestCase):
    def test_prepare_runs_before_config_goes_live(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cluster.json"
            cfg = create_default_config(master_host="127.0.0.1", worker_hosts=[])
            save_config(cfg, path)
            ctrl = mock.Mock()
            ctrl.config = load_config(path)
            ctrl.config_lock = threading.Lock()
            seen: list[bool] = []

            def prepare(new_cfg):
                seen.append(ctrl.config is new_cfg)
                new_cfg.dashboard_require_auth = True

            reloader = ConfigAutoReloader(ctrl, path, prepare=prepare)
            disk = load_config(path)
            disk.cluster_name = "changed"
            save_config(disk, path)
            self.assertTrue(reloader.check_and_reload())
            self.assertEqual(seen, [False])
            self.assertTrue(ctrl.config.dashboard_require_auth)
            self.assertEqual(ctrl.config.cluster_name, "changed")


class TestAppBrowsing(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.catalog = AppCatalog()
        cls.profiles = cls.catalog.list_profiles()

    def test_search_ranking_and_filters(self) -> None:
        names = [p["name"] for p in filter_profiles(self.profiles, query="mosquitto")]
        self.assertEqual(names[0], "mosquitto")
        # Every word must match
        both = filter_profiles(self.profiles, query="minecraft proxy")
        self.assertIn("velocity-proxy", [p["name"] for p in both])
        self.assertTrue(all("minecraft" in json.dumps(p).lower() for p in both))
        self.assertEqual(filter_profiles(self.profiles, query="definitely-not-a-word"), [])
        stacks = filter_profiles(self.profiles, kind="stack")
        self.assertTrue(stacks and all(p["type"] == "stack" for p in stacks))
        tagged = filter_profiles(self.profiles, tag="#mqtt")
        self.assertTrue(tagged and all("mqtt" in p["tags"] for p in tagged))
        gaming = filter_profiles(self.profiles, category="gaming")
        self.assertTrue(gaming and all(p["category"] == "gaming" for p in gaming))

    def test_categories_and_tags(self) -> None:
        cats = category_summary(self.profiles)
        self.assertEqual(sum(c["count"] for c in cats if c["category"] != "custom"), len(self.profiles))
        self.assertEqual(cats[0]["category"], "media")  # display order from categories.py
        tags = dict(tag_counts(self.profiles))
        self.assertGreaterEqual(tags["mqtt"], 5)

    def test_info_for_app_never_reveals_secret_values(self) -> None:
        profile = self.catalog.get_profile("code-server")
        info = build_app_info(profile, get_profile=self.catalog.get_profile, placement=None)
        self.assertEqual(info["kind"], "app")
        self.assertEqual([t["tier"] for t in info["tiers"]], [3])
        self.assertEqual(info["ports"][0]["expose"], 8443)
        self.assertEqual(info["credentials"], [{"app": "code-server", "env": "PASSWORD", "kind": "generated"}])
        self.assertEqual(info["credentials_command"], "pc apps credentials code-server")
        text = "\n".join(render_app_info(info))
        self.assertIn("TCP 8443", text)
        self.assertIn("PASSWORD (generated)", text)
        self.assertIn("What `deploy` will do", text)
        self.assertIn("pc apps deploy code-server", text)
        self.assertNotIn(derive_app_secret("0" * 64, "code-server"), text)

    def test_info_for_stack_lists_services_and_usernames(self) -> None:
        profile = self.catalog.get_profile("ai-workshop-stack")
        placement = [{"app": "llama-server", "node_id": "phone-a", "adapter": "tier2_debian", "reason": "Tier 2"},
                     {"app": "open-webui", "error": "No eligible node"}]
        info = build_app_info(profile, get_profile=self.catalog.get_profile, placement=placement)
        self.assertEqual([m["app"] for m in info["services"]], ["llama-server", "open-webui"])
        kinds = {c["env"]: c["kind"] for c in info["credentials"]}
        self.assertEqual(kinds["WEBUI_ADMIN_PASSWORD"], "generated")
        self.assertEqual(kinds["WEBUI_ADMIN_EMAIL"], "username")
        text = "\n".join(render_app_info(info))
        self.assertIn("llama-server -> phone-a (tier2_debian)", text)
        self.assertIn("open-webui: cannot place: No eligible node", text)
        self.assertIn("Deploy 2 services in order: llama-server -> open-webui", text)

    def test_profile_rows_keep_full_names_and_flags(self) -> None:
        rows = render_profile_rows(filter_profiles(self.profiles, kind="stack"), width=80)
        self.assertTrue(any(r.startswith("mechatronics-robotics-lab-stack ") for r in rows))
        self.assertTrue(all(len(r) <= 80 or r.split()[0] for r in rows))
        th = render_profile_rows([self.catalog.get_profile("cpu-compute-worker")], width=120)[0]
        self.assertIn("TH-PAUSE", th)

    def test_deploy_summary(self) -> None:
        out, warn = summarize_deploy(
            {
                "ok": True, "type": "app", "name": "mosquitto", "node_id": "phone-a", "adapter": "tier2_debian",
                "placement_reason": "Tier 2", "generated_secrets": ["MQTT_PASSWORD"], "warnings": ["slow disk"],
                "ingress_routes": [{"proto": "tcp", "listen_port": 1883, "target_node": "phone-a", "target_port": 1883}],
            },
            "192.168.1.10",
        )
        text = "\n".join(out)
        self.assertIn("Deployed 'mosquitto' on phone-a (Debian).", text)
        self.assertIn("Open:   TCP 192.168.1.10:1883 -> phone-a:1883", text)
        self.assertIn("pc apps credentials mosquitto", text)
        self.assertEqual(warn, ["slow disk"])
        out, warn = summarize_deploy({"ok": False, "type": "app", "name": "x", "error": "no node"})
        self.assertEqual(out, [])
        self.assertIn("Deploy failed for 'x': no node", warn[0])
        out, _ = summarize_deploy({"ok": False, "type": "stack", "name": "s", "services": [
            {"name": "a", "ok": True, "node_id": "n1", "adapter": "tier3_docker"},
            {"name": "b", "ok": False, "error": "boom"}]})
        self.assertIn("1/2 services running", out[0])
        self.assertIn("FAILED: boom", "\n".join(out))


class TestAppsCli(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg_path = Path(self.tmp.name) / "cluster.json"
        save_config(create_default_config(master_host="127.0.0.1", worker_hosts=["192.168.1.50"]), self.cfg_path)

    def cli(self, *args: str) -> tuple[int, str, str]:
        return _run_cli(["--config", str(self.cfg_path), "apps", *args])

    def test_overview_search_categories_tags(self) -> None:
        rc, out, _ = self.cli()
        self.assertEqual(rc, 0)
        self.assertIn("pc apps info <name>", out)
        self.assertIn("Media & Creative", out)
        rc, out, _ = self.cli("search", "mqtt", "broker")
        self.assertEqual(rc, 0)
        self.assertIn("mosquitto", out)
        rc, out, _ = self.cli("search", "mqtt", "--json")
        self.assertTrue(all("mqtt" in json.dumps(p).lower() for p in json.loads(out)["profiles"]))
        rc, out, _ = self.cli("list", "--tag", "minecraft", "--type", "app")
        self.assertIn("minecraft-paper", out)
        self.assertNotIn("minecraft-network-stack", out)
        rc, out, _ = self.cli("categories", "--json")
        self.assertIn("gaming", [c["category"] for c in json.loads(out)["categories"]])
        rc, out, _ = self.cli("tags")
        self.assertIn("mqtt (", out)
        rc, _, err = self.cli("list", "--category", "nope")
        self.assertEqual(rc, 2)
        self.assertIn("unknown category", err)

    def test_info_without_placement_and_typo_suggestion(self) -> None:
        rc, out, _ = self.cli("info", "code-server", "--no-placement", "--json")
        self.assertEqual(rc, 0)
        info = json.loads(out)
        self.assertIsNone(info["placement"])
        self.assertEqual(info["deploy_command"], "pc apps deploy code-server")
        rc, out, _ = self.cli("show", "mosquitto", "--no-placement")
        self.assertIn("TCP 1883", out)
        rc, _, err = self.cli("info", "cod-server", "--no-placement")
        self.assertEqual(rc, 2)
        self.assertIn("Did you mean: code-server", err)

    def test_dry_run_previews_placement_without_deploying(self) -> None:
        cfg = load_config(self.cfg_path)
        snaps = [
            NodeSnapshot(node=cfg.nodes[0], online=True, health={"mem_available_mb": 4096, "temp_c": 30.0, "tier": 2, "tools": {"apt": True}}),
            NodeSnapshot(node=cfg.nodes[1], online=False, error="down"),
        ]
        with mock.patch.object(MasterController, "poll_health", return_value=snaps), \
                mock.patch("phonecluster.apps.AppManager.deploy", side_effect=AssertionError("must not deploy")):
            rc, out, _ = self.cli("deploy", "mosquitto", "--dry-run")
        self.assertEqual(rc, 0)
        self.assertIn("Placement right now:", out)
        self.assertIn("mosquitto ->", out)
        with mock.patch.object(MasterController, "poll_health", return_value=snaps):
            rc, out, _ = self.cli("info", "mosquitto", "--node", cfg.nodes[1].id, "--json")
        self.assertIn("offline", json.loads(out)["placement"][0]["error"])

    def test_deploy_unknown_name_suggests(self) -> None:
        rc, _, err = self.cli("deploy", "mosquito")
        self.assertEqual(rc, 2)
        self.assertIn("Did you mean: mosquitto", err)


class TestTelemetryAdditions(unittest.TestCase):
    def test_read_swap_info(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mi = Path(tmp) / "meminfo"
            mi.write_text("MemTotal: 4000000 kB\nSwapTotal:  2097152 kB\nSwapFree:   1048576 kB\n", encoding="utf-8")
            self.assertEqual(read_swap_info(mi), {"swap_total_mb": 2048, "swap_used_mb": 1024})
            mi.write_text("MemTotal: 4000000 kB\n", encoding="utf-8")
            self.assertEqual(read_swap_info(mi), {"swap_total_mb": 0, "swap_used_mb": 0})
            self.assertEqual(read_swap_info(Path(tmp) / "missing"), {"swap_total_mb": 0, "swap_used_mb": 0})

    def test_supervisor_service_summaries_are_secret_free(self) -> None:
        with tempfile.TemporaryDirectory():
            sup = ServiceSupervisor.__new__(ServiceSupervisor)  # no worker, threads or state files needed
            sup._lock = threading.RLock()
            sup._services = {}
            svc = mock.Mock(status="running", adapter="tier2_debian", restarts=1, started_at=time.time() - 60,
                            ram_mb_reserved=128, manifest={"env": {"PASSWORD": "hunter2"}})
            svc.name = "mosquitto"
            sup._services["mosquitto"] = svc
            rows = sup.service_summaries()
            self.assertEqual(rows[0]["name"], "mosquitto")
            self.assertEqual(rows[0]["status"], "running")
            self.assertGreaterEqual(rows[0]["uptime_sec"], 59)
            self.assertNotIn("hunter2", json.dumps(rows))


def _node(nid: str, *, online: bool = True, cores: int = 4, per_core: bool = True, extras: bool = True, **extra) -> dict:
    health = {
        "cpu_pct": 40.0, "cpu_cores": cores, "per_core_pct": [10.0 * (i + 1) for i in range(cores)] if per_core else [],
        "load_1m": 1.0, "mem_total_mb": 4096, "mem_available_mb": 1024, "swap_total_mb": 1024, "swap_used_mb": 256,
        "disk_total_gb": 64.0, "disk_free_gb": 16.0, "net_rx_kbps": 120.0, "net_tx_kbps": 30.0, "temp_c": 36.5,
        "battery_pct": 80, "battery_status": "CHARGING", "uptime_sec": 7200, "active_jobs": 1, "max_concurrency": 2,
        "top_processes": [{"pid": 42, "cpu_pct": 55.0, "mem_pct": 3.0, "name": "python3"}],
    }
    if extras:
        health.update({
            "cpu_model": "Snapdragon 855", "cpu_freq_mhz": 1800, "cpu_temp_c": 51.0,
            "mem_cached_mb": 900, "mem_free_mb": 300,
            "disks": [{"mount": "/data", "device": "sda17", "total_gb": 100.0, "used_gb": 25.0, "read_kbps": 4.0, "write_kbps": 64.0}],
            "net_ifaces": [{"name": "wlan0", "rx_kbps": 100.0, "tx_kbps": 20.0, "rx_total_mb": 2048.0, "tx_total_mb": 512.0}],
            "top_processes": [
                {"pid": 42, "cpu_pct": 180.0, "mem_pct": 3.0, "mem_mb": 120.0, "threads": 12, "user": "u0_a1",
                 "name": "python3", "command": "python3 train.py --epochs 10"},
                {"pid": 7, "cpu_pct": 4.0, "mem_pct": 9.0, "mem_mb": 400.0, "threads": 3, "user": "root",
                 "name": "dockerd", "command": "/usr/bin/dockerd"},
            ],
            "managed_services": [{"name": "mosquitto", "status": "running", "adapter": "tier2_debian", "uptime_sec": 600}],
        })
    health.update(extra)
    return {"id": nid, "host": "10.0.0.2", "online": online, "ready_for_jobs": online, "pool": "compute",
            "health": health if online else {}}


def _summary(nodes: list[dict]) -> dict:
    return {"cluster_name": "lab", "nodes": nodes, "nodes_ready": sum(1 for n in nodes if n["online"]),
            "nodes_total": len(nodes), "total_active_jobs": 1, "safety": {"max_temp_c": 40.0}}


class TestSysinfo(unittest.TestCase):
    def test_memory_mounts_cpu_and_samplers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "meminfo").write_text("MemTotal: 4096000 kB\nMemFree: 512000 kB\nBuffers: 1024 kB\nCached: 1024000 kB\n", encoding="utf-8")
            self.assertEqual(read_memory_detail(root / "meminfo"), {"mem_cached_mb": 1001, "mem_free_mb": 500})
            self.assertEqual(read_memory_detail(root / "missing"), {"mem_cached_mb": 0, "mem_free_mb": 0})
            # Only real filesystems, one entry per device, unreadable mounts skipped
            (root / "mounts").write_text(
                f"/dev/sda1 {tmp} ext4 rw 0 0\nproc /proc proc rw 0 0\n/dev/sda1 {tmp}/again ext4 rw 0 0\n"
                "/dev/sdb1 /definitely/not/here f2fs rw 0 0\ntmpfs /run tmpfs rw 0 0\n", encoding="utf-8")
            mounts = read_disk_mounts(root / "mounts")
            self.assertEqual([m["mount"] for m in mounts], [tmp])
            self.assertGreater(mounts[0]["total_gb"], 0)
            # CPU model, frequency and thermal zones (fake sysfs)
            (root / "cpuinfo").write_text("processor : 0\nHardware : Qualcomm SM8150\n", encoding="utf-8")
            cpu0 = root / "cpu" / "cpu0" / "cpufreq"
            cpu0.mkdir(parents=True)
            (cpu0 / "scaling_cur_freq").write_text("1800000\n", encoding="utf-8")
            zone = root / "thermal" / "thermal_zone0"
            zone.mkdir(parents=True)
            (zone / "type").write_text("cpu-0-0\n", encoding="utf-8")
            (zone / "temp").write_text("48500\n", encoding="utf-8")
            info = read_cpu_info(root / "cpuinfo", root / "cpu", root / "thermal", root / "hwmon")
            self.assertEqual(info, {"cpu_model": "Qualcomm SM8150", "cpu_freq_mhz": 1800, "cpu_temp_c": 48.5})
            self.assertEqual(read_cpu_info(root / "x", root / "x", root / "x", root / "x"),
                             {"cpu_model": "", "cpu_freq_mhz": None, "cpu_temp_c": None})
            # Disk IO and per-interface samplers compute rates from deltas
            stats = root / "diskstats"
            stats.write_text("   8       1 sda1 10 0 1000 0 20 0 2000 0 0 0 0\n", encoding="utf-8")
            io = DiskIoSampler(stats)
            stats.write_text("   8       1 sda1 10 0 3048 0 20 0 6096 0 0 0 0\n", encoding="utf-8")
            with mock.patch("phonecluster.sysinfo.time.monotonic", side_effect=[time.monotonic() + 1.0]):
                rates = io.sample()
            self.assertAlmostEqual(rates["sda1"][0], 1024.0, delta=60)
            self.assertAlmostEqual(rates["sda1"][1], 2048.0, delta=120)
            dev = root / "netdev"
            header = "Inter-|   Receive\n face |bytes packets errs drop fifo frame compressed multicast|bytes\n"
            dev.write_text(header + "    lo: 99 0 0 0 0 0 0 0 99 0 0 0 0 0 0 0\n wlan0: 1048576 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n", encoding="utf-8")
            net = NetIfaceSampler(dev)
            dev.write_text(header + " wlan0: 2097152 0 0 0 0 0 0 0 524288 0 0 0 0 0 0 0\n", encoding="utf-8")
            with mock.patch("phonecluster.sysinfo.time.monotonic", side_effect=[time.monotonic() + 1.0]):
                rows = net.sample()
            self.assertEqual([r["name"] for r in rows], ["wlan0"])  # loopback skipped
            self.assertAlmostEqual(rows[0]["rx_kbps"], 1024.0, delta=60)
            self.assertEqual(rows[0]["rx_total_mb"], 2.0)

    def test_process_table_parses_ps_and_falls_back(self) -> None:
        out = (b"    PID %CPU %MEM   RSS NLWP USER     COMMAND         COMMAND\n"
               b"   4242 12.5  1.2 20480    7 alice    python3         python3 -m http.server 8000\n"
               b"      9  0.0  0.0     0    1 root     ps              ps -eo\n")
        no_proc = Path("/nonexistent-proc-for-test")  # /proc unusable -> `ps` fallback
        with mock.patch("shutil.which", return_value="/bin/ps"), mock.patch("subprocess.check_output", return_value=out):
            rows = read_process_table(proc_dir=no_proc)
        self.assertEqual(rows, [{"pid": 4242, "cpu_pct": 12.5, "mem_pct": 1.2, "mem_mb": 20.0, "threads": 7, "user": "alice",
                                 "name": "python3", "command": "python3 -m http.server 8000"}])
        with mock.patch("shutil.which", return_value="/bin/ps"), \
                mock.patch("subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "ps")):
            self.assertEqual(read_process_table(proc_dir=no_proc), [])  # e.g. toybox ps without these columns

    def test_process_table_reads_proc_without_spawning_ps(self) -> None:
        hz, page_kb = os.sysconf("SC_CLK_TCK"), os.sysconf("SC_PAGE_SIZE") // 1024
        with tempfile.TemporaryDirectory() as td:
            proc = Path(td)
            (proc / "uptime").write_text("1000.00 4000.00\n", encoding="utf-8")
            (proc / "meminfo").write_text("MemTotal:        2048000 kB\nMemFree:  1000 kB\n", encoding="utf-8")
            (proc / "self").mkdir()  # non-numeric entries are skipped

            def add(pid: int, comm: str, ticks: int, start_sec: float, rss_kb: int, threads: int, cmdline: bytes) -> None:
                d = proc / str(pid)
                d.mkdir()
                rest = ["S", "1"] + ["0"] * 9 + [str(ticks), "0"] + ["0"] * 4 + [str(threads), "0",
                                                                              str(int(start_sec * hz)), "0", str(rss_kb // page_kb)]
                (d / "stat").write_bytes(f"{pid} ({comm}) ".encode() + " ".join(rest).encode() + b" 0 0 0\n")
                (d / "cmdline").write_bytes(cmdline)

            # 50 s of CPU over 500 s alive = 10 %; 400 MiB RSS of 2000 MiB = 20 %
            add(4242, "python3", 50 * hz, 500.0, 409600, 7, b"python3\0-m\0http.server\0\x1b[2J8000\0")
            add(17, "kworker/0:1", 0, 1.0, 0, 1, b"")  # kernel thread: no cmdline
            add(9, "ps", 900 * hz, 999.0, 1024, 1, b"ps\0")  # never listed, like the ps-based reader
            (proc / "77").mkdir()  # exited between listdir and open

            with mock.patch("subprocess.check_output", side_effect=AssertionError("must not spawn ps")):
                rows = read_process_table(limit=5, proc_dir=proc)
        user = rows[0]["user"]
        self.assertTrue(user)
        self.assertEqual(rows, [
            {"pid": 4242, "cpu_pct": 10.0, "mem_pct": 20.0, "mem_mb": 400.0, "threads": 7, "user": user,
             "name": "python3", "command": "python3 -m http.server  [2J8000"},
            {"pid": 17, "cpu_pct": 0.0, "mem_pct": 0.0, "mem_mb": 0.0, "threads": 1, "user": user,
             "name": "kworker/0:1", "command": "[kworker/0:1]"},
        ])

    def test_unauthenticated_viewers_do_not_see_commands_users_or_mounts(self) -> None:
        from phonecluster.dashboard import _redact_unauthenticated_summary

        red = _redact_unauthenticated_summary(_summary([_node("phone-a")]))
        h = red["nodes"][0]["health"]
        self.assertTrue(all("command" not in p and "user" not in p for p in h["top_processes"]))
        self.assertEqual(h["top_processes"][0]["name"], "python3")
        self.assertTrue(all("mount" not in d for d in h["disks"]))


class TestBtopRenderer(unittest.TestCase):
    def model(self, nodes: list[dict], samples: int = 5) -> TopModel:
        m = TopModel()
        for _ in range(samples):
            m.ingest(_summary(nodes), [{"node_id": "phone-a", "active": [{"job_id": "job-1", "running_sec": 9, "last_output": "epoch 2"}]}])
        return m

    def test_metrics_and_cluster_aggregate(self) -> None:
        m = node_metrics(_node("a"))
        self.assertEqual(m["per_core"], [10.0, 20.0, 30.0, 40.0])
        self.assertEqual(m["mem_used_mb"], 3072)
        self.assertEqual(m["disks"][0]["pct"], 25.0)
        self.assertEqual(m["ifaces"][0]["name"], "wlan0")
        off = node_metrics(_node("b", online=False))
        self.assertIsNone(off["cpu"])
        self.assertEqual(off["per_core"], [])
        old = node_metrics(_node("c", per_core=False, extras=False, swap_total_mb=None, net_rx_kbps=None, battery_pct=None))
        self.assertEqual(old["per_core"], [])
        self.assertEqual(old["disks"][0]["mount"], "workdir")  # older workers: the work-dir disk
        self.assertIsNone(old["mem_cached_mb"])
        self.assertIsNone(old["rx_kbps"])
        comb = combined_metrics([node_metrics(_node("a")), node_metrics(_node("b", online=False)), node_metrics(_node("c", cores=8))])
        self.assertEqual((comb["online_count"], comb["total_count"], comb["cores"]), (2, 3, 12))
        self.assertEqual(comb["mem_total_mb"], 8192)
        self.assertEqual(comb["mem_cached_mb"], 1800)
        self.assertEqual(comb["cpu_temp_c"], 51.0)

    def test_history_net_and_stale_nodes(self) -> None:
        m = self.model([_node("phone-a"), _node("phone-b")], samples=4)
        self.assertEqual(len(m.cpu["phone-a"].values), 4)
        self.assertEqual(len(m.cores["phone-a"]), 4)
        self.assertEqual(len(m.net["__all__"][0].values), 4)
        self.assertEqual(m.net["__all__"][0].peak, 240.0)
        self.assertEqual(m.net_totals["phone-a:wlan0"], (2048.0, 512.0))
        m.ingest(_summary([_node("phone-a")]), [])
        self.assertNotIn("phone-b", m.cpu)
        self.assertNotIn("phone-b:wlan0", m.net)

    def test_combined_btop_layout(self) -> None:
        m = self.model([_node("phone-a", cores=8), _node("phone-b", per_core=False, extras=False), _node("phone-c", online=False)])
        text = render_screen(m, UIState(), 150, 42).text()
        for needle in ("¹cpu", "all phones", "2000ms", "BAT", "CPU ", "phone-a", "C0", "C7", "51°C", "Load avg:",
                       "²mem", "Total:", "Used:", "Available:", "Cached:", "Free:", "Swap:",
                       "disks", "phone-a:/data", "Used:  25%",
                       "³net", "all phones", "download", "▼ Top:", "▲ Total:", "upload",
                       "⁴proc", "filter", "per-core", "reverse", "tree", "← cpu →",
                       "Node:", "Pid:", "Program:", "Command:", "MemB", "Cpu%",
                       "python3 train.py", "per-core usage not reported", "offline", "? help"):
            self.assertIn(needle, text)
        lines = text.split("\n")
        self.assertEqual(len(lines), 42)
        self.assertTrue(all(len(line) <= 150 for line in lines))
        # Processes of every phone, CPU shown as share of the phone by default (180% on 8 cores = 22.5%)
        self.assertIn("22.5", text)

    def test_focus_proc_controls_and_views(self) -> None:
        m = self.model([_node("phone-a", cores=8), _node("phone-b")])
        ui = UIState(focus="phone-b")
        text = render_screen(m, ui, 150, 42).text()
        self.assertIn("┐phone-b┌", text)
        self.assertIn("Snapdragon 855", text)
        self.assertIn("▲4K ▼64K", text)  # disk IO fits once the mount name is short (one phone)
        self.assertNotIn("phone-a", text.split("⁴proc")[1])  # proc box only lists the focused phone
        ui = UIState(per_core=True)
        self.assertIn("180.0", render_screen(m, ui, 150, 42).text())
        rows = proc_rows([node_metrics(_node("a"))], UIState(proc_sort="mem"))
        self.assertEqual([r["program"] for r in rows], ["dockerd", "python3"])
        rows = proc_rows([node_metrics(_node("a"))], UIState(proc_sort="mem", proc_reverse=True))
        self.assertEqual([r["program"] for r in rows], ["python3", "dockerd"])
        self.assertEqual([r["program"] for r in proc_rows([node_metrics(_node("a"))], UIState(proc_filter="docker"))], ["dockerd"])
        tree = render_screen(m, UIState(proc_tree=True), 150, 42).text()
        self.assertIn("▼ phone-a  (2 processes)", tree)
        self.assertIn("mosquitto", render_screen(m, UIState(proc_view="services"), 150, 42).text())
        self.assertIn("job-1", render_screen(m, UIState(proc_view="jobs"), 150, 42).text())
        filtered = render_screen(m, UIState(proc_filter="zzz"), 150, 42).text()
        self.assertIn("no processes match the filter", filtered)

    def test_keys(self) -> None:
        m = self.model([_node("phone-a"), _node("phone-b")])
        ui = UIState()
        self.assertEqual(handle_key("\t", ui, m), "handled")
        self.assertEqual(ui.focus, "phone-a")
        handle_key("\t", ui, m)
        handle_key("\t", ui, m)
        self.assertEqual(ui.focus, "")  # back to all phones
        handle_key("<KEY_RIGHT>", ui, m)
        self.assertEqual(ui.proc_sort, "mem")
        handle_key("<KEY_LEFT>", ui, m)
        handle_key("<KEY_LEFT>", ui, m)
        self.assertEqual(ui.proc_sort, "node")
        for key, attr in (("r", "proc_reverse"), ("e", "proc_tree"), ("c", "per_core")):
            handle_key(key, ui, m)
            self.assertTrue(getattr(ui, attr))
        handle_key("2", ui, m)
        self.assertNotIn("mem", ui.boxes)
        self.assertNotIn("²mem", render_screen(m, ui, 150, 42).text())
        for k in ("1", "3", "4"):
            handle_key(k, ui, m)
        self.assertEqual(ui.boxes, {"proc"})  # the last box can't be hidden
        handle_key("2", ui, m)
        self.assertEqual(ui.boxes, {"proc", "mem"})
        ui = UIState()
        handle_key("n", ui, m)
        self.assertEqual(ui.net_sel, "phone-a")
        handle_key("n", ui, m)
        self.assertEqual(ui.net_sel, "phone-a:wlan0")
        self.assertIn("phone-a:wlan0", render_screen(m, ui, 150, 42).text())
        handle_key("b", ui, m)
        handle_key("b", ui, m)
        self.assertEqual(ui.net_sel, "__all__")
        ui.proc_filter = "x"
        handle_key("\x1b", ui, m)
        self.assertEqual(ui.proc_filter, "")
        self.assertEqual(handle_key("x", ui, m), "")  # action keys are left to the caller
        self.assertEqual(handle_key("q", ui, m), "quit")

    def test_btop_controls_interval_presets_and_net_toggles(self) -> None:
        m = self.model([_node("phone-a"), _node("phone-b")])
        ui = UIState()
        text = render_screen(m, ui, 150, 42).text()
        for needle in ("┐menu┌", "┐preset 0┌", "- 2000ms +", "┐sync┌", "┐auto┌", "┐zero┌", "←b all phones n→"):
            self.assertIn(needle, text)
        handle_key("+", ui, m)
        self.assertAlmostEqual(ui.interval, 2.1)  # btop: + is slower, 100 ms steps
        for _ in range(40):
            handle_key("-", ui, m)
        self.assertAlmostEqual(ui.interval, 0.1)  # floor: 100 ms
        self.assertIn("- 100ms +", render_screen(m, ui, 150, 42).text())
        handle_key("p", ui, m)
        self.assertEqual(ui.boxes, {"cpu", "proc"})
        self.assertIn("┐preset 1┌", render_screen(m, ui, 150, 42).text())
        handle_key("P", ui, m)
        handle_key("P", ui, m)
        self.assertEqual(ui.boxes, {"cpu", "mem", "net"})
        handle_key("1", ui, m)
        self.assertIn("preset *", render_screen(m, UIState(boxes={"cpu", "mem"}), 150, 42).text())
        handle_key("a", ui, m)
        handle_key("y", ui, m)
        self.assertEqual((ui.net_auto, ui.net_sync), (False, True))
        self.assertEqual(m.net_total("__all__"), (4096.0, 1024.0))
        handle_key("z", ui, m)
        self.assertEqual(m.net_total("__all__"), (0.0, 0.0))  # zero restarts Top and Total
        self.assertEqual(m.net["__all__"][0].peak, 240.0)  # Top restarts at the current rate
        handle_key("m", ui, m)
        self.assertTrue(ui.show_help)
        self.assertIn("menu", render_screen(m, ui, 120, 40).text())

    def test_btop_default_theme(self) -> None:
        from phonecluster.btop import sgr, style_colors

        self.assertIn("48;2;106;47;47", sgr("sel", "true"))  # selected process row: white on dark red, like btop
        self.assertIn("38;2;181;64;64", sgr("hotkey", "true"))  # hotkeys and box numbers in btop's red
        self.assertIn("48;5;88", sgr("sel", "256"))  # still dark red, not the grey next to it in the palette
        self.assertNotIn("38;", sgr("sel", "mono"))
        m = self.model([_node("phone-a", cores=8)])
        cv = render_screen(m, UIState(), 150, 42)
        styles = {cv.style_at(y, x) for y in range(cv.h) for x in range(cv.w)}
        for st in ("border_cpu", "border_mem", "border_net", "border_proc", "hotkey", "sel"):
            self.assertIn(st, styles)
        for grad in ("cpu:", "used:", "avail:", "down:", "up:", "temp:", "proc:"):
            self.assertTrue(any(st.startswith(grad) for st in styles), grad)
        for st in styles:  # every style has a colour
            style_colors(st)

    def test_small_terminals_and_overlays(self) -> None:
        nodes = [_node(f"phone-{i}", cores=8) for i in range(6)]
        m = self.model(nodes)
        compact = render_screen(m, UIState(), 70, 24).text()
        self.assertIn("⁴proc", compact)
        lines = compact.split("\n")
        self.assertEqual(len(lines), 24)
        self.assertTrue(all(len(line) <= 70 for line in lines))
        squeezed = render_screen(m, UIState(), 50, 16).text()
        self.assertIn("phone-0 40%", squeezed)  # one packed line when cores can't fit
        tiny = render_screen(m, UIState(), 30, 8).text()
        self.assertIn("pc top needs", tiny)
        self.assertIn("SSH to the focused phone", render_screen(m, UIState(show_help=True), 100, 30).text())
        self.assertIn("phone-a: ok", render_screen(m, UIState(banner=["phone-a: ok"]), 100, 30).text())
        self.assertIn("filter> pyth", render_screen(m, UIState(prompt="filter> ", prompt_text="pyth"), 100, 30).text())
        self.assertIn("Waiting for the first health sample", render_screen(TopModel(), UIState(), 100, 30).text())

    def test_hostile_names_are_sanitized(self) -> None:
        evil = _node("ph\x1b[2Jone\x9b31m", top_processes=[{"pid": 1, "cpu_pct": 1, "mem_pct": 1,
                                                          "name": "x\x1b]52;c;evil\x07y", "command": "a\x1b[31mb"}])
        m = self.model([evil])
        for w, h in ((150, 42), (70, 24)):
            text = render_screen(m, UIState(), w, h).text()
            self.assertNotIn("\x1b", text)
            self.assertNotIn("\x9b", text)
            self.assertNotIn("\x07", text)
        self.assertNotIn("\x1b]52", canvas_to_ansi(render_screen(m, UIState(), 150, 42)))
        wide = Canvas(10, 1)
        wide.put(0, 0, "a界b")
        self.assertEqual(wide.text(), "a?b")

    def test_canvas_and_sparkline(self) -> None:
        cv = Canvas(14, 3)
        cv.box(0, 0, 3, 14, "cpu", num="¹")
        self.assertTrue(cv.text().startswith("╭─┐¹cpu┌─"))
        cv.label(2, 2, "tree", hot="t")
        self.assertIn("┐tree┌", cv.text())
        cv.put(1, 1, "■■", "ok")
        cv.put(1, 3, "■", "meter_empty")
        self.assertIn("■■·", cv.text())
        self.assertIn((1, "■■", "ok"), list(cv.runs(1)))
        line = Canvas(6, 1)
        draw_mini_graph(line, 0, 0, 6, [0, 50, 100])
        self.assertEqual(line.text(), "⣀⣀⣀⣀⣀⣼")  # two samples per cell; a dim baseline where there is no data
        self.assertEqual(line.style_at(0, 0), "inactive")

    def test_poller_reports_errors_without_crashing(self) -> None:
        m = TopModel()
        ui = UIState(interval=0.5)
        calls = {"n": 0}

        def fetch():
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError("network down")
            return _summary([_node("phone-a")]), []

        poller = Poller(fetch, m, ui)
        poller.start()
        try:
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline and calls["n"] < 2:
                poller.wake.set()
                time.sleep(0.05)
            time.sleep(0.1)
        finally:
            poller.stop_event.set()
            poller.wake.set()
            poller.join(timeout=20.0)
        self.assertGreaterEqual(calls["n"], 2)
        self.assertEqual(m.error, "")
        self.assertIn("phone-a", m.cpu)

    def test_pc_top_once_uses_btop_layout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "cluster.json"
            save_config(create_default_config(master_host="127.0.0.1", worker_hosts=[]), cfg_path)
            fake = _summary([_node("phone-a")])
            with mock.patch.object(MasterController, "cluster_summary", return_value=fake), \
                    mock.patch.object(MasterController, "get_all_jobs", return_value=[]), \
                    mock.patch("shutil.get_terminal_size", return_value=os.terminal_size((120, 35))), \
                    mock.patch.dict(os.environ, {"LC_ALL": "C.UTF-8", "TERM": "xterm"}):  # not those of this computer
                rc, out, _ = _run_cli(["--config", str(cfg_path), "top", "--once"])
            self.assertEqual(rc, 0)
            self.assertIn("¹cpu", out)
            self.assertIn("⁴proc", out)
            self.assertNotIn("\x1b[", out)  # not a terminal: plain text


class TestNewAppProfiles(unittest.TestCase):
    ALL_CAPS = {"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE",
                "NET_RAW", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}

    def test_profiles_use_generated_logins_and_minimal_capabilities(self) -> None:
        cat = AppCatalog()
        expected = {
            "samba-share": ("PASS", {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL", "NET_BIND_SERVICE"}),
            "jellyfin": ("JELLYFIN_ADMIN_PASSWORD", {"DAC_OVERRIDE"}),
            "freshrss": ("FRESHRSS_ADMIN_PASSWORD", {"DAC_OVERRIDE", "CHOWN", "FOWNER", "SETUID", "SETGID", "KILL"}),
            "librespeed": ("PASSWORD", {"DAC_OVERRIDE", "CHOWN", "SETUID", "SETGID", "KILL"}),
            "esphome-builder": ("ESPHOME_PASSWORD", {"DAC_OVERRIDE"}),
            "restic-rest-server": ("RESTIC_REST_PASSWORD", {"DAC_OVERRIDE"}),
        }
        for name, (secret_env, kept_caps) in expected.items():
            with self.subTest(app=name):
                prof = cat.get_profile(name)
                self.assertTrue(prof["env_defaults"][secret_env].startswith("{{secret:"), secret_env)
                dk = prof["adapters"]["tier3_docker"]
                self.assertEqual(self.ALL_CAPS - set(dk["cap_drop"]), kept_caps)
                self.assertTrue(dk["no_new_privileges"])
                self.assertLessEqual(len(prof["hardware_notes"]), 240)
                creds = {c["env"] for c in build_app_info(prof, get_profile=cat.get_profile)["credentials"] if c["kind"] == "generated"}
                self.assertIn(secret_env, creds)
        logins = {c["env"] for c in build_app_info(cat.get_profile("freshrss"), get_profile=cat.get_profile)["credentials"]}
        self.assertEqual(logins, {"FRESHRSS_ADMIN_USER", "FRESHRSS_ADMIN_PASSWORD", "FRESHRSS_API_PASSWORD"})  # not the CLI template
        fresh = cat.get_profile("freshrss")["env_defaults"]
        self.assertEqual(fresh["FRESHRSS_API_PASSWORD"], "{{secret:freshrss-api}}")
        self.assertIn("--api-password $FRESHRSS_API_PASSWORD", fresh["FRESHRSS_USER"])
        self.assertEqual(cat.get_profile("esphome-builder")["env_defaults"]["ESPHOME_DASHBOARD_USE_PING"], "true")
        self.assertEqual(cat.get_profile("librespeed")["env_defaults"]["TELEMETRY"], "false")
        self.assertEqual(cat.get_profile("samba-share")["adapters"]["tier3_docker"]["mounts"][0]["container"], "/storage")

    def test_passwords_never_travel_as_arguments(self) -> None:
        restic = json.dumps(AppCatalog().get_profile("restic-rest-server"))
        self.assertNotIn("-Bbc", restic)
        self.assertIn("htpasswd -B -i -c", restic)
        launcher = (Path(__file__).resolve().parent.parent / "scripts" / "apps" / "jellyfin_start.sh").read_text()
        self.assertIn("--data-binary @-", launcher)  # request bodies (with the password) go on stdin
        self.assertIn("refusing to start Jellyfin with an open setup wizard", launcher)
        self.assertIn("kill -TERM", launcher)  # a failed setup stops the server
        for step in ("/Startup/Configuration", "/Startup/User", "/Startup/RemoteAccess", "/Startup/Complete"):
            self.assertIn(step, launcher)
        with tempfile.TemporaryDirectory() as tmp:
            res = subprocess.run(["sh", str(Path(__file__).resolve().parent.parent / "scripts" / "apps" / "jellyfin_start.sh"), "true"],
                                 env={"PATH": os.environ.get("PATH", ""), "HOME": tmp}, capture_output=True, text=True, timeout=180)
        self.assertEqual(res.returncode, 1)
        self.assertIn("JELLYFIN_ADMIN_PASSWORD is not set", res.stderr)

    def test_new_stacks(self) -> None:
        cat = AppCatalog()
        stacks = {"nas-stack": ["samba-share", "filebrowser", "syncthing"],
                  "media-center-stack": ["jellyfin", "navidrome"],
                  "reading-stack": ["freshrss", "kiwix-offline-wiki"]}
        for name, apps in stacks.items():
            prof = cat.get_profile(name)
            self.assertEqual([s["app"] for s in prof["services"]], apps)
            for app in apps:
                cat.get_profile(app)  # every member exists
        info = build_app_info(cat.get_profile("media-center-stack"), get_profile=cat.get_profile)
        self.assertIn("JELLYFIN_ADMIN_PASSWORD", {c["env"] for c in info["credentials"]})

    def test_container_checks_cover_the_new_apps(self) -> None:
        import runpy

        # Dataclasses need the module registered even when this test runs alone.
        specs = runpy.run_path(str(Path(__file__).with_name("container_apps.py")))["SPECS"]
        for app in ("samba-share", "jellyfin", "freshrss", "librespeed", "esphome-builder", "restic-rest-server"):
            self.assertIn(app, specs)
            self.assertIsNotNone(specs[app].check)


class TestDashboardRedesign(unittest.TestCase):
    def test_graphs_palette_deploy_flow_and_empty_states(self) -> None:
        html = DASHBOARD_HTML
        for needle in ('id="cluster-graphs"', 'id="chart-cpu"', 'id="chart-mem"', 'id="chart-net"', 'id="chart-temp"',
                       "function chartSvg(", "function renderClusterGraphs(", "function nodeMiniCharts(", "function nodeDiskBars(",
                       "--c-cpu", "--c-net-down", 'id="app-detail-backdrop"', "function showDeployLogins(",
                       "function emptyStateEl(", "Nothing deployed yet", "Welcome to PhoneCluster", "No profiles match",
                       "open-link", "APP_CAT_ICONS"):
            self.assertIn(needle, html)
        # Still a single self-contained page
        self.assertNotIn("<script src=", html)
        self.assertNotIn("cdn", html.split("<script>", 1)[0].lower())
        for needle in ("function patchHtml(", "function inkSvg(", "function setPx(", 'class="lcd cold"', "prefers-reduced-motion"):
            self.assertIn(needle, html)
        # Charts build SVG from numbers only; labels go through esc()
        chart_js = html.split("function chartSvg(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("esc(", chart_js)


class TestDashboardLayout(unittest.TestCase):
    def test_main_sections_and_advanced_tools(self) -> None:
        html = DASHBOARD_HTML
        for tab in ("overview", "apps", "deploy", "logs", "settings"):
            self.assertIn(f'id="tab-{tab}"', html)
            self.assertIn(f'id="panel-{tab}"', html)
        primary = html.split('class="tabs-primary"', 1)[1].split("</div>", 1)[0]
        self.assertEqual(primary.count('role="tab"'), 5)
        advanced = html.split('id="tabs-advanced"', 1)[1].split("</div>", 1)[0]
        for tab in ("terminal", "jobs", "workloads", "network", "setup", "ingress"):
            self.assertIn(f'id="tab-{tab}"', advanced)
        # Advanced controls live outside the main sections
        settings = html.split('id="panel-settings"', 1)[1].split("</section>", 1)[0]
        self.assertIn('id="login-card"', settings)
        self.assertIn("pc dashboard-login on", settings)
        for advanced_card in ('id="ingress-card"', 'id="usb-hardening-card"', 'id="ops-alerts-card"', 'id="transport-card"'):
            self.assertNotIn(advanced_card, settings)
        self.assertIn('id="ingress-card"', html.split('id="panel-ingress"', 1)[1].split("</section>", 1)[0])
        logs = html.split('id="panel-logs"', 1)[1].split("</section>", 1)[0]
        self.assertIn('id="app-logs-viewer"', logs)
        self.assertIn('id="ops-live-logs-box"', logs)
        self.assertIn('id="login-chip"', html)
        self.assertIn("/api/auth/status", html)
        self.assertIn("/api/apps/info?name=", html)
        self.assertNotIn("cdn.", html.lower())
        self.assertNotIn("https://", html.split("<script>", 1)[0].split("<style>", 1)[0])


if __name__ == "__main__":
    unittest.main()
