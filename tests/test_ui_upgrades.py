"""Regression tests for Wave 1–3 UI polish, catalog metadata enrichment, and Compose import API."""

from __future__ import annotations

import gzip
import json
import re
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

from phonecluster import app_browser, pwa_assets, setup_checklist
from phonecluster.apps import AppCatalog, MAX_PROFILE_BYTES, default_apps_dir
from phonecluster.config import ClusterConfig, NodeConfig, create_default_config
from phonecluster.dashboard import DASHBOARD_HTML, DashboardHTTPServer
from phonecluster.master import MasterController


def _rel_luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    r, g, b = (int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))

    def _lin(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def _contrast_ratio(fg: str, bg: str) -> float:
    l1, l2 = sorted((_rel_luminance(fg), _rel_luminance(bg)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


def _extract_dashboard_script() -> str:
    match = re.search(r"<script>([\s\S]*?)</script>", DASHBOARD_HTML)
    assert match is not None, "DASHBOARD_HTML missing <script> block"
    return match.group(1)


def _tokenize_js(code: str) -> list[tuple[str, str, int]]:
    """Lightweight JS lexer handling comments, strings, template literals, and regex literals."""
    tokens: list[tuple[str, str, int]] = []
    i = 0
    n = len(code)
    line = 1
    prev_tok: tuple[str, str] | None = None
    regex_prev_words = {
        "return", "case", "throw", "in", "of", "typeof", "void",
        "delete", "new", "yield", "await", "else", "do",
    }
    regex_prev_punct = set("(=,[!&|?:;{}~^+-*%<>")
    while i < n:
        ch = code[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in " \t\r":
            i += 1
            continue
        if ch == "/" and i + 1 < n and code[i + 1] == "/":
            end = code.find("\n", i)
            if end == -1:
                end = n
            tokens.append(("comment", code[i:end], line))
            i = end
            continue
        if ch == "/" and i + 1 < n and code[i + 1] == "*":
            end = code.find("*/", i + 2)
            if end == -1:
                raise SyntaxError(f"Unterminated block comment at line {line}")
            seg = code[i : end + 2]
            tokens.append(("comment", seg, line))
            line += seg.count("\n")
            i = end + 2
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            j = i + 1
            start_line = line
            while j < n:
                c = code[j]
                if c == "\\":
                    if j + 1 < n and code[j + 1] == "\n":
                        line += 1
                    j += 2
                    continue
                if c == "\n":
                    if quote != "`":
                        raise SyntaxError(f"Unterminated string literal at line {start_line}")
                    line += 1
                if c == quote:
                    j += 1
                    break
                j += 1
            else:
                raise SyntaxError(f"Unterminated string literal at line {start_line}")
            tokens.append(("string", code[i:j], start_line))
            prev_tok = ("string", code[i:j])
            i = j
            continue
        if ch == "/":
            can_regex = (
                prev_tok is None
                or (prev_tok[0] == "punct" and prev_tok[1] in regex_prev_punct)
                or (prev_tok[0] == "ident" and prev_tok[1] in regex_prev_words)
            )
            if can_regex:
                j = i + 1
                in_class = False
                ok = False
                while j < n and code[j] != "\n":
                    c = code[j]
                    if c == "\\":
                        j += 2
                        continue
                    if c == "[":
                        in_class = True
                    elif c == "]":
                        in_class = False
                    elif c == "/" and not in_class:
                        j += 1
                        while j < n and code[j].isalpha():
                            j += 1
                        ok = True
                        break
                    j += 1
                if ok:
                    tokens.append(("regex", code[i:j], line))
                    prev_tok = ("regex", code[i:j])
                    i = j
                    continue
        if ch.isalpha() or ch in ("_", "$"):
            j = i + 1
            while j < n and (code[j].isalnum() or code[j] in ("_", "$")):
                j += 1
            val = code[i:j]
            tokens.append(("ident", val, line))
            prev_tok = ("ident", val)
            i = j
            continue
        if ch.isdigit():
            j = i + 1
            while j < n and (code[j].isalnum() or code[j] in (".", "_")):
                j += 1
            val = code[i:j]
            tokens.append(("num", val, line))
            prev_tok = ("num", val)
            i = j
            continue
        tokens.append(("punct", ch, line))
        prev_tok = ("punct", ch)
        i += 1
    return tokens


SINGLE_SERVICE_COMPOSE = """\
services:
  mywebapp:
    image: nginx:1.27-alpine
    ports:
      - "18080:80"
    environment:
      - API_SECRET=supersecretvalue123
      - APP_MODE=production
    volumes:
      - ./data:/usr/share/nginx/html
"""

MULTI_SERVICE_COMPOSE = """\
services:
  web:
    image: nginx:1.27-alpine
    ports:
      - "18081:80"
  cache:
    image: redis:7-alpine
    ports:
      - "16379:6379"
"""

PRIVILEGED_COMPOSE = """\
services:
  evil:
    image: alpine:3.20
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
"""


class TestDashboardComposeAndCatalogApi(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.custom_dir = Path(self._tmp.name) / "custom"
        self.custom_dir.mkdir(parents=True, exist_ok=True)
        self.repo_custom_dir = default_apps_dir() / "custom"
        self._repo_custom_before = (
            sorted(p.name for p in self.repo_custom_dir.iterdir())
            if self.repo_custom_dir.exists()
            else None
        )

        self.cfg = create_default_config(master_host="127.0.0.1", worker_hosts=["192.168.1.50"])
        self.cfg.dashboard_require_auth = True
        self.token = self.cfg.auth_token
        self.ctrl = MasterController(self.cfg)
        # Keep real built-in apps/ readable while isolating apps/custom/ inside temp dir.
        self.ctrl.apps.catalog = AppCatalog(apps_dir=default_apps_dir(), custom_dir=self.custom_dir)

        self.dash = DashboardHTTPServer(
            ("127.0.0.1", 0),
            self.ctrl,
            enable_pairing_beacon=False,
            enable_usb_watchdog=False,
            enable_transport_prober=False,
            enable_ingress=False,
            enable_alerts=False,
        )
        self.port = self.dash.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.thread = threading.Thread(target=self.dash.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.dash.shutdown()
        self.dash.server_close()
        self.thread.join(timeout=20.0)

    def _request(
        self,
        path: str,
        *,
        body: dict | None = None,
        token: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict]:
        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        data = None
        method = "GET"
        if body is not None:
            method = "POST"
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=10.0) as resp:
                raw = resp.read()
                if resp.headers.get("Content-Encoding") == "gzip":
                    raw = gzip.decompress(raw)
                return resp.status, json.loads(raw.decode("utf-8")) if raw else {}
        except urllib.error.HTTPError as exc:
            with exc:
                raw = exc.read()
                return exc.code, json.loads(raw.decode("utf-8")) if raw else {}

    def _assert_custom_dirs_untouched(self) -> None:
        self.assertEqual(list(self.custom_dir.iterdir()), [], "isolated custom dir should remain empty")
        repo_after = (
            sorted(p.name for p in self.repo_custom_dir.iterdir())
            if self.repo_custom_dir.exists()
            else None
        )
        self.assertEqual(repo_after, self._repo_custom_before, "repo apps/custom/ must not be modified")

    def test_import_compose_auth_and_csrf_guards(self) -> None:
        code, data = self._request("/api/apps/import-compose", body={"compose": SINGLE_SERVICE_COMPOSE})
        self.assertEqual(code, 401, data)

        code, data = self._request(
            "/api/apps/import-compose",
            body={"compose": SINGLE_SERVICE_COMPOSE},
            token=self.token,
            extra_headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(code, 403, data)
        self._assert_custom_dirs_untouched()

    def test_import_compose_validation_errors_and_size_limit(self) -> None:
        # Empty / whitespace compose -> 400
        code, data = self._request("/api/apps/import-compose", body={"compose": "   \n"}, token=self.token)
        self.assertEqual(code, 400, data)
        self.assertFalse(data.get("ok"))

        # Invalid YAML / non-compose -> 400
        code, data = self._request(
            "/api/apps/import-compose",
            body={"compose": "not_a_compose:\n  - just: [unclosed"},
            token=self.token,
        )
        self.assertEqual(code, 400, data)
        self.assertFalse(data.get("ok"))

        # Privileged / docker.sock hard-blocked -> 400
        code, data = self._request(
            "/api/apps/import-compose",
            body={"compose": PRIVILEGED_COMPOSE},
            token=self.token,
        )
        self.assertEqual(code, 400, data)
        self.assertFalse(data.get("ok"))
        self.assertIn("privileged", str(data.get("error", "")).lower())

        # Multi-service without `service` -> 400 with sorted `services` list
        code, data = self._request(
            "/api/apps/import-compose",
            body={"compose": MULTI_SERVICE_COMPOSE},
            token=self.token,
        )
        self.assertEqual(code, 400, data)
        self.assertEqual(data.get("services"), ["cache", "web"])

        # Compose exceeding MAX_PROFILE_BYTES -> 413 (both handler check and body cap check)
        just_over = "services:\n  big:\n    image: alpine:3.20\n    # " + ("x" * MAX_PROFILE_BYTES)
        code, data = self._request("/api/apps/import-compose", body={"compose": just_over}, token=self.token)
        self.assertEqual(code, 413, data)

        way_over = "x" * (MAX_PROFILE_BYTES + 8192)
        code, data = self._request("/api/apps/import-compose", body={"compose": way_over}, token=self.token)
        self.assertEqual(code, 413, data)

        self._assert_custom_dirs_untouched()

    def test_import_compose_single_multi_and_dry_run_roundtrip(self) -> None:
        # 1. Valid single-service compose -> hardened profile, no write to disk
        code, data = self._request(
            "/api/apps/import-compose",
            body={"compose": SINGLE_SERVICE_COMPOSE},
            token=self.token,
        )
        self.assertEqual(code, 200, data)
        self.assertTrue(data.get("ok"))
        self.assertEqual(data.get("service"), "mywebapp")
        self.assertEqual(data.get("services"), ["mywebapp"])
        profile = data["profile"]
        docker_cfg = profile["adapters"]["tier3_docker"]
        self.assertEqual(docker_cfg["cap_drop"], ["ALL"])
        self.assertTrue(docker_cfg["no_new_privileges"])
        secret_ref = profile["env_defaults"]["API_SECRET"]
        self.assertTrue(secret_ref.startswith("{{secret:") and secret_ref.endswith("}}"), secret_ref)
        self.assertNotIn("supersecretvalue123", json.dumps(data))
        self._assert_custom_dirs_untouched()

        # 2. Round-trip converted profile through POST /api/apps/import with dry_run=True
        code, review = self._request(
            "/api/apps/import",
            body={"profile": profile, "dry_run": True},
            token=self.token,
        )
        self.assertEqual(code, 200, review)
        self.assertTrue(review.get("valid"), review)
        self._assert_custom_dirs_untouched()

        # 3. Multi-service compose with explicit service + custom name + category
        code, multi = self._request(
            "/api/apps/import-compose",
            body={
                "compose": MULTI_SERVICE_COMPOSE,
                "service": "cache",
                "name": "my-fast-cache",
                "category": "databases",
            },
            token=self.token,
        )
        self.assertEqual(code, 200, multi)
        self.assertTrue(multi.get("ok"))
        self.assertEqual(multi.get("service"), "cache")
        self.assertEqual(multi.get("name"), "my-fast-cache")
        self.assertEqual(multi.get("services"), ["cache", "web"])
        self.assertEqual(multi["profile"]["name"], "my-fast-cache")
        self.assertEqual(multi["profile"]["category"], "databases")
        self._assert_custom_dirs_untouched()

    def test_catalog_api_full_cached_and_filtered_enrichment(self) -> None:
        # Full cached catalog (twice to exercise cache hit as well)
        code1, full1 = self._request("/api/apps/catalog", token=self.token)
        self.assertEqual(code1, 200)
        code2, full2 = self._request(
            "/api/apps/catalog",
            token=self.token,
            extra_headers={"Accept-Encoding": "gzip"},
        )
        self.assertEqual(code2, 200)
        self.assertEqual(full1["count"], full2["count"])

        by_name = {p["name"]: p for p in full1["profiles"]}
        pcsx2 = by_name["pcsx2"]
        self.assertEqual(pcsx2["arches"], ["amd64"])
        self.assertTrue(pcsx2["requires_amd64"])
        self.assertTrue(pcsx2["browser_gui"])
        self.assertTrue(pcsx2["gamepad"])

        libreoffice = by_name["libreoffice"]
        self.assertIn("arm64", libreoffice["arches"])
        self.assertIn("amd64", libreoffice["arches"])
        self.assertFalse(libreoffice["requires_amd64"])
        self.assertTrue(libreoffice["browser_gui"])
        self.assertFalse(libreoffice["gamepad"])

        stacks = [p for p in full1["profiles"] if p.get("type") == "stack"]
        self.assertTrue(stacks, "expected built-in stacks in catalog")
        for st in stacks:
            self.assertIn("total_min_ram_mb", st, st["name"])
            self.assertIsInstance(st["total_min_ram_mb"], int)
            self.assertIn("arches", st, st["name"])
            self.assertIsInstance(st["arches"], list)

        # Filtered ?search=pcsx2
        code, searched = self._request("/api/apps/catalog?search=pcsx2", token=self.token)
        self.assertEqual(code, 200)
        s_map = {p["name"]: p for p in searched["profiles"]}
        self.assertIn("pcsx2", s_map)
        self.assertTrue(s_map["pcsx2"]["requires_amd64"])
        self.assertTrue(s_map["pcsx2"]["browser_gui"])
        self.assertTrue(s_map["pcsx2"]["gamepad"])

        # Filtered ?category=retro (emulators)
        code, retro = self._request("/api/apps/catalog?category=retro", token=self.token)
        self.assertEqual(code, 200)
        self.assertGreater(retro["count"], 0)
        g_map = {p["name"]: p for p in retro["profiles"]}
        self.assertIn("pcsx2", g_map)
        self.assertTrue(all(p.get("category") == "retro" for p in retro["profiles"]))
        self.assertTrue(all("arches" in p and "browser_gui" in p and "gamepad" in p for p in retro["profiles"]))


class TestAppBrowserSetupAndPwaUpgrades(unittest.TestCase):
    def test_app_browser_labels_summary_and_info(self) -> None:
        self.assertEqual(app_browser.CATEGORY_LABELS["retro"], "Emulators & Retro")
        self.assertEqual(app_browser.CATEGORY_LABELS["gaming"], "Game Servers")
        cat = AppCatalog()

        pcsx2_sum = app_browser.summarize_profile(cat.get_profile("pcsx2"), get_profile=cat.get_profile)
        self.assertEqual(pcsx2_sum["arches"], ["amd64"])
        self.assertTrue(pcsx2_sum["requires_amd64"])
        self.assertTrue(pcsx2_sum["browser_gui"])
        self.assertTrue(pcsx2_sum["gamepad"])

        lo_sum = app_browser.summarize_profile(cat.get_profile("libreoffice"), get_profile=cat.get_profile)
        self.assertTrue(lo_sum["browser_gui"])
        self.assertFalse(lo_sum["gamepad"])
        self.assertFalse(lo_sum["requires_amd64"])

        pcsx2_info = app_browser.build_app_info(cat.get_profile("pcsx2"), get_profile=cat.get_profile)
        self.assertTrue(pcsx2_info["requires_amd64"])
        self.assertTrue(pcsx2_info["browser_gui"])
        self.assertTrue(pcsx2_info["gamepad"])
        rendered = "\n".join(app_browser.render_app_info(pcsx2_info))
        self.assertIn("web desktop GUI (gamepad supported)", rendered)

        # Mixed-architecture synthetic stack: empty intersection + requires_amd64=True
        members = {
            "arm-only": {
                "name": "arm-only", "type": "app", "category": "it", "arches": ["arm64"],
                "min_ram_mb": 256, "preferred_tiers": [3], "ports": [], "adapters": {"tier3_docker": {"image": "a:1"}},
            },
            "pc-gui": {
                "name": "pc-gui", "type": "app", "category": "gaming", "arches": ["amd64"], "tags": ["emulator"],
                "min_ram_mb": 1024, "preferred_tiers": [3],
                "ports": [{"proto": "tcp", "internal": 3000, "expose": 3000}, {"proto": "tcp", "internal": 3001, "expose": 3001}],
                "adapters": {"tier3_docker": {"image": "b:1"}},
            },
        }
        mixed_stack = {
            "name": "mixed-stack", "type": "stack", "category": "gaming",
            "services": [{"app": "arm-only"}, {"app": "pc-gui"}],
        }
        st_sum = app_browser.summarize_profile(mixed_stack, get_profile=members.__getitem__)
        self.assertEqual(st_sum["arches"], [])
        self.assertTrue(st_sum["requires_amd64"])
        self.assertEqual(st_sum["total_min_ram_mb"], 1280)
        self.assertTrue(st_sum["browser_gui"])
        self.assertTrue(st_sum["gamepad"])

        st_info = app_browser.build_app_info(mixed_stack, get_profile=members.__getitem__)
        st_text = "\n".join(app_browser.render_app_info(st_info))
        self.assertIn("mixed arches (needs amd64 worker)", st_text)
        self.assertIn("[amd64]", st_text)

    def test_setup_checklist_uses_pc_add(self) -> None:
        cfg = ClusterConfig(
            cluster_name="t",
            auth_token="local-test-token-0123456789",
            nodes=[NodeConfig(id="pi", host="127.0.0.1", role="master")],
        )
        ctrl = SimpleNamespace(
            config=cfg,
            config_lock=threading.RLock(),
            app_backups=SimpleNamespace(
                deployed_apps=lambda: {},
                policy=lambda: SimpleNamespace(enabled=False),
            ),
        )
        steps = {s["id"]: s for s in setup_checklist.build(ctrl, login_required=False, remote_mode=lambda: "")}
        self.assertEqual(steps["phone"]["command"], "pc add")

    def test_pwa_assets_css_and_offline_contrast(self) -> None:
        self.assertIn('input:not([type="checkbox"]):not([type="radio"])', pwa_assets.MOBILE_PWA_CSS)
        self.assertIn("#shortcuts-modal table", pwa_assets.MOBILE_PWA_CSS)
        offline = pwa_assets.OFFLINE_HTML.decode("utf-8")
        for fill, text in (("#c2d264", "#161d0a"), ("#1f4257", "#ffffff")):  # the button, dark and light
            self.assertIn(f"--accent-fill: {fill}; --accent-fg: {text};", offline)
            self.assertGreaterEqual(_contrast_ratio(fill, text), 4.5)


class TestDashboardHtmlSecurityAndUxContracts(unittest.TestCase):
    def test_live_logs_message_and_request_guard(self) -> None:
        script = _extract_dashboard_script()
        norm_fn = re.search(r"function _normLogEntry\([^\n]*\n[\s\S]*?\n\}", script)
        self.assertIsNotNone(norm_fn)
        self.assertIn("obj.message", norm_fn.group(0))

        recent_fn = re.search(r"async function loadRecentClusterLogs\([^\n]*\n[\s\S]*?\n\}", script)
        self.assertIsNotNone(recent_fn)
        self.assertIn("appRequestGuard()", recent_fn.group(0))
        self.assertIn("catch", recent_fn.group(0))

    def test_scrub_sensitive_dom_contracts(self) -> None:
        script = _extract_dashboard_script()
        scrub_fn = re.search(r"function scrubSensitiveDom\([^\n]*\n[\s\S]*?\n\}", script)
        self.assertIsNotNone(scrub_fn)
        body = scrub_fn.group(0)
        for needle in (
            "_wave1LogAbort.abort()",
            "remote-new-device",
            "notify-body",
            "attention-card",
            "setup-card",
            "reliability-backups",
            "reliability-offsite",
            "closeBackupDialog()",
            "radios-bridges",
            "ops-live-logs-box",
            "ops-log-apps-list",
            "closeAppDetail()",
            "closeNodeTlsEditor()",
            "setAppBadgeCount(0)",
        ):
            self.assertIn(needle, body, f"scrubSensitiveDom missing {needle}")

    def test_show_deploy_logins_uses_copy_text(self) -> None:
        script = _extract_dashboard_script()
        fn = re.search(r"async function showDeployLogins\([^\n]*\n[\s\S]*?\n\}", script)
        self.assertIsNotNone(fn)
        self.assertIn("copyText(", fn.group(0))
        self.assertNotIn("navigator.clipboard.writeText", fn.group(0))

    def test_last_updated_has_no_aria_live_polite(self) -> None:
        match = re.search(r'<[^>]*\bid="last-updated"[^>]*>', DASHBOARD_HTML)
        self.assertIsNotNone(match)
        self.assertNotIn('aria-live="polite"', match.group(0))

    def test_zero_duplicate_top_level_declarations_and_balanced_syntax(self) -> None:
        script = _extract_dashboard_script()
        tokens = _tokenize_js(script)

        # Balanced braces / parens / brackets
        stack: list[tuple[str, int]] = []
        pairs = {"{": "}", "(": ")", "[": "]"}
        close_to_open = {v: k for k, v in pairs.items()}
        for kind, val, ln in tokens:
            if kind != "punct":
                continue
            if val in pairs:
                stack.append((val, ln))
            elif val in close_to_open:
                self.assertTrue(stack and stack[-1][0] == close_to_open[val], f"Unmatched {val} at script line {ln}")
                stack.pop()
        self.assertEqual(stack, [], f"Unclosed delimiters: {stack}")

        # Zero duplicate top-level let/const/function/var/class declarations
        non_comment = [(k, v, ln) for k, v, ln in tokens if k != "comment"]
        depth = 0
        paren_depth = 0
        top_decls: dict[str, tuple[str, int]] = {}
        dups: list[tuple[str, tuple[str, int], tuple[str, int]]] = []
        for idx, (kind, val, ln) in enumerate(non_comment):
            if kind == "punct":
                if val == "{":
                    depth += 1
                elif val == "}":
                    depth -= 1
                elif val == "(":
                    paren_depth += 1
                elif val == ")":
                    paren_depth -= 1
            elif depth == 0 and paren_depth == 0 and kind == "ident" and val in ("let", "const", "function", "var", "class"):
                nxt = non_comment[idx + 1] if idx + 1 < len(non_comment) else None
                if nxt and nxt[0] == "ident":
                    ident = nxt[1]
                    if ident in top_decls:
                        dups.append((ident, top_decls[ident], (val, ln)))
                    else:
                        top_decls[ident] = (val, ln)
        self.assertEqual(dups, [], f"Duplicate top-level JS declarations: {dups}")

    def test_no_inner_html_after_usbh_el_and_in_safe_renderers(self) -> None:
        script = _extract_dashboard_script()
        pos = script.find("function _usbhEl(")
        self.assertGreater(pos, 0)
        for line in script[pos:].splitlines():
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue
            self.assertNotIn("innerHTML", line, f"Unexpected innerHTML after _usbhEl: {stripped}")
        for fn_name in ("renderSearchResults", "renderPhonePage"):
            fn = re.search(rf"function {fn_name}\([^\n]*\n[\s\S]*?\n\}}", script)
            self.assertIsNotNone(fn, fn_name)
            self.assertNotIn("innerHTML", fn.group(0), fn_name)

    def test_port_link_info_separates_http_https_and_non_http_tcp(self) -> None:
        script = _extract_dashboard_script()
        self.assertIn("_NON_HTTP_TCP_PORTS", script)
        non_http = re.search(r"const _NON_HTTP_TCP_PORTS = new Set\(\[([\s\S]*?)\]\);", script)
        self.assertIsNotNone(non_http)
        nums = {int(x) for x in re.findall(r"\d+", non_http.group(1))}
        for port in (5432, 6379, 1883, 25565):
            self.assertIn(port, nums, f"Port {port} should be classified as non-HTTP TCP")

        https_ports = re.search(r"const _HTTPS_APP_PORTS = new Set\(\[([\s\S]*?)\]\);", script)
        self.assertIsNotNone(https_ports)
        self.assertIn(3001, {int(x) for x in re.findall(r"\d+", https_ports.group(1))})

        fn = re.search(r"function _portLinkInfo\([^\n]*\n[\s\S]*?\n\}", script)
        self.assertIsNotNone(fn)
        body = fn.group(0)
        self.assertIn("internal === 3001", body)
        self.assertIn("internal === 3000", body)
        self.assertIn("'https:'", body)
        self.assertIn("'http:'", body)
        self.assertIn("_NON_HTTP_TCP_PORTS.has(", body)

    def test_wcag_aa_contrast_for_updated_light_colors(self) -> None:
        for fg, bg in (("#4c3bc7", "#efecfc"), ("#9c2a20", "#fceae8"), ("#c53d34", "#ffffff")):
            self.assertGreaterEqual(_contrast_ratio(fg, bg), 4.5, f"{fg} on {bg}")


if __name__ == "__main__":
    unittest.main()
