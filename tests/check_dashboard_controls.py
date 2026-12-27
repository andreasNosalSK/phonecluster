"""Optional browser checks. Run with PYTHONPATH=. python3 tests/check_dashboard_controls.py.

PC_BROWSER=firefox or PC_BROWSER=webkit runs them there instead of in Chromium (see tests/browser_choice.py).
PC_PLAYWRIGHT_TRACE_DIR=<dir> records a Playwright trace per test there (CI uploads them on failure).
"""

import os
import re
import sys
import threading
import unittest
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

from phonecluster.dashboard import _DASHBOARD_UTF8, _split_dashboard_page

sys.path.insert(0, str(Path(__file__).resolve().parent))
from browser_choice import BROWSER, frames_drawn, launch  # noqa: E402

PAGE_FILES = _split_dashboard_page(_DASHBOARD_UTF8)  # what a browser really gets


class DashboardControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.driver = sync_playwright().start()
        cls.addClassCleanup(cls.driver.stop)
        cls.browser = launch(cls.driver)
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.context = self.browser.new_context()
        self.addCleanup(self.context.close)
        trace_dir = os.environ.get("PC_PLAYWRIGHT_TRACE_DIR", "")
        if trace_dir:
            self.context.tracing.start(screenshots=True, snapshots=True)
            self.addCleanup(self.save_trace, trace_dir)
        self.page = self.context.new_page()
        self.addCleanup(self.page.close)
        self.page.set_default_timeout(10000)  # WebKit takes seconds for its first picture
        self.page_errors = []
        self.page.on("pageerror", lambda exc: self.page_errors.append(str(exc)))
        self.nodes = [{"id": "phone-a", "role": "worker", "tier": 1, "host": "phone-a.test"}]
        self.jobs = []
        self.calls = []
        self.held = []
        self.hold_paths = set()
        self.details = {}
        self.get_json = {}
        self.responses = {
            "/api/terminal/exec": {"results": []},
            "/api/map": {"ok_count": 0, "fail_count": 1, "wall_sec": 1,
                         "results": [{"ok": False, "node_id": "phone-a", "label": "check",
                                      "stdout": "collection complete", "stderr": "assertion failed",
                                      "error": "worker detail"}]},
            "/api/pipeline": {"ok": True, "steps_completed": 1, "steps_total": 1,
                              "results": [{"ok": True, "name": "Submitted step", "step_index": 1,
                                           "node_id": "phone-a", "stdout": "output", "stderr": "warning"}]},
        }
        self.page.route("**/*", self.handle)
        self.page.add_init_script("sessionStorage.setItem('pc_token', 'fixture')")
        if BROWSER == "webkit":  # see answer_304()
            self.page.add_init_script("""const send = window.fetch;
                window.fetch = (...args) => send(...args).then(r => (r.headers.get('X-Test-Status')
                    ? new Response(null, { status: Number(r.headers.get('X-Test-Status')), headers: r.headers }) : r));""")
        self.page.goto("http://dashboard.test/")
        expect(self.page.locator("article[data-node-id='phone-a']")).to_have_count(1)
        self.page.locator("#poll-select").select_option("0")

    def tearDown(self):
        self.assertEqual(self.page_errors, [])

    def save_trace(self, trace_dir):
        os.makedirs(trace_dir, exist_ok=True)
        self.context.tracing.stop(path=os.path.join(trace_dir, self.id().rsplit(".", 1)[-1] + ".zip"))

    def handle(self, route):
        path = urlsplit(route.request.url).path
        if path in PAGE_FILES:
            route.fulfill(content_type=PAGE_FILES[path][0], body=PAGE_FILES[path][1])
        elif path == "/api/live":
            route.fulfill(headers={"Date": formatdate(100000, usegmt=True)},
                          json={"summary": {"cluster_name": "fixture", "timestamp": 100000.5,
                                            "nodes": self.nodes, "nodes_total": len(self.nodes)},
                                "jobs": self.jobs})
        elif path == "/api/phone/details":
            node = parse_qs(urlsplit(route.request.url).query).get("node_id", [""])[0]
            route.fulfill(json=self.details.get(node) or {
                "node_id": node, "now": 1, "recovery": {"apps": []}, "connection": {"available": False}})
        elif route.request.method == "GET" and path in self.get_json:
            route.fulfill(json=self.get_json[path])
        elif route.request.method == "POST":
            self.calls.append((path, route.request.post_data_json))
            if path in self.hold_paths:
                self.held.append(route)
            else:
                route.fulfill(json=self.responses.get(path, {}))
        else:
            route.fulfill(json={})

    def answer_304(self, route, headers=None):
        """Playwright cannot send a 304 in WebKit, so there the page's own fetch() turns a marked answer into one."""
        if BROWSER == "webkit":
            route.fulfill(headers={**(headers or {}), "X-Test-Status": "304"})
        else:
            route.fulfill(status=304, headers=headers or {})

    def open_advanced_tab(self, name):
        toggle = self.page.locator("#btn-advanced-toggle")
        if not toggle.is_visible():  # on a phone the advanced tools live under Settings
            self.page.locator("#tab-settings").click()
        if toggle.get_attribute("aria-expanded") != "true":
            toggle.click()
        expect(toggle).to_have_attribute("aria-expanded", "true")
        self.page.locator(f"#tab-{name}").click()
        expect(self.page.locator(f"#panel-{name}")).to_be_visible()

    def test_scheduled_jobs_show_their_last_result(self):
        job = {"schedule": "0 3 * * *", "paused": False, "running": None, "last_run_ts": 1796526000, "last_ok": True,
               "last_error": "", "last_returncode": 0, "last_node_id": "phone-a", "last_output": ""}
        self.get_json["/api/cron"] = {"enabled": True, "state_error": "", "timezone": "CET", "jobs": [
            {**job, "job_id": "cleanup", "last_output": "<img src=x onerror=alert(1)>"},
            {**job, "job_id": "broken", "last_ok": False, "last_error": "exit code 3", "last_returncode": 3},
            {**job, "job_id": "busy", "running": {"since": 1796526000, "node_id": "phone-a"}},
            {**job, "job_id": "new", "last_run_ts": 0, "last_ok": None, "last_returncode": None, "last_node_id": ""}]}
        self.page.evaluate("loadWave2ResilienceSection()")
        rows = self.page.locator("#ops-cron-jobs > div")
        expect(rows).to_have_count(4)
        self.assertEqual(rows.locator(".pill").all_text_contents(), ["OK", "Failed", "Running", "Not run yet"])
        self.assertEqual(rows.nth(0).locator("pre").text_content(), "<img src=x onerror=alert(1)>")
        self.assertIn("on phone-a: exit code 3", rows.nth(1).text_content())
        self.assertEqual(rows.nth(0).locator("code").text_content(), "0 3 * * * CET")
        self.page.evaluate("() => { const late = loadWave2ResilienceSection(); clearToken(true); return late; }")
        self.assertEqual(rows.count(), 0)

    def test_page_comes_back_when_its_script_did_not_arrive(self):
        script = next(path for path in PAGE_FILES if path != "/")
        asked = []

        def first_time_missing(route):
            asked.append(route.request.url)
            if len(asked) == 1:
                route.fulfill(status=404, json={"error": "not found"})
            else:
                route.fallback()

        self.page.route(f"**{script}", first_time_missing)
        self.page.goto("http://dashboard.test/")
        expect(self.page.locator("#last-updated")).to_contain_text("trying again")
        expect(self.page.locator("article[data-node-id='phone-a']")).to_have_count(1, timeout=8000)
        self.assertEqual(len(asked), 2)

    def test_first_live_data_is_asked_for_once_and_before_the_script(self):
        asked = []
        script = next(path for path in PAGE_FILES if path != "/")

        def slow_script(route):
            self.page.wait_for_timeout(1500)
            asked.append("script answered")
            route.fallback()

        def live(route):
            asked.append(route.request.headers.get("authorization"))
            route.fallback()

        self.page.route(f"**{script}", slow_script)
        self.page.route("**/api/live*", live)
        self.page.goto("http://dashboard.test/")
        expect(self.page.locator("article[data-node-id='phone-a']")).to_have_count(1)
        self.assertEqual(asked, ["Bearer fixture", "script answered"])
        age = self.page.evaluate("(performance.now() - _sampleMonotonicMs) / 1000")
        self.assertGreater(age, 1.0, "the wait for the script counts as age of the numbers")

    def test_phone_apps_retry_restart_and_lock(self):
        requests = []

        def inventory(route):
            requests.append(urlsplit(route.request.url).query)
            if len(requests) == 1:
                route.fulfill(status=502, json={"error": "worker unavailable"})
            elif len(requests) == 2:
                route.fulfill(json={"services": [{"node_id": "phone-a", "name": "web", "status": "running"}]})
            else:
                route.fulfill(json={"services": []})

        self.page.route("**/api/apps/deployed*", inventory)
        self.responses["/api/apps/action"] = {"ok": True}
        self.page.evaluate("deployedServicesCache = [{name: 'other', node_id: 'phone-b'}]")
        self.page.locator("[data-action='page']").click()
        body = self.page.locator("#phone-body")
        expect(body).to_contain_text("Could not load apps")
        body.get_by_role("button", name="Retry", exact=True).click()
        expect(body).to_contain_text("web")
        body.get_by_role("button", name="Restart", exact=True).click()
        expect(body).to_contain_text("No apps on this phone")
        self.assertEqual(requests, ["node_id=phone-a"] * 3)
        self.assertEqual(self.page.evaluate("deployedServicesCache[0].name"), "other")
        self.page.evaluate("clearToken(true)")
        expect(self.page.locator("#phone-modal")).to_be_hidden()
        expect(body).to_be_empty()
        self.page.locator("[data-action='page']").click()
        expect(body).to_contain_text("Unlock")
        self.assertEqual(len(requests), 3)

    def phone_details_fixture(self):
        return {
            "node_id": "phone-a", "now": 100000,
            "recovery": {"failover_enabled": True, "apps": [{
                "app": "db", "mode": "manual", "keeps_data": True, "automatic": "blocked", "held": False,
                "why": "Keeps data, so it is not moved automatically. The alert gives the restore command",
                "waiting": {"since": 99400, "note": "", "command": "pc failover restore db --to phone-b"},
                "backup": {
                    "enabled": True, "health": "retrying", "last_success_at": 96400, "last_attempt_at": 99900,
                    "last_attempt_failed": True, "last_error": "worker unreachable", "last_verify_at": 96500,
                    "last_verify_ok": True, "last_verify_error": "",
                    "usable": {"snapshot_id": "snap-1", "created_at": 96400, "source_node": "phone-a",
                               "from_this_phone": True},
                    "note": "The last backup attempt failed 2 min ago (worker unreachable). "
                            "A restore would use the older verified backup from 60 min ago"}}]},
            "connection": {
                "available": True, "has_dual_plane": True, "state": "failover_wifi_only", "control_plane": "wifi",
                "data_plane": "wifi", "manual_override": "",
                "fallback": {"active": True, "since": 99000, "cause": "usb plane failed (2/2 consecutive failures)"},
                "usb": {"configured": True, "status": "down", "last_ok_ts": 98980, "last_checked_ts": 99990,
                        "latency_ms": None, "last_error": "timed out"},
                "wifi": {"configured": True, "status": "up", "last_ok_ts": 99995, "last_checked_ts": 99995,
                         "latency_ms": 40, "last_error": ""},
                "last_recovery": None, "failovers": 1, "recoveries": 0,
                "timeline": [
                    {"ts": 99500, "source": "usb_watchdog", "kind": "stage1_link_bounce", "tone": "bad",
                     "text": "USB watchdog restarted the USB network link (it did not help)", "detail": "still down"},
                    {"ts": 99000, "source": "transport", "kind": "failover", "tone": "warn",
                     "text": "Switched to Wi-Fi only", "detail": "usb plane failed"}]}}

    def test_phone_page_shows_recovery_and_connection_and_lock_clears_them(self):
        self.details["phone-a"] = self.phone_details_fixture()
        self.page.route("**/api/apps/deployed*", lambda route: route.fulfill(
            json={"services": [{"node_id": "phone-a", "name": "db", "status": "running"}]}))
        self.page.locator("[data-action='page']").click()
        body = self.page.locator("#phone-body")
        expect(body).to_contain_text("If this phone fails")
        expect(body).to_contain_text("needs you")
        expect(body).to_contain_text("Backup a restore would use: 60 min ago")
        expect(body).to_contain_text("Last attempt failed 2 min ago: worker unreachable")
        expect(body).to_contain_text("A restore would use the older verified backup from 60 min ago")
        expect(body).to_contain_text("pc failover restore db --to phone-b")
        expect(body.locator(".pill", has_text="backup 60 min ago")).to_have_count(1)
        expect(body).to_contain_text("Using Wi-Fi only since 17 min ago")
        expect(body).to_contain_text("Why: usb plane failed")
        expect(body).to_contain_text("Last good probe: USB down, last good 17 min ago · Wi-Fi, last good 5s ago (40 ms)")
        expect(body.locator(".phone-timeline li")).to_have_count(2)
        expect(body).to_contain_text("Backup and connection details as of")
        self.details["phone-a"]["recovery"]["apps"][0]["backup"].update(
            last_error="partial archive", last_attempt_failed=False, usable=None, note="")
        body.get_by_role("button", name="Refresh details").click()
        expect(body).to_contain_text("partial archive")
        expect(body).to_contain_text("backup failing")
        self.page.evaluate("clearToken(true)")
        expect(self.page.locator("#phone-modal")).to_be_hidden()
        expect(body).to_be_empty()
        self.assertIsNone(self.page.evaluate("_phoneDetails"))

    def test_phone_details_failure_offers_retry_and_late_details_stay_out_after_lock(self):
        replies = []

        def details(route):
            replies.append(route)
            if len(replies) == 1:
                route.fulfill(status=503, json={"error": "unavailable"})
            elif len(replies) == 2:
                route.fulfill(json=self.phone_details_fixture())
            else:
                self.held.append(route)

        self.page.route("**/api/phone/details*", details)
        self.page.route("**/api/apps/deployed*", lambda route: route.fulfill(json={"services": []}))
        self.page.locator("[data-action='page']").click()
        body = self.page.locator("#phone-body")
        expect(body).to_contain_text("Could not load backup and connection details")
        body.get_by_role("button", name="Retry", exact=True).click()
        expect(body).to_contain_text("If this phone fails")
        with self.page.expect_request("**/api/phone/details*"):
            self.page.evaluate("loadPhoneApps()")
        self.page.evaluate("clearToken(true); sessionStorage.setItem('pc_token', 'fixture')")
        self.held[0].fulfill(json=self.phone_details_fixture())
        self.page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
        self.assertIsNone(self.page.evaluate("_phoneDetails"))
        expect(body).to_be_empty()

    def test_live_refresh_restores_focus_by_action_and_app_in_the_phone_dialog(self):
        self.get_json["/api/apps/deployed"] = {"services": [
            {"node_id": "phone-a", "name": name, "status": "running"} for name in ("web", "db")]}
        self.page.locator("[data-action='page']").click()
        self.page.wait_for_function("() => _phoneDetails !== null && _phoneApps !== null")
        body = self.page.locator("#phone-body")
        for control in (body.locator(".copyable"), body.get_by_role("checkbox"),
                        body.get_by_role("button", name="Terminal")):
            control.focus()
            self.page.evaluate("refreshLive({fresh: false})")
            expect(control).to_be_focused()
        restart = body.get_by_role("button", name="Restart")
        restart.first.focus()
        self.page.evaluate("_phoneApps.reverse(); refreshLive({fresh: false})")
        expect(restart.last).to_be_focused()
        self.page.evaluate("_phoneApps.pop(); refreshLive({fresh: false})")
        expect(self.page.get_by_role("button", name="Close phone page")).to_be_focused()

    def test_unhealthy_phone_is_distinct_from_an_offline_phone(self):
        self.nodes[0].update(online=False, health_unhealthy=True, error="HTTP 503")
        self.page.evaluate("refreshLive({fresh: false})")
        card = self.page.locator("article[data-node-id='phone-a']")
        expect(card).to_contain_text("Health unavailable")
        expect(card).to_contain_text("HTTP 503")
        card.locator("[data-action='page']").click()
        body = self.page.locator("#phone-body")
        expect(body).to_contain_text("Apps may still be running")
        expect(body).not_to_contain_text("Can't reach")

    def test_tab_title_counts_what_needs_attention_and_lock_clears_it(self):
        expect(self.page).to_have_title("fixture · PhoneCluster")
        self.page.wait_for_function("() => !_attentionBusy")
        self.page.evaluate("""() => {
            navigator.setAppBadge = async n => { window.badge = n; };
            navigator.clearAppBadge = async () => { window.badge = 0; };
        }""")
        self.get_json["/api/attention"] = {"checked_at": 1, "items": [
            {"id": "node-offline:phone-a", "severity": "bad", "title": "phone-a is offline"},
            {"id": "backups-off", "severity": "warn", "title": "Backups are off", "tab": "apps"}]}
        self.page.evaluate("loadAttentionPanel(true)")
        expect(self.page).to_have_title("(2) fixture · PhoneCluster")
        expect(self.page.locator("#attention-list")).to_contain_text("Backups are off")
        self.assertEqual(self.page.evaluate("window.badge"), 1)
        self.page.locator("#btn-auth-lock").click()
        expect(self.page).to_have_title("fixture · PhoneCluster")
        expect(self.page.locator("#attention-list")).to_be_empty()
        expect(self.page.locator("#attention-card")).to_be_hidden()
        self.assertEqual(self.page.evaluate("[window.badge, _attentionLoadedAt]"), [0, 0])

    def test_late_attention_cannot_repopulate_locked_or_reopened_session(self):
        self.page.wait_for_function("() => !_attentionBusy")
        self.page.route("**/api/attention", lambda route: self.held.append(route))
        with self.page.expect_request("**/api/attention"):
            self.page.evaluate("() => { window.oldRequest = loadAttentionPanel(true); }")
        self.page.evaluate("clearToken(true); sessionStorage.setItem('pc_token', 'fixture'); updateAuthBadge()")
        with self.page.expect_request("**/api/attention"):
            self.page.evaluate("() => { window.newRequest = loadAttentionPanel(false); }")
        response = {"items": [{"title": "Old issue", "severity": "bad"}]}
        self.held[0].fulfill(json=response)
        self.page.evaluate("window.oldRequest")
        expect(self.page.locator("#attention-list")).to_be_empty()
        self.assertTrue(self.page.evaluate("!!_attentionBusy"))
        self.page.locator("#btn-auth-lock").click()
        self.held[1].fulfill(json=response)
        self.page.evaluate("window.newRequest")
        expect(self.page.locator("#attention-list")).to_be_empty()
        expect(self.page).to_have_title("fixture · PhoneCluster")

    def test_late_unauthorized_action_cannot_lock_a_new_session(self):
        self.hold_paths.add("/api/backup/run")
        with self.page.expect_request("**/api/backup/run"):
            self.page.evaluate("""() => {
                window.oldAction = startReliabilityAction('/api/backup/run', {app: 'db'}, 'Started db backup');
            }""")
        self.page.evaluate("clearToken(true); sessionStorage.setItem('pc_token', 'new-fixture'); updateAuthBadge()")
        self.held[0].fulfill(status=401, json={"error": "Old action failed"})
        self.page.evaluate("window.oldAction")
        self.assertEqual(self.page.evaluate("getToken()"), "new-fixture")
        self.assertFalse(self.page.evaluate("authLockedByServer"))
        expect(self.page.locator("#toast-msg")).not_to_contain_text("Old action failed")

    def test_lock_clears_an_action_toast_and_ignores_late_results(self):
        self.hold_paths.add("/api/backup/run")
        with self.page.expect_request("**/api/backup/run"):
            self.page.evaluate("""() => {
                showToast('Prior db message', 'warn');
                window.oldAction = startReliabilityAction('/api/backup/run', {app: 'db'}, 'Started db backup');
            }""")
        self.page.evaluate("clearToken(true)")
        self.held[0].fulfill(json={"ok": True})
        self.page.evaluate("window.oldAction")
        expect(self.page.locator("#toast-msg")).to_be_empty()

    def test_restore_submits_the_source_snapshot_and_generation_that_were_confirmed(self):
        self.page.evaluate("""async () => {
            window.prompt = () => 'db';
            await restoreFromDashboard({app:'db', from_node:'w1', backup_snapshot_id:'s1',
                generation:'g1', backup_created_at:10000}, 'w2', 11000);
        }""")
        body = next(body for url, body in self.calls if url == "/api/failover/restore")
        self.assertEqual([body.get(key) for key in ("expected_source", "expected_snapshot", "expected_generation")],
                         ["w1", "s1", "g1"])

    def test_uncertain_destination_gives_no_retry_button(self):
        self.get_json["/api/reliability"] = {"can_restore": True, "failover": {"pending": [
            {"app": "db", "from_node": "w1", "uncertain_target": "w2", "stateless": True}]}}
        self.page.evaluate("loadReliabilityPanel()")
        waiting = self.page.locator("#reliability-waiting")
        expect(waiting).to_contain_text("CHECK BOTH COPIES")
        expect(waiting).to_contain_text("db on w1 and w2")
        expect(waiting.locator("button")).to_have_text(["Check both copies…"])

    def test_a_failed_app_shows_its_reason_as_text_and_fits_a_phone(self):
        reason = "Port 8080 is already used by 'web' on this phone. <img src=x onerror=boom()> " + "x" * 120
        self.get_json["/api/apps/deployed"] = {"services": [
            {"node_id": "phone-a", "name": "blog", "status": "failed", "last_error": reason},
            {"node_id": "phone-a", "name": "web", "status": "running", "last_error": "old news"}]}
        self.page.set_viewport_size({"width": 320, "height": 640})
        self.page.locator("#tab-apps").click()
        table = self.page.locator("#apps-deployed-table")
        expect(table).to_contain_text(reason)
        expect(table).not_to_contain_text("old news")
        self.assertEqual(table.locator("img").count(), 0)
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= 320"))

    def test_starting_an_app_without_its_data_needs_a_yes(self):
        self.responses["/api/apps/deploy"] = {"code": "data_elsewhere", "error": "The data of 'db' is on w1."}
        self.page.locator("#tab-apps").click()
        asked = []
        self.page.once("dialog", lambda d: (asked.append(d.message), d.dismiss()))
        self.page.evaluate("deployCatalogApp('db', false, null)")
        self.assertIn("The data of 'db' is on w1.", asked[0])
        sent = [body for path, body in self.calls if path == "/api/apps/deploy"]
        self.assertEqual([b.get("start_empty") for b in sent], [None])
        self.page.once("dialog", lambda d: d.accept())
        self.page.evaluate("deployCatalogApp('db', false, null)")
        sent = [body for path, body in self.calls if path == "/api/apps/deploy"]
        self.assertEqual([b.get("start_empty") for b in sent], [None, None, True])

    def test_backups_of_a_removed_app_are_listed_with_the_way_to_delete_them(self):
        self.get_json["/api/reliability"] = {
            "can_restore": True, "jobs": [], "failover": {"nodes": {}},
            "backups": {"enabled": True, "now": 100000, "apps": [
                {"app": "gone", "deployed": False, "node_id": "w1", "health": "removed", "archives": 2,
                 "old_archives": 2, "old_size_bytes": 2048}]}}
        self.page.locator("#tab-apps").click()
        expect(self.page.locator("#reliability-backups")).to_contain_text("2 kept, 2")
        expect(self.page.locator("#reliability-backups")).to_contain_text("pc backup delete gone")

    def backups_fixture(self, **offsite):
        self.get_json["/api/reliability"] = {
            "can_restore": True, "jobs": [], "failover": {"nodes": {"w1": {"state": "online"}}},
            "backups": {"enabled": True, "now": 100000, "apps": [
                {"app": "db", "deployed": True, "node_id": "w1", "health": "ok", "archives": 4}]}}
        if offsite:
            self.get_json["/api/reliability"]["offsite"] = {
                "configured": True, "enabled": True, "target": {"label": "Bucket"}, "last_push_at": 96400,
                "key_saved": True, "apps": {}, **offsite}
        copy = {"size_bytes": 2048, "node_id": "w1", "encrypted": True, "check_error": "", "offsite_synced_at": None}
        self.get_json["/api/backup/snapshots"] = {
            "app": "db", "now": 100000, "deployed": True, "node_id": "w1", "last_success_at": 99000, "snapshots": [
                {**copy, "snapshot_id": "s4", "created_at": 96400, "state": "unchecked"},
                {**copy, "snapshot_id": "s3", "created_at": 86400, "state": "failed", "check_error": "<b>damaged</b>"},
                {**copy, "snapshot_id": "s2", "created_at": 76400, "state": "ready", "offsite_synced_at": 96400},
                {**copy, "snapshot_id": "s1", "created_at": 6400, "state": "earlier"}]}
        self.page.locator("#tab-apps").click()
        expect(self.page.locator("#reliability-backups")).to_contain_text("db")

    def test_backups_dialog_tells_the_copies_apart_and_lock_clears_it(self):
        self.backups_fixture(last_error="no write access")
        offsite = self.page.locator("#reliability-offsite")
        expect(offsite).to_contain_text("Bucket, last copy 60 min ago")
        expect(offsite).to_contain_text("Last copy failed: no write access")
        opener = self.page.get_by_role("button", name="See backups")
        opener.click()
        dialog = self.page.get_by_role("dialog", name="Backups of db")
        expect(dialog.locator(".copy-list .pill")).to_have_text(
            ["Not checked yet", "Check failed", "Checked, can be restored", "From an earlier installation"])
        expect(dialog).to_contain_text("nothing had changed since the newest copy")
        expect(dialog).to_contain_text("<b>damaged</b>. It cannot be restored.")
        expect(dialog.locator("li").nth(2)).to_contain_text("copied offsite 60 min ago")
        expect(dialog.locator("li").nth(0)).to_contain_text("not offsite yet")
        self.responses["/api/backup/offsite/push"] = {"started": True}
        dialog.get_by_role("button", name="Copy offsite").click()
        expect(self.page.locator("#toast-msg")).to_contain_text("Copying the backups of db offsite")
        self.assertIn(("/api/backup/offsite/push", {"app": "db"}), self.calls)
        self.page.set_viewport_size({"width": 320, "height": 640})
        self.assertEqual(self.page.evaluate("""() => {
            const card = document.querySelector('#backup-modal .modal-card');
            return card.scrollWidth - card.clientWidth;
        }"""), 0)
        self.page.keyboard.press("Escape")
        expect(dialog).to_be_hidden()
        expect(opener).to_be_focused()  # although the table was drawn again
        opener.click()
        expect(self.page.locator("#backup-body")).to_contain_text("Check failed")
        self.page.evaluate("clearToken(true)")
        expect(self.page.locator("#backup-modal")).to_be_hidden()
        expect(self.page.locator("#backup-body")).to_be_empty()
        expect(offsite).to_be_empty()
        self.assertIsNone(self.page.evaluate("_relData"))

    def test_an_unreadable_backup_list_is_not_shown_as_no_backups(self):
        self.backups_fixture()
        expect(self.page.locator("#reliability-offsite")).to_contain_text("pc backup offsite config")
        self.page.route("**/api/backup/snapshots*", lambda route: route.fulfill(
            status=503, json={"error": "The list of backups on the Master is unreadable"}))
        self.page.get_by_role("button", name="See backups").click()
        body = self.page.locator("#backup-body")
        expect(body).to_contain_text("The list of backups on the Master is unreadable")
        expect(body).not_to_contain_text("no backups of")
        self.page.unroute("**/api/backup/snapshots*")
        body.get_by_role("button", name="Try again").click()
        expect(body.locator(".copy-list > li")).to_have_count(4)

    def test_backups_dialog_follows_a_job_and_asks_nothing_once_closed(self):
        self.backups_fixture()
        self.page.clock.install()
        asked = []
        self.page.on("request", lambda req: asked.append(urlsplit(req.url).path))
        self.page.get_by_role("button", name="See backups").click()
        body = self.page.locator("#backup-body")
        expect(body.locator(".copy-list > li")).to_have_count(4)
        self.get_json["/api/reliability"]["jobs"] = [{"app": "db", "kind": "verify", "state": "running"}]
        body.get_by_role("button", name="Check newest").click()
        expect(body).to_contain_text("Checking…")
        self.get_json["/api/reliability"]["jobs"] = [{"app": "db", "kind": "verify", "state": "done"}]
        self.get_json["/api/backup/snapshots"]["snapshots"][0]["state"] = "ready"
        self.page.clock.run_for(3100)
        expect(body.locator(".copy-list .pill").first).to_have_text("Checked, can be restored")
        self.page.keyboard.press("Escape")
        asked.clear()
        self.page.clock.run_for(20000)
        self.assertEqual([path for path in asked if "backup" in path or "reliability" in path], [])

    def incident_fixture(self, answer):
        """`answer(body)` gives the reply to each /api/failover/reconcile."""
        self.backups_fixture()
        self.get_json["/api/reliability"]["failover"]["pending"] = [
            {"app": "db", "from_node": "w1", "uncertain_target": "w2", "operation_id": "op-1", "since": 96400}]
        self.checks = []

        def reconcile(route):
            self.checks.append(route.request.post_data_json)
            status, reply = answer(self.checks[-1])
            route.fulfill(status=status, json=reply)

        self.page.route("**/api/failover/reconcile", reconcile)

    def test_both_copies_are_looked_at_first_and_confirmed_on_purpose(self):
        shown = {"app": "db", "owner": "w1", "from_node": "w1", "target": "w2", "operation_id": "op-1", "cleared": False}
        self.incident_fixture(lambda body: (200, {**shown, "cleared": body["confirm"]}))
        self.page.locator("#tab-overview").click()
        self.page.wait_for_function("() => !_attentionBusy")
        self.get_json["/api/attention"] = {"items": [{
            "id": "failover:db", "severity": "bad", "title": "Check both copies of db", "tab": "apps",
            "action": "check-copies:db", "command": "pc failover reconcile db"}]}
        self.page.evaluate("loadAttentionPanel(true)")
        self.page.locator("#attention-list").get_by_role("button", name="Check both copies").click()
        dialog = self.page.get_by_role("dialog", name="Check both copies of db")
        expect(dialog).to_contain_text("Moving db from w1 to w2 was interrupted")
        expect(dialog).to_contain_text("w2 has no copy registered")
        dialog.get_by_role("button", name="Open w2").click()  # look at the phone, then come back
        expect(self.page.locator("#phone-modal")).to_be_visible()
        self.page.keyboard.press("Escape")
        expect(self.page.locator("#phone-modal")).to_be_hidden()
        expect(dialog.get_by_role("button", name="Open w2")).to_be_focused()
        self.assertEqual(self.checks, [{"app": "db", "confirm": False}])

        dialog.get_by_role("button", name="I looked at both").click()
        confirm = dialog.get_by_role("button", name="Confirm: db belongs on w1")
        expect(dialog.get_by_role("heading", name="Step 2 of 2")).to_be_focused()
        self.page.keyboard.press("Enter")
        expect(confirm).to_be_disabled()
        for _ in range(3):
            expect(confirm).to_be_disabled()
            self.page.keyboard.press("Tab")
            self.page.keyboard.press("Space")
        expect(confirm).to_be_enabled()
        self.assertEqual(len(self.checks), 1)
        confirm.click()
        expect(dialog).to_be_hidden()
        expect(self.page.locator("#toast-msg")).to_contain_text("db belongs on w1")
        self.assertEqual(self.checks[1:], [{"app": "db", "confirm": True, "expected_operation_id": "op-1"}])

    def test_a_refused_check_offers_no_confirmation_and_a_stale_one_starts_again(self):
        shown = {"app": "db", "owner": "w1", "from_node": "w1", "target": "w2", "operation_id": "op-1", "cleared": False}
        replies = [(409, {"error": "An instance is still registered on w2. Inspect both copies"}), (200, shown),
                   (409, {"error": "This is not the interrupted recovery of 'db' you looked at."})]
        self.incident_fixture(lambda body: replies.pop(0))
        self.page.evaluate("loadReliabilityPanel()")
        self.page.locator("#reliability-waiting").get_by_role("button", name="Check both copies").click()
        dialog = self.page.locator("#backup-modal")
        expect(dialog).to_contain_text("An instance is still registered on w2. Inspect both copies")
        expect(dialog.get_by_role("button", name="continue")).to_have_count(0)
        dialog.get_by_role("button", name="Check again").click()
        dialog.get_by_role("button", name="I looked at both").click()
        for box in dialog.get_by_role("checkbox").all():
            box.check()
        # The panel behind the dialog already knows a newer incident: what was shown is what is sent.
        self.get_json["/api/reliability"]["failover"]["pending"][0]["operation_id"] = "op-2"
        self.page.evaluate("loadReliabilityPanel()")
        dialog.get_by_role("button", name="Confirm: db").click()
        expect(dialog).to_contain_text("not the interrupted recovery of 'db' you looked at")
        expect(dialog).to_contain_text("Step 1 of 2")
        expect(dialog.get_by_role("checkbox")).to_have_count(0)
        self.assertEqual(self.checks[-1]["expected_operation_id"], "op-1")

    def test_lock_closes_the_incident_and_a_late_answer_stays_out(self):
        self.backups_fixture()
        self.get_json["/api/reliability"]["failover"]["pending"] = [
            {"app": "db", "from_node": "w1", "uncertain_target": "w2", "operation_id": "op-1"}]
        self.hold_paths.add("/api/failover/reconcile")
        with self.page.expect_request("**/api/failover/reconcile"):
            self.page.evaluate("() => { openBackupDialog('incident', 'db'); }")
        expect(self.page.locator("#backup-body")).to_contain_text("Asking the phones")
        self.page.evaluate("clearToken(true); sessionStorage.setItem('pc_token', 'fixture')")
        self.held[0].fulfill(json={"app": "db", "owner": "w1", "from_node": "w1", "target": "w2", "operation_id": "op-1"})
        self.page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
        expect(self.page.locator("#backup-modal")).to_be_hidden()
        expect(self.page.locator("#backup-body")).to_be_empty()
        expect(self.page.locator("#backup-title")).to_have_text("Backups")

    def test_lock_clears_backup_reasons_and_discards_late_reliability_response(self):
        self.get_json["/api/reliability"] = {"backups": {"now": 100000, "apps": [
            {"app": "db", "last_error": "partial archive", "last_verified_ok_at": 99980,
             "usable_verified_at": None, "health": "ok"}]}}
        self.page.evaluate("loadReliabilityPanel()")
        table = self.page.locator("#reliability-backups")
        expect(table).to_contain_text("partial archive")
        expect(table).to_contain_text("FAILING")
        expect(table).not_to_contain_text("20s ago")
        self.page.route("**/api/reliability", lambda route: self.held.append(route))
        with self.page.expect_request("**/api/reliability"):
            self.page.evaluate("() => { window.pending = loadReliabilityPanel(); }")
        self.page.evaluate("clearToken(true)")
        self.held[0].fulfill(json=self.get_json["/api/reliability"])
        self.page.evaluate("window.pending")
        expect(table).not_to_contain_text("partial archive")

    def open_apps_with_upgrades(self, **row):
        """The Apps tab with one deployed database; `row` changes what the version check says about it."""
        base = {"app": "db", "node_id": "phone-a", "applicable": True, "running_version": "16.1", "target_version": "16.2",
                "up_to_date": False, "update_available": True, "major": False, "reason": "16.1 → 16.2."}
        self.get_json["/api/apps/deployed"] = {"services": [
            {"name": "db", "node_id": "phone-a", "status": "running", "adapter": "tier3_docker", "ports": []}]}
        self.get_json["/api/apps/upgrades"] = {"apps": [{**base, **row}], "jobs": []}
        self.responses["/api/apps/upgrade"] = {
            "ok": True, "dry_run": True, "app": "db", "target_version": "16.2", "backup": True, "warnings": [],
            "steps": ["Download 16.2 on phone-a while 16.1 keeps running.", "Back up the app's data to the Master and check that backup."],
            "needs_confirmation": bool(row.get("major")), "reason": row.get("reason", base["reason"])}
        self.page.locator("#tab-apps").click()
        return self.page.locator("#upgrade-modal")

    def test_an_outdated_app_shows_a_pill_and_its_dialog_upgrades_it(self):
        modal = self.open_apps_with_upgrades()
        pill = self.page.get_by_role("button", name="Update available: db")
        expect(pill).to_be_visible()
        self.page.evaluate("renderDeployedServices()")  # a refresh keeps it, once
        expect(self.page.locator(".upg-mark")).to_have_count(1)
        pill.focus()
        self.page.keyboard.press("Enter")
        expect(modal).to_contain_text("Runs 16.1 on phone-a. The catalog has 16.2.")
        expect(modal).to_contain_text("Download 16.2 on phone-a")
        expect(modal).to_contain_text("A backup is made and checked first.")
        self.assertEqual(self.calls[-1], ("/api/apps/upgrade", {"app": "db", "dry_run": True}))
        self.get_json["/api/apps/upgrades"]["jobs"] = [{"app": "db", "kind": "upgrade", "state": "running", "phase": "Backing up"}]
        modal.get_by_role("button", name="Upgrade to 16.2").click()
        expect(modal).to_contain_text("Backing up…")
        expect(self.page.get_by_role("button", name="Upgrading…: db")).to_have_count(1)
        self.assertEqual(self.calls[-1], ("/api/apps/upgrade", {"app": "db"}))
        self.get_json["/api/apps/upgrades"] = {"apps": [{
            **self.get_json["/api/apps/upgrades"]["apps"][0], "running_version": "16.2", "up_to_date": True, "update_available": False,
            "reason": "Up to date.", "rollback": {"version": "16.1", "warnings": ["16.1 sees the files as the new version left them."]}}],
            "jobs": [{"app": "db", "kind": "upgrade", "state": "done", "message": "db now runs 16.2 on phone-a."}]}
        expect(modal).to_contain_text("db now runs 16.2 on phone-a.", timeout=6000)
        expect(self.page.locator(".upg-mark")).to_have_count(0)
        modal.get_by_role("button", name="Go back to 16.1").click()
        expect(modal).to_contain_text("sees the files as the new version left them")
        self.assertEqual([c for c in self.calls if c[0] == "/api/apps/rollback"], [])
        modal.get_by_role("button", name="Go back to 16.1").click()
        expect(modal).to_contain_text("db now runs")  # the fixture answers with the finished job again
        self.assertIn(("/api/apps/rollback", {"app": "db"}), self.calls)
        self.page.keyboard.press("Escape")
        expect(modal).to_be_hidden()

    def test_a_refresh_with_the_same_answers_leaves_the_apps_tab_alone(self):
        self.get_json["/api/reliability"] = {
            "backups": {"now": 100000, "enabled": True, "apps": [
                {"app": "db", "deployed": True, "node_id": "phone-a", "health": "ok", "archives": 4, "last_success_at": 90000, "usable_verified_at": 90000}]},
            "failover": {"enabled": True, "nodes": {"phone-a": {"state": "online"}}, "events": [{"at": 90000, "message": "phone-a is back"}],
                         "pending": [{"app": "web", "from_node": "phone-b", "backup_snapshot_id": "s1", "backup_created_at": 90000}]}}
        self.open_apps_with_upgrades()
        expect(self.page.get_by_role("button", name="Update available: db")).to_be_visible()
        checks = self.page.locator("#reliability-backups").get_by_role("button", name="Check")
        expect(checks).to_be_visible()
        checks.focus()
        again = """async () => {
            const seen = [];
            const watch = new MutationObserver(all => seen.push(...all.map(m => m.type + ' ' + m.target.nodeName + ' ' + m.target.className)));
            for (const id of ['apps-home-grid', 'apps-deployed-table', 'reliability-card']) {
                watch.observe(document.getElementById(id), { childList: true, characterData: true, attributes: true, subtree: true });
            }
            await Promise.all([loadDeployedServices(), loadAppUpgrades(), loadReliabilityPanel()]);
            await new Promise(done => setTimeout(done, 0));
            return seen.filter(m => !m.includes('offsite'));
        }"""
        self.assertEqual(self.page.evaluate(again), [])
        # A finished job changes its own row, and the keyboard stays where it was.
        self.get_json["/api/reliability"]["jobs"] = [{"app": "db", "kind": "verify", "state": "failed", "error": "bad"}]
        self.page.evaluate(again)
        expect(self.page.locator("#reliability-backups")).to_contain_text("Last verify failed")
        expect(checks).to_be_focused()
        with self.page.expect_response("**/api/backup/verify"):
            self.page.keyboard.press("Enter")
        self.assertEqual(self.calls[-1], ("/api/backup/verify", {"app": "db"}))
        search, rows = self.page.locator("#apps-deployed-search"), self.page.locator("#apps-deployed-table tr[data-key]")
        search.fill("nothing like it")
        expect(rows).to_have_count(0)
        search.fill("")
        expect(rows).to_have_count(1)
        expect(self.page.locator(".upg-mark")).to_have_count(1)

    def test_only_one_dialog_is_open_after_a_search_and_lock_closes_every_kind(self):
        self.open_apps_with_upgrades()
        expect(self.page.locator(".upg-mark")).to_have_count(1)  # the list of updates has arrived
        self.get_json["/api/backup/snapshots"] = {"app": "db", "snapshots": []}
        openers = {"#upgrade-modal": "openUpgradeDialog('db')", "#split-modal": "openSplitDialog('compose')", "#backup-modal": "openBackupDialog('backups', 'db')"}
        for shown, opener in openers.items():
            self.page.evaluate(opener)
            expect(self.page.locator(shown)).to_be_visible()
            self.page.keyboard.press("Escape")
            expect(self.page.locator(shown)).to_be_hidden()
            self.page.evaluate(opener)
            self.page.keyboard.press("Control+k")
            self.page.locator("#search-input").fill("Cluster map")
            self.page.keyboard.press("Enter")
            expect(self.page.locator("#topo-card")).to_have_attribute("open", "")
            self.assertEqual(self.page.locator(".modal-backdrop:visible").count(), 0, shown)
            self.page.evaluate("selectTab('apps')")
        for opener in openers.values():
            self.page.evaluate(opener)
        self.page.evaluate("clearToken(true)")
        self.assertEqual(self.page.locator(".modal-backdrop:visible").count(), 0)
        for body in ("#upgrade-body", "#split-form", "#split-plan", "#topo-map"):
            self.assertEqual(self.page.locator(body).inner_text(), "", body)

    def test_a_long_connection_summary_does_not_widen_the_page(self):
        self.page.evaluate("const b = document.getElementById('overview-transport-pill'); b.style.display = '';"
                           " b.textContent = '1 phone on USB, 12 phones on Wi-Fi'")
        for width in (900, 768, 641, 320):
            self.page.set_viewport_size({"width": width, "height": 800})
            self.page.wait_for_timeout(100)
            self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width)

    def test_a_big_step_needs_a_second_click_and_a_refusal_is_shown(self):
        modal = self.open_apps_with_upgrades(target_version="17.0", major=True, reason="Big step: the new version may not read the old files.")
        self.page.get_by_role("button", name="Update available: db").click()
        modal.get_by_role("button", name="Upgrade to 16.2").click()
        expect(modal).to_contain_text("Read the release notes of db first.")
        self.assertEqual([c for c in self.calls if "dry_run" not in c[1] and c[0] == "/api/apps/upgrade"], [])
        modal.get_by_role("button", name="Not now").click()
        modal.get_by_role("button", name="Upgrade to 16.2").click()
        self.responses["/api/apps/upgrade"] = {"error": "Not now: a power cut is in progress."}
        modal.get_by_role("button", name="Upgrade anyway").click()
        expect(modal).to_contain_text("a power cut is in progress")
        self.assertEqual(self.calls[-1], ("/api/apps/upgrade", {"app": "db", "allow_major": True}))

    def test_a_double_click_does_not_answer_the_question_it_brings_up(self):
        self.page.set_viewport_size({"width": 360, "height": 500})
        modal = self.open_apps_with_upgrades(rollback={"version": "16.1", "warnings": []}, running_version="16.2", target_version="16.3")
        self.page.clock.install()
        self.page.evaluate("() => { openUpgradeDialog('db'); }")
        expect(modal).to_contain_text("Download 16.2")
        modal.get_by_role("button", name="Go back to 16.1").dblclick()
        expect(modal).to_contain_text("Stop 16.2 and start 16.1")
        self.assertNotIn("/api/apps/rollback", [path for path, _ in self.calls])
        self.page.clock.run_for(600)
        with self.page.expect_response("**/api/apps/rollback"):
            modal.get_by_role("button", name="Go back to 16.1").click()
        self.assertIn(("/api/apps/rollback", {"app": "db"}), self.calls)

    def test_a_question_about_versions_goes_away_when_they_change(self):
        modal = self.open_apps_with_upgrades(rollback={"version": "16.1", "warnings": []}, running_version="16.2", target_version="16.3")
        expect(self.page.locator(".upg-mark")).to_have_count(1)  # the list of updates has arrived
        self.page.evaluate("() => { openUpgradeDialog('db'); }")
        row = self.get_json["/api/apps/upgrades"]["apps"][0]
        for change in ({"rollback": {"version": "15.0", "warnings": []}}, {"rollback": None}):
            modal.get_by_role("button", name="Go back to").click()
            expect(modal).to_contain_text("with the settings it had before")
            row.update(change)
            self.page.evaluate("loadAppUpgrades()")
            expect(modal).not_to_contain_text("with the settings it had before")
            expect(modal).not_to_contain_text("undefined")
            expect(self.page.locator("#toast-msg")).to_contain_text("changed meanwhile")
        self.assertNotIn("/api/apps/rollback", [path for path, _ in self.calls])

    def test_lock_clears_the_version_dialog_and_a_late_answer(self):
        modal = self.open_apps_with_upgrades()
        self.hold_paths.add("/api/apps/upgrade")
        with self.page.expect_request("**/api/apps/upgrade"):
            self.page.get_by_role("button", name="Update available: db").click()
        expect(modal).to_contain_text("Checking phone-a")
        self.page.evaluate("clearToken(true)")
        expect(modal).to_be_hidden()
        self.held[0].fulfill(json={**self.responses["/api/apps/upgrade"], "steps": ["late secret step"]})
        self.page.wait_for_timeout(100)
        self.assertEqual(self.page.locator("#upgrade-body").inner_text(), "")
        self.assertEqual(self.page.evaluate("Object.keys(_upgrades.apps).length"), 0)
        expect(self.page.locator(".upg-mark")).to_have_count(0)

    def test_the_version_dialog_fits_a_small_phone(self):
        self.page.set_viewport_size({"width": 320, "height": 640})
        modal = self.open_apps_with_upgrades()
        self.page.get_by_role("button", name="Update available: db").click()
        expect(modal.get_by_role("button", name="Upgrade to 16.2")).to_be_visible()
        self.assertTrue(self.page.evaluate("document.documentElement.scrollWidth <= 320 && "
                                           "document.querySelector('#upgrade-modal .modal-card').scrollWidth <= 320"))

    def test_the_keyboard_reaches_all_of_a_dialog_and_stays_in_it(self):
        page = self.page
        page.locator("#tab-deploy").click()
        page.locator("#btn-split-app").click()
        expect(page.locator("#split-yaml")).to_be_focused()
        walk = "() => { const at = document.activeElement; return [at.id || at.getAttribute('aria-label') || at.textContent.trim(), Boolean(at.closest('#split-modal'))]; }"
        for folded in (True, False):
            if not folded:
                page.locator("#split-form details").first.evaluate("fold => { fold.open = true; }")
            for key in ("Tab", "Shift+Tab"):
                seen = []
                for _ in range(16):
                    page.keyboard.press(key)
                    seen.append(page.evaluate(walk))
                self.assertTrue(all(inside for _, inside in seen), seen)
                names = {name for name, _ in seen}
                self.assertLessEqual({"split-yaml", "The app has a .env file", "split-name", "btn-split-preview", "Close this window"}, names)
                self.assertEqual("split-env" in names, not folded)

    def test_a_dialog_gives_the_focus_back_where_a_click_does_not_focus(self):
        # Safari does not focus a button that is clicked.
        self.page.evaluate("document.addEventListener('mousedown', e => e.preventDefault())")
        for opener, dialog in ((self.page.locator("[data-action='page']"), "#phone-modal"), (self.page.locator("#btn-search"), "#search-modal"),
                               (self.page.locator("#btn-shortcuts"), "#shortcuts-modal")):
            self.page.evaluate("document.activeElement.blur()")
            opener.click()
            expect(self.page.locator(dialog)).to_be_visible()
            self.page.keyboard.press("Escape")
            expect(self.page.locator(dialog)).to_be_hidden()
            expect(opener).to_be_focused()

    def test_a_lost_connection_is_read_aloud_once(self):
        self.page.route("**/api/live*", lambda route: route.abort())
        self.page.evaluate("refreshLive().then(() => refreshLive())")
        expect(self.page.locator("#conn-banner")).to_be_visible()
        self.assertEqual(self.page.evaluate("""async () => {
            const seen = [];
            new MutationObserver(all => seen.push(...all.map(m => m.type))).observe(document.getElementById('conn-banner'),
                { childList: true, characterData: true, subtree: true });
            for (let i = 0; i < 3; i++) await refreshLive({ fresh: false });
            await new Promise(done => setTimeout(done, 0));
            return seen;
        }"""), [])

    def test_text_beside_a_tick_box_flows_like_a_sentence(self):
        # A label that is a flex box makes a column of its own of every piece of code in its text.
        self.assertEqual(self.page.evaluate("""() => Array.from(document.querySelectorAll('label'))
            .filter(l => getComputedStyle(l).display.includes('flex') && l.querySelector(':scope > code')).map(l => l.textContent.trim())"""), [])

    def test_the_folded_buttons_of_an_app_stand_in_one_row_on_a_phone(self):
        self.page.set_viewport_size({"width": 320, "height": 640})
        self.open_apps_with_upgrades()
        self.page.locator(".svc-more > summary").click()
        tops = [self.page.locator(".svc-more").get_by_role("button", name=n, exact=True).bounding_box()["y"] for n in ("Info", "Login", "Remove")]
        self.assertEqual(len(set(tops)), 1, tops)

    def test_the_page_follows_a_larger_text_size_of_the_browser(self):
        self.use_phones(5)
        self.assertEqual(self.page.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--font-size').trim()"), "100%")
        self.page.add_style_tag(content="html { font-size: 200% !important; }")  # what a browser setting of 32 px comes to
        for width in (1280, 768, 390):
            self.page.set_viewport_size({"width": width, "height": 800})
            for tab in ("overview", "apps", "deploy", "logs", "settings", "terminal", "jobs", "workloads", "network", "setup", "ingress"):
                self.page.evaluate("tab => selectTab(tab)", tab)
                self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width, tab)

    def test_updates_are_a_quiet_notice(self):
        self.page.evaluate("renderAttentionPanel([{id: 'app-updates', severity: 'info', title: '3 apps have updates', tab: 'apps'}])")
        expect(self.page.locator("#attention-title")).to_have_text("All good")
        expect(self.page.locator("#attention-list .att-item.info")).to_contain_text("3 apps have updates")
        self.assertEqual(self.page.evaluate("_attentionCount"), 0)

    def test_503_distinguishes_startup_from_stale_telemetry_and_recovers(self):
        self.page.route("**/api/live*", lambda route: route.fulfill(status=503, json={"error": "unavailable"}))
        banner = self.page.locator("#conn-banner")
        self.page.evaluate("lastLive = null")
        for _ in range(2):
            self.page.evaluate("refreshLive({fresh: false})")
        expect(self.page.locator("#last-updated")).to_contain_text("waiting for first health sample")
        expect(banner).to_be_hidden()
        self.page.unroute("**/api/live*")
        self.page.evaluate("refreshLive()")
        self.page.route("**/api/live*", lambda route: route.fulfill(status=503, json={"error": "unavailable"}))
        self.page.evaluate("refreshLive({fresh: false})")
        expect(banner).to_be_hidden()
        self.page.evaluate("refreshLive({fresh: false})")
        expect(banner).to_be_visible()
        expect(banner).to_contain_text("Telemetry unavailable (HTTP 503)")
        self.page.unroute("**/api/live*")
        self.page.evaluate("refreshLive()")
        expect(banner).to_be_hidden()

    def test_lost_connection_shows_a_banner_and_recovers(self):
        banner = self.page.locator("#conn-banner")
        self.page.route("**/api/live*", lambda route: route.abort())
        self.page.evaluate("refreshLive()")
        expect(banner).to_be_hidden()  # one missed update is just a blip
        self.page.evaluate("refreshLive()")
        expect(banner).to_be_visible()
        expect(banner).to_contain_text("Can't reach the Master since")
        expect(self.page).to_have_title(re.compile(r"^⚠ fixture"))
        self.assertTrue(self.page.evaluate("document.body.classList.contains('conn-lost')"))
        self.page.unroute("**/api/live*")
        banner.get_by_role("button", name="Retry now").click()
        expect(banner).to_be_hidden()
        expect(self.page.locator("#toast-msg")).to_have_text("Connected to the Master again")
        expect(self.page).to_have_title("fixture · PhoneCluster")

    def test_an_answer_that_stops_in_the_middle_does_not_freeze_the_page(self):
        """The Master loses power, or the phone leaves the Wi-Fi, while an answer is on its way."""
        broken, over = threading.Event(), threading.Event()

        class Master(BaseHTTPRequestHandler):
            def do_GET(self):
                path = urlsplit(self.path).path
                kind, body = PAGE_FILES.get(path, ("application/json", b"{}"))
                if path == "/api/live":
                    body = b'{"summary": {"cluster_name": "fixture", "nodes": [], "nodes_total": 0}, "jobs": []}'
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if broken.is_set() and path == "/api/live":
                    self.wfile.write(body[:20])
                    self.wfile.flush()
                    over.wait()
                else:
                    self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Master)
        server.daemon_threads = True
        server.handle_error = lambda *args: None  # the page hangs up, that is the point
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.addCleanup(over.set)
        url = f"http://127.0.0.1:{server.server_port}/"
        self.page.unroute_all()
        for begin in ("while it runs", "from the start"):
            with self.subTest(begin):
                broken.clear()
                page = self.context.new_page()
                self.addCleanup(page.close)
                page.clock.install()
                if begin == "from the start":
                    broken.set()
                page.goto(url)
                page.wait_for_function("typeof liveInFlight !== 'undefined'")
                if begin == "while it runs":
                    page.wait_for_function("lastLive !== null && !liveInFlight")
                    broken.set()
                    with page.expect_response("**/api/live*"):
                        page.evaluate("() => { refreshLive({ fresh: true }); }")
                self.assertTrue(page.evaluate("liveInFlight"))
                page.clock.run_for(70000)
                page.wait_for_function("_liveFailures > 0")
                broken.clear()
                page.evaluate("() => { refreshLive({ fresh: true }); }")
                page.clock.run_for(70000)
                page.wait_for_function("_liveFailures === 0 && lastLive !== null")

    def test_going_offline_says_so_and_coming_back_refreshes(self):
        banner = self.page.locator("#conn-banner")
        self.context.set_offline(True)
        expect(banner).to_contain_text("You're offline.")
        self.context.set_offline(False)
        expect(banner).to_be_hidden()

    def test_back_returns_to_the_previous_tab_and_closes_the_phone_page(self):
        self.page.locator("#tab-apps").click()
        expect(self.page).to_have_url(re.compile(r"#apps$"))
        self.page.go_back()
        expect(self.page.locator("#tab-overview")).to_have_attribute("aria-selected", "true")
        self.page.locator("[data-action='page']").click()
        expect(self.page).to_have_url(re.compile(r"#phone/phone-a$"))
        expect(self.page.locator("#phone-modal")).to_be_visible()
        self.page.go_back()
        expect(self.page.locator("#phone-modal")).to_be_hidden()
        self.assertEqual(self.page.evaluate("_phonePageId"), "")
        self.page.go_forward()
        expect(self.page.locator("#phone-modal")).to_be_visible()
        self.page.locator("#phone-close").click()
        expect(self.page.locator("#phone-modal")).to_be_hidden()
        expect(self.page).to_have_url(re.compile(r"#overview$"))

    def test_links_open_a_tab_or_a_phone_page(self):
        # Leave the page first so each link is a fresh load, not an in-page jump.
        self.page.goto("http://dashboard.test/elsewhere")
        self.page.goto("http://dashboard.test/#apps")
        expect(self.page.locator("#tab-apps")).to_have_attribute("aria-selected", "true")
        self.page.goto("http://dashboard.test/elsewhere")
        self.page.goto("http://dashboard.test/#phone/phone-a")
        expect(self.page.locator("#phone-modal")).to_be_visible()
        expect(self.page.locator("#phone-title")).to_have_text("phone-a")

    def test_header_says_how_fresh_the_numbers_are(self):
        updated = self.page.locator("#last-updated")
        expect(updated).to_have_text(re.compile(r"^Updated just now · \d+/1 phones connected$"))
        self.page.evaluate("_lastSampleRecvMs = Date.now() - 125000; renderLastUpdated()")
        expect(updated).to_have_text(re.compile(r"^Updated 2 min ago"))
        expect(updated).to_have_attribute("title", re.compile("^Sampled "))
        self.page.route("**/api/live*", lambda route: route.abort())
        self.page.evaluate("refreshLive()")
        expect(updated).to_contain_text("Connection error")
        self.page.evaluate("renderLastUpdated()")  # the ticking clock leaves the error in place
        expect(updated).to_contain_text("Connection error")

    def test_header_preserves_old_sample_age_and_handles_untrusted_clocks(self):
        headers = {"Date": formatdate(107200, usegmt=True)}
        self.page.route("**/api/live*", lambda route: route.fulfill(
            headers=headers, json={"summary": {"timestamp": 100000, "nodes": self.nodes}, "jobs": []}))
        updated = self.page.locator("#last-updated")
        self.page.evaluate("refreshLive({fresh: false})")
        expect(updated).to_contain_text("Updated 2 h ago")
        headers["Date"] = formatdate(95000, usegmt=True)
        self.page.evaluate("refreshLive({fresh: false})")
        expect(updated).to_contain_text("Sample age unknown")
        headers["X-PhoneCluster-Sample-Age"] = "10800.4"
        self.page.evaluate("refreshLive({fresh: false})")
        expect(updated).to_contain_text("Updated 3 h ago")

    def test_local_clock_correction_cannot_make_an_old_sample_fresh(self):
        self.page.route("**/api/live*", lambda route: route.fulfill(
            headers={"X-PhoneCluster-Sample-Age": "7200"},
            json={"summary": {"timestamp": 100000, "nodes": self.nodes}, "jobs": []}))
        self.page.evaluate("refreshLive({fresh: false})")
        self.page.evaluate("""() => {
            const before = Date.now();
            Date.now = () => before - 3 * 3600000;
            renderLastUpdated();
        }""")
        expect(self.page.locator("#last-updated")).to_contain_text("Updated 2 h ago")

    def test_refresh_rate_filter_and_sort_are_remembered_but_not_paused(self):
        self.page.locator("#poll-select").select_option("10000")
        # With one phone the filter bar is folded away, so set its controls the way a change event would.
        self.page.evaluate("""() => {
            for (const [id, value] of [['node-status-filter', 'ready'], ['node-sort', 'name']]) {
                const el = document.getElementById(id);
                el.value = value;
                el.dispatchEvent(new Event('change'));
            }
        }""")
        self.page.reload()
        expect(self.page.locator("#node-filter-count")).to_have_text("Showing 0/1")  # phone-a is not ready
        expect(self.page.locator("#fleet-filter-bar")).to_be_visible()  # an active filter is never hidden
        self.assertEqual(self.page.locator("#poll-select").input_value(), "10000")
        self.assertEqual(self.page.locator("#node-status-filter").input_value(), "ready")
        self.assertEqual(self.page.locator("#node-sort").input_value(), "name")
        self.page.locator("#poll-select").select_option("0")
        self.page.reload()
        self.assertEqual(self.page.locator("#poll-select").input_value(), "3000")  # a reload never stays paused

    def test_phone_address_copies_with_a_click(self):
        self.page.evaluate("""() => {
            window.__copied = [];
            window.copyText = (text, msg) => { window.__copied.push(text); showToast(msg, 'ok'); };
        }""")
        self.page.locator("[data-action='page']").click()
        pill = self.page.locator("#phone-body .pill.copyable")
        expect(pill).to_have_text("phone-a.test")
        pill.click()
        pill.press("Enter")
        self.assertEqual(self.page.evaluate("window.__copied"), ["phone-a.test", "phone-a.test"])
        expect(self.page.locator("#toast-msg")).to_have_text("Copied: phone-a.test")

    def test_reopening_phone_ignores_late_auth_failure(self):
        def inventory(route):
            if not self.held:
                self.held.append(route)
            else:
                route.fulfill(json={"services": [{"node_id": "phone-a", "name": "new-app"}]})

        self.page.route("**/api/apps/deployed*", inventory)
        with self.page.expect_request("**/api/apps/deployed*"):
            self.page.locator("[data-action='page']").click()
        self.page.evaluate("closePhonePage(); openPhonePage('phone-a')")
        body = self.page.locator("#phone-body")
        expect(body).to_contain_text("new-app")
        with self.page.expect_request_finished(lambda req: req == self.held[0].request):
            self.held[0].fulfill(status=401, json={"error": "old request"})
        self.page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
        expect(body).to_be_visible()
        expect(body).to_contain_text("new-app")
        self.assertEqual(self.page.evaluate("getToken()"), "fixture")

    def test_lock_clears_search_picker_and_generated_logins(self):
        self.responses["/api/apps/credentials"] = {"apps": [{"name": "web", "credentials": {"user": "fixture-user"}}]}
        self.page.route("**/api/apps/deployed", lambda r: r.fulfill(
            json={"services": [{"name": "private-app", "node_id": "phone-a"}]}))
        self.page.evaluate("viewAppCredentials('web')")
        expect(self.page.locator("#app-logins-list")).to_contain_text("fixture-user")
        expect(self.page.locator("#logs-service")).to_contain_text("private-app")
        self.page.evaluate("openSearch()")
        self.page.locator("#search-input").fill("private-app")
        expect(self.page.locator("#search-results")).to_contain_text("private-app")
        self.page.evaluate("clearToken(true)")
        expect(self.page.locator("#app-logins-list")).to_be_empty()
        expect(self.page.locator("#logs-service")).not_to_contain_text("private-app")
        expect(self.page.locator("#search-results")).to_be_empty()
        expect(self.page.locator("#search-modal")).to_be_hidden()
        self.page.evaluate("openSearch()")
        self.page.locator("#search-input").fill("private-app")
        self.assertEqual(self.page.evaluate("deployedServicesCache.length"), 0)
        self.assertFalse(self.page.evaluate("_searchItems.some(i => i.label === 'private-app')"))

    def test_late_app_responses_cannot_refill_a_locked_dashboard(self):
        self.page.route("**/api/apps/logs?*", lambda r: self.held.append(r))
        self.page.route("**/api/apps/deployed", lambda r: self.held.append(r))
        self.page.evaluate("""() => {
            const load = loadDeployedServices;
            loadDeployedServices = () => window.inventoryDone = load();
        }""")
        with self.page.expect_request("**/api/apps/logs?*"), self.page.expect_request("**/api/apps/deployed"):
            self.page.evaluate("() => { window.logsDone = viewAppLogs('web', 'phone-a'); }")
        self.page.evaluate("clearToken(true); sessionStorage.setItem('pc_token', 'fixture')")
        for route in self.held:
            route.fulfill(json={"ok": True, "logs": "old-logs", "services": [{"name": "old-app"}]})
        self.assertEqual(len(self.held), 2)
        self.page.evaluate("Promise.all([window.logsDone, window.inventoryDone])")
        expect(self.page.locator("#app-logs-viewer")).to_be_empty()
        self.assertEqual(self.page.evaluate("deployedServicesCache.length"), 0)

    # What the panels load, with a word in every answer that must not outlive the session.
    PANEL_ANSWERS = {
        "loadWorkloads()": {"/api/workloads": {
            "distcc_hosts": "leaked", "llama_rpc": "leaked", "mpi_hostfile": "leaked", "docker_nodes": ["leaked"],
            "services_info": {"env": {"DB_PASSWORD": "leaked"}, "dns_hosts": "leaked",
                              "services": [{"name": "leaked", "node_id": "leaked", "tier": 1, "host": "leaked", "port": 80}]}}},
        "pollPairingStatus()": {"/api/pair/status": {
            "active": True, "pin": "leaked", "fingerprint": "leaked", "attempts_left": 5, "remaining_slots": 1, "expires_in_sec": 60}},
        "scanLan()": {"/api/discover": {"discovered": [{"host": "leaked", "worker_port": 8765, "ssh_port": 8022}]}},
        "loadSafetySettings()": {"/api/settings": {"battery_webhook_url": "leaked"}},
        "loadThermalControls()": {"/api/thermal": {"nodes": [{"id": "leaked"}]}},
        "runDoctorUi()": {"/api/doctor": {"checks": [{"status": "fail", "name": "leaked", "detail": "leaked"}]}},
        "loadNetworkAudit()": {"/api/network/audit": {
            "score": 50, "grade": "leaked", "host_info": {"lan_subnet": "leaked"}, "adguard_url": "http://leaked", "adguard_node": "leaked",
            "nodes": [{"id": "leaked", "host": "leaked", "transport": "http"}], "adguard_snippets": {"rewrites_yaml": "leaked"},
            "hardening": {"lan_subnet": "leaked", "adguard_url": "http://leaked"}, "checks": [{"name": "leaked", "detail": "leaked"}]}},
        "loadUsbHub()": {"/api/usb-hub": {"topology": {"adb_devices": [{"serial": "leaked", "state": "device"}]}}},
        "loadTransportStatus()": {"/api/transport": {
            "mode": "auto", "nodes": [{"node_id": "leaked", "control_host": "leaked"}], "events": [{"node_id": "leaked", "reason": "leaked"}]}},
        "loadGatewayStatus()": {"/api/gateway/status": {
            "enabled": True, "running": True, "port": 8888, "mode": "leaked", "allowed_domains": ["leaked"], "blocked_domains": ["leaked"],
            "presets": {"p": {"label": "leaked", "domains": ["leaked"]}}, "events": [{"node_id": "leaked", "host": "leaked"}]}},
        "loadRemotePanel()": {"/api/remote-access": {
            "login_required": True, "service": {}, "wireguard": {"endpoint": "leaked", "dashboard_url": "leaked"}, "devices": [{"name": "leaked"}]}},
        "loadRadiosPanel()": {"/api/serial-bridges": {"master_hosts": ["leaked"], "bridges": [{"name": "leaked", "device": "leaked"}]}},
        "loadIngressRoutes()": {"/api/ingress": {"routes": [{"listen_port": 9000, "target_node": "leaked"}]}},
        "loadAutoUpdateSection()": {
            "/api/autoupdate/status": {"config": {"enabled": True, "schedule": "daily", "maintenance_window": "leaked", "worker_backup_dir": "leaked"},
                                       "workers": [{"id": "leaked"}], "state": {"current_version": "leaked", "blocked_refs": ["leaked"]}},
            "/api/autoupdate/backups": {"snapshots": [{"snapshot_id": "leaked"}]}},
        "loadUsbHardening()": {"/api/usb-hardening/status": {"audit": {"nodes": [{"node_id": "leaked"}]}}},
        "previewUsbHardeningArtifact('udev')": {"/api/usb-hardening/preview": {"text": "leaked"}},
        "loadAlertsSection()": {"/api/alerts": {
            "config": {"enabled": True, "ntfy_url": "http://leaked", "telegram_chat_id": "leaked", "webhook_configured": True, "webhook_url": "leaked"},
            "history": [{"title": "leaked", "message": "leaked"}]}},
        "exportClusterStackUi()": {"/api/stack/export": {"apps": [{"app": "leaked"}]}},
        "planClusterStackUi()": {"/api/stack/plan": {"apps": [{"app": "leaked"}]}},
        "loadHardeningSuiteSection()": {"/api/ingress/tls": {"ca": {"initialized": True, "ca_fingerprint_sha256": "leaked"}}, "/api/storage/audit": {}},
        "exportCaddyfileUi()": {"/api/ingress/caddyfile": {"caddyfile": "leaked"}},
        "loadWave1OpsSection()": {"/api/power": {}, "/api/phone-native/status": {
            "ups_guard": {"config": {"critical_apps": ["leaked"], "nut_ups": "leaked"}}, "wan_failover": {"enabled": True, "state": "leaked"}}},
        "loadWave2ResilienceSection()": {"/api/secrets": {}, "/api/cron": {}, "/api/standby": {"enabled": True, "standby_host": "leaked"},
                                         "/api/ingress/hostnames": {"routes": [{"hostname": "leaked"}]}},
        "previewDnsRewritesUi()": {"/api/ingress/dns-rewrites": {"adguard_rewrites": ["leaked"]}},
        "loadNotifyCard()": {"/api/notify-phone": {"configured": True, "topic_url": "http://leaked"}},
    }
    # Every place in the page and in the script where that word still is.
    LEAKS = """() => {
      const found = [], has = v => /leaked/i.test(v || '');
      for (const el of document.body.querySelectorAll('*')) {
        if (el.tagName === 'SCRIPT') continue;
        const own = [el.value, el._html, ...[...el.attributes].map(a => a.value),
          ...[...el.childNodes].filter(n => n.nodeType === 3).map(n => n.nodeValue)];
        if (own.some(v => has(String(v ?? '')))) found.push((el.closest('[id]') || el).id || el.tagName);
      }
      const kept = { lastGwStatus, gwPresetsCache, lastGwEvents, lastNetAudit, lastDoctorChecks, lastExportedStack, _radioView, _notifyView, _wave1PhoneNativeState };
      for (const name in kept) if (has(JSON.stringify(kept[name]))) found.push(name);
      return found;
    }"""

    def test_late_answers_of_the_panels_stay_out_after_lock(self):
        for call, answers in self.PANEL_ANSWERS.items():
            with self.subTest(call):
                self.page.goto("http://dashboard.test/")
                self.page.wait_for_function("liveTag !== undefined && !liveInFlight")
                held = []
                for path in answers:
                    self.page.route("**" + path + "*", held.append)
                self.page.evaluate("() => { window.loaded = false; %s.finally(() => { window.loaded = true; }); }" % call)
                first = len(answers) if call != "loadAutoUpdateSection()" else 1  # that one asks for the second after the first
                while len(held) < first:
                    self.page.wait_for_timeout(5)  # lets the browser talk to us
                self.page.evaluate("clearToken(true)")
                for route in held:
                    route.fulfill(json=answers[urlsplit(route.request.url).path])
                self.page.wait_for_function("window.loaded")
                self.assertEqual(self.page.evaluate(self.LEAKS), [])
                self.assertTrue(self.page.evaluate("pairPollTimer === null && _radioPollTimer === null && _remotePollTimer === null"))
                for path in answers:
                    self.page.unroute("**" + path + "*")

    def test_lock_clears_every_panel(self):
        for answers in self.PANEL_ANSWERS.values():
            self.get_json.update(answers)
        self.page.wait_for_function("!liveInFlight")
        for call in self.PANEL_ANSWERS:
            self.page.evaluate("async () => { await %s; }" % call)
        shown = self.page.evaluate(self.LEAKS)
        for place in ("al-ntfy-url", "gw-allowed", "mesh-env-code", "ops-hardening-preview", "pair-pin", "tr-nodes-table"):
            self.assertIn(place, shown)
        typed = ["app-deploy-env", "app-import-json", "term-input", "gw-blocked", "al-tg-chat"]
        self.page.evaluate("ids => ids.forEach(id => { const el = document.getElementById(id); el.value = 'leaked'; "
                           "el.dispatchEvent(new Event('input')); })", typed)
        self.page.evaluate("clearToken(true)")
        self.assertEqual(self.page.evaluate(self.LEAKS), [])
        # Nothing half-typed waits for whoever logs in next: the forms show the saved settings again.
        self.assertFalse(self.page.evaluate("gwFormDirty || alFormDirty"))
        self.page.evaluate("safeStoreSet('session', 'pc_token', 'second'); authLockedByServer = false")
        self.get_json["/api/gateway/status"] = {"allowed_domains": ["second.example"], "blocked_domains": []}
        self.page.evaluate("loadGatewayStatus()")
        expect(self.page.locator("#gw-allowed")).to_have_value("second.example")

    def test_no_phone_is_named_once_locked_when_login_is_required(self):
        self.nodes[0].update(notes="phone-a in the attic", online=True)
        self.get_json["/api/auth/status"] = {"login_required": True}
        self.page.evaluate("loadLoginStatus()")
        self.page.evaluate("refreshLive({fresh: true}).then(_opsPopulateNodePickers)")
        self.assertTrue(self.page.evaluate("document.getElementById('ops-bench-node').options.length > 1"))
        named = "() => document.body.outerHTML.includes('phone-a') || JSON.stringify(lastLive || '').includes('phone-a')"
        self.assertTrue(self.page.evaluate(named))
        self.page.route("**/api/live*", lambda route: route.abort())  # the Master cannot be asked any more
        self.page.locator("#btn-auth-lock").click()
        expect(self.page.locator("#nodes-grid")).to_contain_text("Log in to see your cluster")
        self.assertFalse(self.page.evaluate(named))

    def test_a_refused_token_hides_the_phones_whoever_notices_first(self):
        self.page.route("**/api/workloads", lambda route: route.fulfill(status=401, json={"error": "unauthorized"}))
        self.open_advanced_tab("workloads")
        self.page.locator("#tab-overview").click()
        expect(self.page.locator("#nodes-grid")).to_contain_text("Log in to see your cluster")
        expect(self.page.locator("article[data-node-id]")).to_have_count(0)

    def test_nonsense_from_one_phone_does_not_hide_the_others(self):
        odd = {"toString": 1, "valueOf": 1}
        self.nodes.append({"id": "phone-b", "role": "worker", "tier": 1, "host": "phone-b.test", "online": True, "health": {
            key: odd for key in ("os_env", "arch", "cpu_cores", "cpu_pct", "mem_total_mb", "temp_c", "battery_pct", "battery_status", "uptime_sec")}})
        self.page.evaluate("refreshLive({fresh: true})")
        expect(self.page.locator("article[data-node-id]")).to_have_count(2)
        expect(self.page.locator("#last-updated")).to_contain_text("phones connected")
        self.page.evaluate("openPhonePage('phone-b')")
        expect(self.page.locator("#phone-body")).to_contain_text("Apps on this phone")
        self.page.keyboard.press("Escape")
        web = {"name": "web", "node_id": "phone-a", "status": "running", "ports": [{"proto": "tcp", "expose": 8080}]}
        for ports in (5, "8080", {"a": 1}, [None, 7], odd):
            self.get_json["/api/apps/deployed"] = {"services": [
                {"name": "strange", "node_id": "phone-b", "status": "running", "ports": ports}, web]}
            self.page.evaluate("async () => { selectTab('apps'); await loadDeployedServices(); }")
            rows = self.page.locator("#apps-deployed-table tr[data-key]")
            expect(rows).to_have_count(2)
            expect(rows.last).to_contain_text("8080")
            self.page.evaluate("document.getElementById('apps-deployed-table').replaceChildren()")

    def test_a_new_session_does_not_wait_for_the_old_answer(self):
        held = []

        def workloads(route):
            if not held:
                held.append(route)
            else:
                route.fulfill(json={"distcc_hosts": "new-session"})

        self.page.route("**/api/workloads", workloads)
        self.open_advanced_tab("workloads")
        expect(self.page.locator("#wl-distcc")).not_to_contain_text("new-session")
        self.page.evaluate("clearToken(true)")
        self.page.evaluate("safeStoreSet('session', 'pc_token', 'second'); authLockedByServer = false; loadWorkloads()")
        expect(self.page.locator("#wl-distcc")).to_contain_text("new-session")
        held[0].fulfill(json={"distcc_hosts": "leaked"})
        self.page.wait_for_function("!Array.from(inFlightActions).some(k => k.startsWith('load-workloads'))")
        expect(self.page.locator("#wl-distcc")).to_contain_text("new-session")

    def test_app_list_loaded_for_the_logs_is_drawn_when_the_apps_are_opened(self):
        self.get_json["/api/apps/deployed"] = {"services": [
            {"name": "web", "node_id": "phone-a", "status": "running", "ports": [{"internal": 80, "expose": 8080}]}]}
        rows = self.page.locator("#apps-deployed-table tr[data-key]")
        self.page.locator("#tab-logs").click()
        expect(self.page.locator("#logs-service")).to_contain_text("web on phone-a")
        self.assertEqual([rows.count(), self.page.locator("#apps-home-grid > *").count()], [0, 0])
        self.page.route("**/api/apps/deployed", lambda r: self.held.append(r))
        self.page.locator("#tab-apps").click()
        expect(rows).to_have_count(1)  # at once, while the newer list is on its way
        expect(self.page.locator("#apps-home-grid > *")).to_have_count(1)
        self.page.locator("#tab-logs").click()
        self.page.evaluate("deployedStale = true; clearToken(true)")
        self.page.locator("#tab-apps").click()
        expect(self.page.locator("#apps-deployed-table")).to_contain_text("Log in")

    def test_slow_logs_do_not_replace_new_selection(self):
        def logs(route):
            if "name=first" in route.request.url:
                self.held.append(route)
            else:
                route.fulfill(json={"ok": True, "logs": "second output"})

        self.page.route("**/api/apps/logs?*", logs)
        with self.page.expect_request("**/api/apps/logs?*"):
            self.page.evaluate("() => { window.oldLogs = viewAppLogs('first', 'phone-a'); }")
        self.page.evaluate("viewAppLogs('second', 'phone-a')")
        self.held[0].fulfill(json={"ok": True, "logs": "first output"})
        self.page.evaluate("window.oldLogs")
        expect(self.page.locator("#app-logs-viewer")).to_have_text("second output")

    def test_removed_terminal_target_requires_operator_choice(self):
        self.page.locator("[data-action='terminal']").click()
        command = self.page.locator("#term-input")
        command.fill("hostname")
        self.nodes = []
        self.page.get_by_role("button", name="Refresh", exact=True).click()
        expect(self.page.locator("#last-updated")).to_contain_text("0/0 phones connected")
        command.press("Enter")
        self.page.wait_for_function("!activeTermJob")
        self.assertEqual(self.calls, [])
        expect(command).to_have_value("hostname")
        expect(self.page.locator("#btn-term-run")).to_be_disabled()
        expect(self.page.locator("#term-target")).to_have_value("phone-a")
        self.page.locator("#term-target").select_option("auto")
        command.press("Enter")
        self.page.wait_for_function("!activeTermJob")
        self.assertEqual(self.calls[0][1]["target"], "auto")
        self.page.locator("#tab-overview").click()
        expect(self.page.locator("article[data-node-id='phone-a']")).to_have_count(0)

    def test_unreachable_job_feed_keeps_available_rows(self):
        self.jobs = [{"node_id": "phone-a", "online": False, "active": [], "recent": []}]
        self.page.evaluate("refreshLive()")
        board = self.page.locator("#tasks-board-wrap")
        expect(board).to_contain_text("Job status unavailable for phone-a")
        expect(board).not_to_contain_text("No active or recent")
        self.jobs.append({"node_id": "phone-b", "online": True, "recent": [],
                          "active": [{"job_id": "job-7", "command": "example", "running_sec": 1}]})
        self.page.evaluate("refreshLive()")
        expect(board).to_contain_text("phone-a")
        expect(board).to_contain_text("job-7")

    def test_job_cancel_keeps_keyboard_focus_on_same_phone(self):
        job = {"job_id": "job-7", "command": "example", "running_sec": 1}
        self.jobs = [{"node_id": node, "online": True, "active": [job], "recent": []}
                     for node in ("phone-a", "phone-b")]
        self.page.evaluate("refreshLive()")
        # Use the table row to select the phone even on versions with an unnamed Cancel button.
        cancel = self.page.get_by_role("row").filter(has_text="phone-b").get_by_role("button")
        cancel.focus()
        self.jobs.reverse()
        self.page.evaluate("refreshLive()")
        expect(cancel).to_be_focused()
        self.jobs.pop(0)
        self.page.evaluate("refreshLive()")
        expect(self.page.locator("#btn-board-tasks")).to_be_focused()

    def test_batch_shortcut_while_pending(self):
        self.hold_paths.add("/api/map")
        self.open_advanced_tab("jobs")
        with self.page.expect_request("**/api/map"):
            self.page.locator("#btn-run-map").click()
        self.page.locator("#map-commands").press("Control+Enter")
        # Round-trip a separate request so pending requests reach the interceptor.
        self.page.evaluate("() => fetch('/fixture-barrier')")
        self.assertEqual(len(self.held), 1)
        self.held[0].fulfill(json=self.responses["/api/map"])
        expect(self.page.locator("#btn-run-map")).to_be_enabled()

    def test_batch_shows_both_output_streams_and_error(self):
        self.open_advanced_tab("jobs")
        self.page.locator("#btn-run-map").click()
        out = self.page.locator("#map-out")
        for message in ("collection complete", "assertion failed", "worker detail"):
            expect(out).to_contain_text(message)

    def test_pipeline_results_belong_to_submitted_draft(self):
        self.open_advanced_tab("jobs")
        self.hold_paths.add("/api/pipeline")
        with self.page.expect_request("**/api/pipeline"):
            self.page.locator("#btn-run-pipe").click()
        self.page.locator("#pipe-cmd-0").fill("echo edited")
        self.held[0].fulfill(json=self.responses["/api/pipeline"])
        expect(self.page.locator("#btn-run-pipe")).to_be_enabled()
        expect(self.page.locator("#pipe-flow .ok")).to_have_count(0)
        cards = self.page.locator("#pipe-results-cards")
        expect(cards).to_contain_text("Submitted step")
        expect(cards).to_contain_text("warning")
        self.hold_paths.clear()
        self.responses["/api/pipeline"] = {"error": "fixture refusal"}
        self.page.locator("#btn-run-pipe").click()
        expect(cards).to_contain_text("fixture refusal")
        expect(self.page.locator("#pipe-out")).to_have_text("")

    def test_raw_pipeline_draft_survives_navigation_and_requires_apply(self):
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.open_advanced_tab("jobs")
        self.page.locator("#btn-toggle-pipe-json").click()
        raw = self.page.locator("#pipe-json")
        raw.fill("[invalid")
        apply_edits = self.page.get_by_role("button", name="Apply JSON to Visual Steps")
        apply_edits.click()
        expect(self.page.locator("#toast-msg")).to_contain_text("Invalid Pipeline JSON")
        expect(self.page.locator("#btn-run-pipe")).to_be_disabled()
        draft = '[{"name":"My draft","command":"echo draft","target":"phone-a"}]'
        raw.fill(draft)
        self.page.locator("#tab-overview").click()
        self.open_advanced_tab("jobs")
        expect(raw).to_have_value(draft)
        self.assertEqual(self.calls, [])
        apply_edits.click()
        expect(self.page.locator("#pipe-cmd-0")).to_have_value("echo draft")
        self.page.locator("#btn-toggle-pipe-json").click()
        raw.fill("discard me")
        self.page.get_by_role("button", name="Discard JSON edits and close").click()
        with self.page.expect_request("**/api/pipeline") as submission:
            self.page.locator("#btn-run-pipe").click()
        self.assertEqual(submission.value.post_data_json["steps"][0]["command"], "echo draft")

    def test_unknown_delivery_in_batch_and_pipeline(self):
        self.open_advanced_tab("jobs")
        self.responses["/api/map"]["results"][0]["outcome_unknown"] = True
        self.page.locator("#btn-run-map").click()
        expect(self.page.locator("#map-summary-chips")).to_contain_text("Unknown: 1")
        expect(self.page.locator("#map-summary-chips")).not_to_contain_text("FAIL")
        response = self.responses["/api/pipeline"]
        response["ok"] = False
        response["results"][0].update(ok=False, outcome_unknown=True)
        self.page.locator("#btn-run-pipe").click()
        expect(self.page.locator("#pipe-summary-chips")).to_contain_text("unconfirmed")
        expect(self.page.locator("#pipe-results-cards")).to_contain_text("Outcome unknown")
        self.page.locator("#pipe-details > summary").click()
        expect(self.page.locator("#pipe-out")).to_be_visible()

    def test_pending_policy_and_empty_fleet(self):
        self.open_advanced_tab("network")
        tools = self.page.locator("#net-advanced")
        if tools.get_attribute("open") is None:
            tools.locator(":scope > summary").click()
        push = self.page.get_by_role("button", name="Push Live Policy to All Workers")
        for total, live, disk, tone in [(1, 1, 0, "warn"), (0, 0, 0, "warn"), (2, 2, 2, "ok")]:
            self.responses["/api/network/push-config"] = {
                "ok_count": live, "persisted_count": disk, "total": total, "results": []}
            with self.page.expect_response("**/api/network/push-config"):
                push.click()
            expect(self.page.locator("#toast")).to_have_class("toast " + tone)
            expected = f"{disk}/{total} saved to disk" if total else "No workers targeted"
            expect(self.page.locator("#toast-msg")).to_contain_text(expected)

    def test_cluster_logs_render_message_and_lock_scrubs_secrets(self):
        self.get_json["/api/logs/recent"] = {
            "entries": [
                {"ts": 1700000000, "node_id": "phone-a", "app": "web", "level": "warn", "message": "disk 85%"},
            ],
        }
        self.page.locator("#tab-logs").click()
        self.page.locator("#btn-logs-recent").click()
        logs_box = self.page.locator("#ops-live-logs-box")
        expect(logs_box).to_contain_text("disk 85%")
        expect(logs_box).to_contain_text("[WARN]")
        self.page.evaluate("""() => {
            const rem = document.getElementById('remote-new-device');
            rem.style.display = 'block';
            rem.textContent = 'wg-private-key-fixture';
            const ntfy = document.getElementById('notify-body');
            ntfy.textContent = 'ntfy-secret-topic-fixture';
        }""")
        self.page.evaluate("clearToken(true)")
        expect(logs_box).not_to_contain_text("disk 85%")
        expect(self.page.locator("#remote-new-device")).to_be_empty()
        expect(self.page.locator("#notify-body")).not_to_contain_text("ntfy-secret-topic-fixture")

    def test_search_empty_arrow_down_and_escape_closes_modal(self):
        self.page.evaluate("openSearch()")
        modal = self.page.locator("#search-modal")
        search_input = self.page.locator("#search-input")
        expect(modal).to_be_visible()
        search_input.fill("zzz-no-such-match-xyz")
        expect(self.page.locator("#search-results")).to_contain_text("Nothing matches")
        search_input.press("ArrowDown")
        self.assertIsNone(search_input.get_attribute("aria-activedescendant"))
        search_input.press("Escape")
        expect(modal).to_be_hidden()
        expect(search_input).to_have_attribute("aria-expanded", "false")

    def test_deployed_apps_selkies_and_tcp_port_links(self):
        self.get_json["/api/apps/deployed"] = {
            "services": [
                {
                    "name": "pcsx2",
                    "node_id": "phone-a",
                    "status": "running",
                    "adapter": "tier3_docker",
                    "uptime_sec": 120,
                    "restarts": 0,
                    "ports": [
                        {"proto": "tcp", "internal": 3000, "expose": 3000},
                        {"proto": "tcp", "internal": 3001, "expose": 3001},
                    ],
                },
                {
                    "name": "postgres",
                    "node_id": "phone-a",
                    "status": "running",
                    "adapter": "tier3_docker",
                    "uptime_sec": 120,
                    "restarts": 0,
                    "ports": [
                        {"proto": "tcp", "internal": 5432, "expose": 5432},
                    ],
                },
            ],
        }
        self.page.locator("#tab-apps").click()
        table = self.page.locator("#apps-deployed-table")
        expect(table.locator("a.open-link[href='http://dashboard.test:3000/']")).to_have_count(1)
        expect(table.locator("a.open-link[href='https://dashboard.test:3001/']")).to_have_count(1)
        expect(table.locator("a[href*=':5432']")).to_have_count(0)
        expect(table.locator("button.copy-chip", has_text="TCP:5432")).to_have_count(1)

        # The home screen above the table: a streamed desktop opens over HTTPS, an app without a web page leads to its row.
        home = self.page.locator("#apps-home")
        expect(home.locator("a.home-app")).to_have_count(1)
        expect(home.locator("a.home-app")).to_have_attribute("href", "https://dashboard.test:3001/")
        home.locator("button.home-app").click()
        expect(table.locator("tr[data-key='postgres@phone-a'] .svc-actions button").first).to_be_focused()
        self.page.evaluate("clearToken()")
        expect(home).to_be_hidden()
        expect(self.page.locator(".home-app")).to_have_count(0)

    def use_phones(self, count):
        self.nodes[:] = [
            {"id": f"phone-{c}", "role": "worker", "tier": 1, "host": f"phone-{c}.test", "online": True, "ready_for_jobs": True,
             "health": {"cpu_pct": 10, "temp_c": 31, "managed_services": [{"name": "web"}], "managed_services_count": 1}}
            for c in "abcdefgh"[:count]
        ]
        self.page.evaluate("refreshLive()")

    def test_shelf_is_the_default_on_a_narrow_screen_and_the_choice_is_kept(self):
        shelf = self.page.locator("button.shelf-phone")
        cards = self.page.locator("article.node-card")
        self.use_phones(5)
        expect(cards).to_have_count(5)
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.page.evaluate("refreshLive()")
        expect(shelf).to_have_count(5)
        expect(cards).to_have_count(0)
        # WebKit left the shelf blank with "auto" when it was the first thing it had to draw.
        self.assertIn(shelf.first.evaluate("phone => getComputedStyle(phone).contentVisibility"), ("visible", None))
        expect(shelf.first).to_have_accessible_name("phone-a, Ready, 31°, CPU 10%, runs web. Open phone page")
        self.page.locator("#phone-view").get_by_role("button", name="Cards").click()
        expect(cards).to_have_count(5)
        self.page.reload()
        expect(cards).to_have_count(5)
        self.page.locator("#phone-view").get_by_role("button", name="Shelf").click()
        self.page.locator("#node-search").fill("phone-c")
        expect(shelf).to_have_count(1)
        self.page.locator("#node-search").fill("nothing like this")
        expect(self.page.locator("#nodes-grid")).to_contain_text("No phones match")
        expect(self.page.locator("#nodes-grid.shelf")).to_have_count(0)

    def test_phone_page_steps_through_the_phones_on_screen(self):
        self.use_phones(3)
        self.page.evaluate("setPhoneView('shelf')")
        opener = self.page.locator("button.shelf-phone[data-node-id='phone-a']")
        opener.click()
        title = self.page.locator("#phone-title")
        expect(title).to_have_text("phone-a")
        expect(self.page.locator("#phone-body .handset")).to_have_count(1)
        self.page.locator("#phone-next").click()
        expect(title).to_have_text("phone-b")
        expect(self.page).to_have_url(re.compile(r"#phone/phone-b$"))
        self.page.keyboard.press("ArrowLeft")
        self.page.keyboard.press("ArrowLeft")
        expect(title).to_have_text("phone-c")
        self.page.go_back()  # one Back closes the page, however many phones were looked at
        expect(self.page.locator("#phone-modal")).to_be_hidden()
        expect(opener).to_be_focused()

    def test_only_the_open_tab_is_drawn_and_only_for_new_data(self):
        self.page.evaluate("() => { window.drawn = 0; const draw = renderOverview; renderOverview = live => { window.drawn++; draw(live); }; }")
        sample = {"summary": {"timestamp": 100000, "nodes": self.nodes, "nodes_online": 0}, "jobs": []}
        self.page.route("**/api/live*", lambda route: route.fulfill(json=sample))
        poll = "refreshLive({fresh: false})"
        for _ in range(3):
            self.page.evaluate(poll)
        self.assertEqual(self.page.evaluate("window.drawn"), 1)  # the Master sent the same sample three times
        self.page.locator("#tab-settings").click()
        self.nodes[0]["id"] = "phone-z"
        self.page.evaluate(poll)
        self.assertEqual(self.page.evaluate("window.drawn"), 1)
        self.page.evaluate("openPhonePage('phone-z')")  # the phone page does not depend on the hidden cards
        expect(self.page.locator("#phone-title")).to_have_text("phone-z")
        self.page.locator("#phone-close").click()
        self.page.locator("#tab-overview").click()
        expect(self.page.locator("article[data-node-id='phone-z']")).to_be_visible()
        expect(self.page.locator("article[data-node-id='phone-a']")).to_have_count(0)
        self.assertEqual(self.page.evaluate("window.drawn"), 2)

    def test_locking_while_another_tab_is_open_leaves_no_phones_behind(self):
        self.page.locator("#tab-settings").click()
        self.nodes[0]["notes"] = "changed"
        self.page.evaluate("refreshLive({fresh: false})")
        self.page.route("**/api/live*", lambda route: route.fulfill(status=401, json={"error": "locked"}))
        self.page.evaluate("refreshLive({fresh: false})")
        self.page.locator("#tab-overview").click()
        expect(self.page.locator("#nodes-grid")).to_contain_text("Log in to see your cluster")
        expect(self.page.locator("article[data-node-id]")).to_have_count(0)

    def test_a_hidden_page_waits_until_it_is_shown(self):
        self.page.evaluate("""() => {
            window.hiddenNow = true;
            Object.defineProperty(document, 'hidden', { get: () => window.hiddenNow });
            window.ran = 0;
            const job = () => { window.ran++; };
            whenShown(job);
            whenShown(job);
        }""")
        self.assertEqual(self.page.evaluate("window.ran"), 0)
        self.page.evaluate("window.hiddenNow = false; document.dispatchEvent(new Event('visibilitychange'))")
        self.assertEqual(self.page.evaluate("window.ran"), 1)

    def test_the_endless_animation_needs_no_layout_or_paint(self):
        self.page.locator("#poll-select").select_option("10000")
        changed = self.page.evaluate("""() => document.getAnimations().filter(a => a.effect.getTiming().iterations === Infinity)
            .flatMap(a => a.effect.getKeyframes()).flatMap(Object.keys)""")
        self.assertIn("transform", changed)
        self.assertLessEqual(set(changed), {"transform", "opacity", "offset", "computedOffset", "easing", "composite"})

    def start_log_stream(self):
        """Opens Logs and streams from the test: window.sendLogs(from, to) sends those lines in one piece."""
        self.page.evaluate("""() => {
            const real = window.fetch;
            window.fetch = (url, opts) => {
                if (!String(url).startsWith('/api/logs/stream')) return real(url, opts);
                const body = new ReadableStream({ start(out) {
                    window.sendLogs = (from, to) => {
                        let text = '';
                        for (let i = from; i < to; i++) text += 'data: ' + JSON.stringify({ timestamp: 1000 + i,
                            level: i % 2 ? 'info' : 'error', node_id: 'phone-a', app: 'web', message: 'line <b>' + i + '</b>' }) + '\\n\\n';
                        out.enqueue(new TextEncoder().encode(text));
                    };
                    opts.signal.addEventListener('abort', () => out.error(new DOMException('stopped', 'AbortError')));
                } });
                return Promise.resolve(new Response(body, { headers: { 'Content-Type': 'text/event-stream' } }));
            };
        }""")
        self.page.locator("#tab-logs").click()
        self.page.evaluate("() => { toggleClusterLogStream(); }")
        self.page.wait_for_function("() => window.sendLogs")

    def test_streamed_logs_are_drawn_together_and_lines_already_shown_stay(self):
        self.start_log_stream()
        box = self.page.locator("#ops-live-logs-box")
        lines = box.locator(".log-line")
        status = self.page.locator("#ops-log-status")
        self.page.evaluate("""() => {
            const draw = renderClusterLogLines;
            window.draws = 0;
            renderClusterLogLines = force => { window.draws++; draw(force); };
            sendLogs(0, 300);
        }""")
        expect(lines).to_have_count(300)
        expect(status).to_have_text("Streaming · 300 lines")
        self.assertLessEqual(self.page.evaluate("window.draws"), 3)
        expect(lines.first).to_contain_text("[ERROR] [phone-a/web] line <b>0</b>")
        expect(lines.first).to_have_class("log-line error")
        self.assertEqual(box.locator("b").count(), 0)
        self.assertTrue(box.evaluate("box => box.scrollTop + box.clientHeight >= box.scrollHeight - 2"))
        self.page.evaluate("document.querySelectorAll('.log-line')[250].mark = true; sendLogs(300, 700)")
        expect(status).to_have_text("Streaming · 500 lines")
        expect(lines).to_have_count(500)  # the oldest make room
        expect(lines.first).to_contain_text("line <b>200</b>")
        expect(lines.last).to_contain_text("line <b>699</b>")
        self.assertTrue(lines.nth(50).evaluate("line => line.mark"))
        box.evaluate("box => { box.scrollTop = 0; }")
        self.page.evaluate("sendLogs(700, 701)")
        expect(lines.last).to_contain_text("line <b>700</b>")
        self.assertLess(box.evaluate("box => box.scrollTop"), 200)  # someone reading further up is left alone
        self.page.locator("#ops-log-search").fill("<b>69")
        expect(lines).to_have_count(10)
        self.page.evaluate("sendLogs(701, 702)")
        expect(status).to_have_text("Streaming · 500 lines")
        expect(lines).to_have_count(10)
        self.page.locator("#ops-log-search").fill("")
        expect(lines).to_have_count(500)
        self.assertEqual(lines.evaluate_all("els => els.map(e => Number(/<b>(\\d+)/.exec(e.textContent)[1]))"),
                         list(range(202, 702)))

    def test_streamed_logs_wait_while_paused_or_out_of_sight_and_lock_drops_them(self):
        self.start_log_stream()
        box = self.page.locator("#ops-live-logs-box")
        lines = box.locator(".log-line")
        status = self.page.locator("#ops-log-status")
        self.page.evaluate("sendLogs(0, 5)")
        expect(lines).to_have_count(5)
        self.page.locator("#btn-ops-log-pause").click()
        self.page.evaluate("sendLogs(5, 8)")
        expect(status).to_have_text("Paused (+3 queued)")
        expect(lines).to_have_count(5)
        self.page.locator("#btn-ops-log-pause").click()
        expect(lines).to_have_count(8)
        self.page.evaluate("selectTab('overview')")
        self.page.evaluate("sendLogs(8, 20)")
        self.page.wait_for_function("() => _clusterLogEntries.length === 20")
        expect(lines).to_have_count(8)  # nobody looks: nothing is drawn
        self.page.evaluate("selectTab('logs')")
        expect(lines).to_have_count(20)
        expect(status).to_have_text("Streaming · 20 lines")
        self.page.evaluate("sendLogs(20, 40); clearToken(true)")
        self.page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
        expect(box).to_have_text("Log in to view merged cluster logs.")
        expect(status).to_have_text("Locked")
        self.assertEqual(self.page.evaluate("_clusterLogEntries.length"), 0)

    def test_log_times_match_the_browsers_own_format(self):
        self.assertEqual(*self.page.evaluate("""() => {
            const at = [0, 1700000000.5, 1700000000500, '2026-01-01T00:00:05Z', 'not a time', 9e15, undefined];
            const opts = { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' };
            const own = [1700000000500, 1700000000500, Date.parse('2026-01-01T00:00:05Z')].map(t => new Date(t).toLocaleTimeString([], opts));
            return [at.map(ts => _fmtLogTime({ ts })), ['', own[0], own[1], own[2], 'not a time', 'Invalid Date', '']];
        }"""))

    def test_an_unchanged_sample_is_named_not_sent_again_and_never_after_logout(self):
        asked = []
        age = ["3"]
        sample = self.page.evaluate("lastLive")

        def live(route):
            tag = route.request.headers.get("if-none-match")
            asked.append((urlsplit(route.request.url).query, tag, "authorization" in route.request.headers))
            if tag == '"one"':
                self.answer_304(route, {"ETag": '"one"', "X-PhoneCluster-Sample-Age": age[0]})
            else:
                route.fulfill(headers={"ETag": '"one"', "X-PhoneCluster-Sample-Age": "3"}, json=sample)

        poll = "refreshLive({fresh: false})"
        updated = self.page.locator("#last-updated")
        self.page.route("**/api/live*", live)
        self.page.evaluate("liveText = ''")
        self.page.evaluate(poll)
        self.page.evaluate("() => { window.shown = lastLive; window.draws = 0; const draw = renderOverview;"
                           " renderOverview = live => { window.draws++; draw(live); }; }")
        self.page.evaluate("setConnectionLost(true)")
        age[0] = "200"
        self.page.evaluate(poll)
        expect(updated).to_contain_text("Updated 3 min ago")  # the age comes with the short answer
        expect(self.page.locator("#conn-banner")).to_be_hidden()
        self.assertEqual(self.page.evaluate("[window.draws, lastLive === window.shown]"), [0, True])
        self.page.evaluate("refreshLive()")
        self.assertEqual(asked, [("", None, True), ("history=new", '"one"', True), ("fresh=1", None, True)])
        self.page.evaluate("lastLive = null")
        self.page.evaluate(poll)
        self.assertEqual(asked.pop()[1], None)
        self.page.evaluate("sessionStorage.setItem('pc_token', 'another')")
        self.page.evaluate(poll)
        self.assertEqual(asked.pop()[1], None)
        self.page.evaluate(poll)
        self.assertEqual(asked.pop()[1], '"one"')
        self.page.evaluate("clearToken(true)")
        del asked[:]
        self.page.evaluate(poll)
        self.page.evaluate(poll)  # read-only from here on, with an answer of its own
        self.assertEqual(asked, [("", None, False), ("history=new", '"one"', False)])

        self.page.unroute("**/api/live*")
        self.page.route("**/api/live*", lambda route: route.fulfill(status=401, json={"error": "locked"}))
        self.page.evaluate(poll)
        self.assertEqual(self.page.evaluate("[liveTag, liveText]"), ["", ""])

    def test_a_header_that_says_the_same_is_not_written_again(self):
        sample = self.page.evaluate("lastLive")
        headers = {"ETag": '"one"', "X-PhoneCluster-Sample-Age": "200"}
        self.page.route("**/api/live*", lambda route: self.answer_304(route, headers)
                        if route.request.headers.get("if-none-match") else route.fulfill(json=sample, headers=headers))
        self.page.evaluate("refreshLive({fresh: false})")
        expect(self.page.locator("#last-updated")).to_contain_text("Updated 3 min ago")
        writes = self.page.evaluate("""async () => {
            const seen = [];
            const watch = new MutationObserver(all => seen.push(...all.map(m => m.target.id)));
            for (const id of ['last-updated', 'cluster-title']) watch.observe(document.getElementById(id), { childList: true, characterData: true, subtree: true });
            await refreshLive({ fresh: false });
            renderLastUpdated();
            await new Promise(done => setTimeout(done, 0));
            return seen;
        }""")
        self.assertEqual(writes, [])

    def test_new_chart_points_join_the_ones_the_page_has(self):
        def point(ts):
            return {"ts": ts, "cpu_pct": ts, "ram_pct": 1, "net_rx_kbps": 1, "net_tx_kbps": 1}

        whole = {"cluster": [point(1), point(2), point(3)], "nodes": {"phone-a": [point(2), point(3)], "gone": [point(3)]}}
        new = {"added": True, "keep": 3, "cluster": [point(4)], "nodes": {"phone-a": [point(4)], "constructor": [point(4)]}}
        base = {**self.page.evaluate("lastLive"), "history": whole}
        self.page.evaluate("lastLive = null; liveText = ''")

        def live(route):
            known = route.request.headers.get("if-none-match")
            route.fulfill(headers={"ETag": '"two"' if known else '"one"'}, json={**base, "history": new} if known else base)

        self.page.route("**/api/live*", live)
        times = "() => [lastLive.history.cluster, lastLive.history.nodes['phone-a'], lastLive.history.nodes.constructor].map(s => Array.isArray(s) ? s.map(p => p.ts) : null)"
        self.page.evaluate("refreshLive({fresh: false})")
        self.assertEqual(self.page.evaluate(times), [[1, 2, 3], [2, 3], None])
        self.page.evaluate("refreshLive({fresh: false})")
        self.assertEqual(self.page.evaluate(times), [[2, 3, 4], [2, 3, 4], [4]])
        self.assertEqual(self.page.evaluate("Object.keys(lastLive.history.nodes)"), ["phone-a", "constructor"])
        # A sample that could not be shown is not built upon: the next poll asks for everything.
        new["cluster"] = [point(5)]
        self.page.evaluate("() => { window.draw = renderOverview; renderOverview = () => { throw new Error('test'); }; }")
        self.page.evaluate("refreshLive({fresh: false})")
        self.assertEqual(self.page.evaluate("liveTag"), "")
        self.page.evaluate("renderOverview = window.draw; refreshLive({fresh: false})")
        self.assertEqual(self.page.evaluate(times), [[1, 2, 3], [2, 3], None])

    def test_a_304_nobody_asked_for_is_an_error_not_a_sample(self):
        self.page.route("**/api/live*", lambda route: self.answer_304(route))
        self.page.evaluate("refreshLive({fresh: false})")
        expect(self.page.locator("#last-updated")).to_contain_text("Dashboard error (HTTP 304)")

    def test_the_saved_look_is_on_before_the_page_has_a_body(self):
        # dataset values as they are when the parser reaches <body>, which is before anything can be drawn
        self.page.add_init_script("""new MutationObserver((_, watch) => {
            if (!document.body) return;
            watch.disconnect();
            window.lookAtBody = { ...document.documentElement.dataset };
        }).observe(document, { childList: true, subtree: true });""")

        def look(scheme, saved):
            self.page.emulate_media(color_scheme=scheme)
            self.page.evaluate("saved => { localStorage.clear(); for (const k in saved) localStorage.setItem(k, saved[k]); }", saved)
            self.page.reload()
            self.page.wait_for_function("() => typeof lastLive !== 'undefined' && lastLive")
            at_body, now, picked = self.page.evaluate("""() => {
                const pick = ({ theme, scale, lcd }) => [theme, scale, lcd];
                return [pick(window.lookAtBody), pick(document.documentElement.dataset),
                        document.querySelector('input[name="lcd"]:checked').value];
            }""")
            self.assertEqual(at_body, now)
            self.assertEqual(picked, now[2])
            return now

        self.assertEqual(look("light", {}), ["light", "normal", "lime"])
        self.assertEqual(look("dark", {}), ["dark", "normal", "lime"])
        self.assertEqual(look("dark", {"pc_theme": "light", "pc_scale": "xl", "pc_lcd": "ice"}), ["light", "xl", "ice"])
        self.assertEqual(look("dark", {"pc_lcd": "nonsense"}), ["dark", "normal", "lime"])

    def catalog_fixture(self, count):
        self.page.route("**/api/apps/catalog", lambda route: route.fulfill(headers={"ETag": f'"{count}"'}, json={"profiles": [
            {"name": f"app-{i:03d}", "category": "media", "description": "<b>x</b>",
             "source": "custom" if i == 1 else "builtin"} for i in range(count)]}))

    def test_a_long_catalog_arrives_whole_and_in_order(self):
        self.catalog_fixture(300)
        self.get_json["/api/apps/info"] = {"name": "app-299"}
        self.page.locator("#tab-deploy").click()
        cards = self.page.locator(".app-card")
        expect(cards).to_have_count(300)
        names = [f"app-{i:03d}" for i in range(300) if i != 1] + ["app-001"]  # your own profiles come last
        self.assertEqual(self.page.evaluate("Array.from(document.querySelectorAll('.app-card'), c => c.dataset.app)"), names)
        expect(cards.first.locator(".desc")).to_have_text("<b>x</b>")
        self.page.evaluate("document.querySelector('.app-card').mark = true")
        with self.page.expect_response("**/api/apps/catalog"):
            self.page.get_by_role("button", name="Refresh catalog").click()
        self.page.locator("#apps-catalog-search").fill("app-299")
        expect(cards).to_have_count(1)
        self.page.locator("#apps-catalog-search").fill("")
        expect(cards).to_have_count(300)
        self.assertTrue(self.page.evaluate("document.querySelector('.app-card').mark"))  # unchanged cards are kept
        cards.nth(298).locator(".desc").click()
        expect(self.page.locator("#app-detail-title")).to_have_text("app-299")
        expect(cards.nth(298)).to_have_class(re.compile("selected"))
        self.page.evaluate("closeAppDetail()")
        self.responses["/api/apps/profile/delete"] = {"deleted": True}
        self.page.once("dialog", lambda dialog: dialog.accept())
        cards.last.get_by_role("button", name="Delete Profile").click()
        expect(self.page.locator("#toast-msg")).to_contain_text('Deleted custom profile "app-001"')
        self.assertEqual(self.calls, [("/api/apps/profile/delete", {"name": "app-001"})])
        expect(self.page.locator("#app-detail")).to_be_hidden()

    def test_a_tab_you_left_is_kept_out_of_reach_and_let_go_after_a_minute(self):
        self.page.clock.install()
        self.catalog_fixture(300)
        self.page.locator("#tab-deploy").click()
        self.page.clock.run_for(1000)  # the rest of the cards arrives in steps
        cards = self.page.locator(".app-card")
        expect(cards).to_have_count(300)
        search = self.page.locator("#apps-catalog-search")
        search.focus()
        self.page.locator("#tab-overview").click()
        panel = self.page.locator("#panel-deploy")
        expect(panel).to_be_hidden()
        expect(search).to_be_hidden()
        expect(panel).to_have_attribute("aria-hidden", "true")
        expect(self.page.locator("#panel-overview")).not_to_have_attribute("aria-hidden", "true")
        self.assertEqual(self.page.evaluate("""() => {
            const search = document.getElementById('apps-catalog-search');
            search.focus();
            return [document.activeElement === search, document.getElementById('panel-deploy').offsetHeight];
        }"""), [False, 0])
        expect(cards).to_have_count(300)
        self.page.clock.run_for(61000)
        self.assertEqual(panel.evaluate("panel => getComputedStyle(panel).display"), "none")
        expect(cards).to_have_count(47)  # and one heading
        self.page.locator("#tab-deploy").click()
        self.page.clock.run_for(1000)
        expect(cards).to_have_count(300)
        self.assertEqual(self.page.evaluate("Array.from(document.querySelectorAll('.app-card'), c => c.dataset.app)"),
                         [f"app-{i:03d}" for i in range(300) if i != 1] + ["app-001"])

    def test_a_scrolled_catalog_is_where_you_left_it(self):
        self.catalog_fixture(300)
        self.page.locator("#tab-deploy").click()
        cards = self.page.locator(".app-card")
        expect(cards).to_have_count(300)
        cards.nth(290).scroll_into_view_if_needed()
        place = """async () => {  // cards that come into view settle to their real height first
            const card = document.querySelectorAll('.app-card')[290];
            let last;
            do {
                last = card.getBoundingClientRect().top;
                for (let i = 0; i < 10; i++) await new Promise(resolve => requestAnimationFrame(resolve));
            } while (last !== card.getBoundingClientRect().top);
            return last;
        }"""
        at = self.page.evaluate(place)
        self.page.evaluate("selectTab('overview'); trimAppCatalog()")  # Playwright's own click scrolls the page
        expect(cards).to_have_count(300)  # a shorter page would throw you back up
        self.page.evaluate("selectTab('deploy')")
        self.assertAlmostEqual(self.page.evaluate(place), at, delta=8)

    def test_locking_stops_a_catalog_that_is_still_arriving(self):
        self.catalog_fixture(300)
        self.page.evaluate("async () => { afterPaint = fn => { window.later = fn; }; selectTab('deploy'); await loadAppCatalog(); }")
        self.assertEqual(self.page.locator(".app-card").count(), 48 - 1)  # and one heading
        self.page.evaluate("clearToken(true); window.later()")
        expect(self.page.locator(".app-card")).to_have_count(0)

    def test_backlight_choice_is_kept(self):
        html = self.page.locator("html")
        expect(html).to_have_attribute("data-lcd", "lime")
        self.page.locator("#tab-settings").click()
        self.page.locator("#lcd-pick").get_by_text("Amber").click()
        expect(html).to_have_attribute("data-lcd", "amber")
        self.page.reload()
        expect(html).to_have_attribute("data-lcd", "amber")
        expect(self.page.locator("#lcd-pick input[value='amber']")).to_be_checked()

    def test_jump_links_lead_to_sections(self):
        self.page.locator("#tab-settings").click()
        self.page.locator(".jump").get_by_role("button", name="Heat & battery").click()
        expect(self.page.get_by_role("heading", name="Heat & battery safety")).to_be_in_viewport()

    def test_a_running_job_can_be_cancelled_on_a_narrow_screen(self):
        self.jobs = [{"node_id": "phone-a", "online": True, "recent": [],
                      "active": [{"job_id": "job-7", "command": "example " * 30, "running_sec": 1}]}]
        self.page.set_viewport_size({"width": 360, "height": 740})
        self.page.evaluate("refreshLive()")
        cancel = self.page.get_by_role("button", name="Cancel job-7 on phone-a")
        cancel.scroll_into_view_if_needed()
        box = cancel.bounding_box()
        self.assertLessEqual(box["x"] + box["width"], 360)
        expect(cancel).to_be_in_viewport(ratio=1)

    SPLIT_PLAN = {
        "ok": True, "kind": "compose", "plan_id": "plan-1", "name": "shop", "deploy": "shop-stack", "services": ["web", "db", "cache"],
        "skipped": [], "warnings": ["db: db.env was not read"], "notes": [], "unpinned": [], "total_mb": 768, "exists": [], "builtin": [], "fits": True,
        "parts": [
            {"app": "shop-db", "service": "db", "image": "postgres:16", "need_mb": 512, "limit_mb": 512, "node_id": "phone-a", "free_mb": 2000,
             "fits": True, "shared": False, "problem": "", "ports": [{"port": 5432, "inside_only": True}], "connects_to": [], "logins": ["POSTGRES_PASSWORD"]},
            {"app": "shop-web", "service": "web", "image": "example/shop:1.0", "need_mb": 256, "limit_mb": 256, "node_id": "phone-b", "free_mb": 900,
             "fits": True, "shared": False, "problem": "", "ports": [{"port": 8000, "inside_only": False}], "connects_to": ["shop-db"], "logins": []}]}

    def split_calls(self, kind="compose"):
        return [body for path, body in self.calls if path == "/api/apps/split-" + kind]

    def test_splitting_an_app_shows_the_plan_and_starts_that_plan_once(self):
        path = "/api/apps/split-compose"
        page = self.page
        page.set_viewport_size({"width": 320, "height": 640})
        self.responses[path] = {"ok": False, "error": "not split:\n- one common folder", "services": ["web", "db", "cache"], "fixes": ["own_folders"]}
        page.locator("#tab-deploy").click()
        page.locator("#btn-split-app").click()
        dialog = page.get_by_role("dialog", name="Split a big app")
        expect(page.locator("#split-yaml")).to_be_focused()
        page.locator("#split-yaml").fill("services: <img src=x onerror=alert(1)>")
        page.get_by_text("The app has a .env file").click()
        page.locator("#split-env").fill("DB_PASSWORD=s3cret")
        page.locator("#btn-split-preview").click()
        expect(page.locator("#split-error")).to_contain_text("Give the app a name")
        self.assertEqual(self.calls, [])
        page.locator("#split-name").fill("shop")
        page.locator("#btn-split-preview").click()
        expect(page.locator("#split-error")).to_contain_text("one common folder")
        dialog.get_by_label("Give each part its own folder").check()
        dialog.get_by_label("cache").check()
        self.responses[path] = self.SPLIT_PLAN
        page.locator("#btn-split-preview").click()
        expect(page.locator("#split-plan h3")).to_be_focused()
        self.assertEqual(self.split_calls()[-1], {
            "mode": "preview", "compose": "services: <img src=x onerror=alert(1)>", "env": "DB_PASSWORD=s3cret", "name": "shop",
            "memory": {}, "skip": ["cache"], "own_folders": True, "skip_files": False})
        plan = page.locator("#split-plan")
        for text in ("phone-b", "Connects to db", "Opens on port 8000", "New password for POSTGRES_PASSWORD", "db.env was not read"):
            expect(plan).to_contain_text(text)
        self.assertFalse(page.evaluate("document.querySelector('.split-card').scrollWidth > document.querySelector('.split-card').clientWidth"))

        # A changed number needs a new plan before anything can start.
        page.get_by_label("Change web").click()
        page.locator("#split-mem-shop-web").fill("300")
        expect(page.locator("#btn-split-start")).to_be_hidden()
        page.locator("#btn-split-update").click()
        expect(page.locator("#btn-split-start")).to_be_visible()
        self.assertEqual(self.split_calls()[-1]["memory"], {"web": 300})

        # The phones changed: the new plan is shown and nothing starts by itself.
        moved = {**self.SPLIT_PLAN, "plan_id": "plan-2", "parts": [{**p, "node_id": "phone-c"} for p in self.SPLIT_PLAN["parts"]]}
        self.responses[path] = {"ok": False, "code": "plan_changed", "error": "The phones changed. This is the new plan.", "plan": moved}
        page.locator("#btn-split-start").click()
        expect(plan.get_by_role("alert")).to_contain_text("This is the new plan")
        expect(plan).to_contain_text("phone-c")

        self.hold_paths.add(path)
        before = len(self.calls)
        page.evaluate("() => { const b = document.getElementById('btn-split-start'); b.click(); b.click(); confirmSplit('deploy'); }")
        expect(page.locator("#btn-split-start")).to_be_disabled()
        self.assertEqual([c[1] for c in self.calls[before:] if c[0] == path],
                         [{"mode": "deploy", "plan_id": "plan-2", "overwrite": False, "allow_latest": False}])
        self.held.pop().fulfill(json={"ok": True, "name": "shop", "deploy": "shop-stack", "saved": 3, "started": True,
                                      "services": [{"ok": True, "name": "shop-db", "node_id": "phone-c", "error": "", "shared": False}]})
        expect(page.locator("#split-plan h3")).to_have_text("shop is running")
        page.locator("#btn-split-close").click()
        expect(dialog).to_be_hidden()
        expect(page.locator("#btn-split-app")).to_be_focused()

    def test_closing_or_locking_clears_what_was_typed_for_a_split(self):
        page = self.page
        for close in ("closeSplitDialog()", "clearToken(true)"):
            page.evaluate("selectTab('deploy'); openSplitDialog('compose')")
            page.locator("#split-yaml").fill("services: {}")
            page.evaluate("document.getElementById('split-env').value = 'DB_PASSWORD=s3cret'; window._oldEnv = document.getElementById('split-env')")
            page.evaluate(close)
            expect(page.locator("#split-modal")).to_be_hidden()
            self.assertEqual(page.evaluate("[window._oldEnv.value, document.getElementById('split-form').childNodes.length, _split]"), ["", 0, None])
        page.evaluate("openSplitDialog('compose')")
        expect(page.locator("#split-modal")).to_be_hidden()

    def test_an_answer_that_comes_after_locking_is_not_shown(self):
        path = "/api/apps/split-compose"
        self.hold_paths.add(path)
        self.page.evaluate("selectTab('deploy'); openSplitDialog('compose')")
        self.page.locator("#split-yaml").fill("services: {}")
        self.page.locator("#split-name").fill("shop")
        self.page.locator("#btn-split-preview").click()
        expect(self.page.locator("#btn-split-preview")).to_be_disabled()
        self.page.evaluate("clearToken(true)")
        self.held.pop().fulfill(json=self.SPLIT_PLAN)
        self.page.wait_for_timeout(150)
        expect(self.page.locator("#split-modal")).to_be_hidden()
        self.assertEqual(self.page.locator("#split-plan").inner_html(), "")

    def test_splitting_a_model_asks_for_a_missing_checksum_and_shows_layers(self):
        path = "/api/apps/split-model"
        page = self.page
        page.set_viewport_size({"width": 320, "height": 640})
        plan = {"ok": True, "kind": "model", "plan_id": "m-1", "name": "tiny-chat", "deploy": "tiny-chat-stack", "mode": "split",
                "model": {"name": "Tiny Chat", "size_mb": 4800, "layers": 32}, "ctx": 4096, "needed_mb": 5000, "missing_mb": 0, "fits": True,
                "summary": "Tiny Chat is split over 2 phones.", "explanation": ["phone-a is the head", "It does not make it faster."],
                "needs_sha256": False, "exists": [], "builtin": [], "parts": [
                    {"app": "tiny-chat", "node_id": "phone-a", "head": True, "first_layer": 1, "layers": 20, "need_mb": 2900, "free_mb": 3400},
                    {"app": "tiny-chat-part-1", "node_id": "phone-b", "head": False, "first_layer": 21, "layers": 12, "need_mb": 1700, "free_mb": 2000}]}
        self.responses[path] = {**plan, "plan_id": None, "needs_sha256": True}
        page.evaluate("selectTab('deploy')")
        page.locator("#btn-split-model").click()
        page.locator("#split-url").fill("https://models.test/tiny.gguf")
        page.locator("#split-ctx").select_option("4096")
        page.locator("#split-url").press("Enter")
        expect(page.locator("#split-sha")).to_be_focused()
        page.locator("#split-sha").fill("a" * 64)
        self.responses[path] = plan
        page.locator("#btn-split-preview").click()
        expect(page.get_by_role("img", name="Layers 1 to 20 on phone-a. Layers 21 to 32 on phone-b")).to_be_visible()
        expect(page.locator("#split-plan")).to_contain_text("does not make it faster")
        self.assertEqual(self.split_calls("model")[-1], {"mode": "preview", "url": "https://models.test/tiny.gguf", "name": "", "ctx": 4096, "sha256": "a" * 64})
        self.assertFalse(page.evaluate("document.querySelector('.split-card').scrollWidth > document.querySelector('.split-card').clientWidth"))
        page.keyboard.press("Escape")
        expect(page.locator("#split-modal")).to_be_hidden()
        expect(page.locator("#btn-split-model")).to_be_focused()

    def topology(self, phones=3, apps=()):
        phone = {"status": "ready", "master": False, "link": "usb", "temp_c": 31.0, "battery_pct": 60, "no_battery": False, "mem_free_mb": 1800, "mem_total_mb": 4000}
        return {"name": "Drawer", "phones": [{**phone, "id": f"phone-{i}"} for i in range(1, phones + 1)],
                "apps": [{"name": n, "node_id": p, "state": s} for n, p, s in apps], "links": []}

    def open_map(self) -> None:
        """Click once the page stands still: scrolling there draws the cards above, which moves the map."""
        summary = self.page.locator("#topo-card > summary")
        frames_drawn(self.page)
        summary.scroll_into_view_if_needed()
        frames_drawn(self.page)
        summary.click()

    def test_cluster_map_is_loaded_on_open_and_works_by_keyboard(self):
        page = self.page
        asked = []
        page.on("request", lambda r: asked.append(r.url) if "/api/topology" in r.url else None)
        data = self.topology(3, [("web", "phone-1", "running"), ("db", "phone-2", "running"), ("cache", "phone-3", "off"), ("ghost", "", "missing")])
        data["phones"][2]["status"] = "off"
        data["links"] = [{"from": "web", "to": "db", "kind": "link", "ok": True}, {"from": "web", "to": "cache", "kind": "link", "ok": False},
                         {"from": "db", "to": "web", "kind": "link", "ok": True}, {"from": "db", "to": "ghost", "kind": "hosts", "ok": False}]
        self.get_json["/api/topology"] = data
        page.evaluate("refreshLive()")
        self.assertEqual(asked, [])
        page.set_viewport_size({"width": 320, "height": 640})
        self.open_map()
        expect(page.locator(".topo-svg")).to_be_visible()
        self.assertEqual(len(asked), 1)
        self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), 320)
        problems = page.locator("#topo-problems")
        expect(problems).to_contain_text("web needs cache, which is on phone-3, and that phone is off.")
        expect(problems).to_contain_text("db may need ghost, which is not installed.")
        self.assertEqual(page.locator(".topo-svg .wire.bad path").count(), 2)
        self.assertEqual(page.locator(".topo-svg [tabindex='0']").count(), 1)

        page.locator(".topo-svg [tabindex='0']").focus()
        self.assertEqual(page.evaluate("document.activeElement.dataset.key"), "phone:phone-1")
        # every phone and every app can be reached with the arrow keys alone
        self.assertEqual(page.evaluate("""() => {
          const all = Array.from(document.querySelectorAll('.topo-svg [data-key]')), seen = new Set([document.activeElement]);
          for (const at of seen) for (const key of ['ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight']) {
            at.focus();
            at.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }));
            seen.add(document.activeElement);
          }
          return all.filter(n => !seen.has(n)).map(n => n.dataset.key); }"""), [])
        page.keyboard.press("Home")
        page.keyboard.press("ArrowDown")
        page.keyboard.press("Enter")
        chosen = page.locator(".topo-svg [aria-pressed='true']")
        expect(chosen).to_have_attribute("data-app", "web")
        expect(chosen).to_be_focused()
        info = page.locator("#topo-info")
        expect(info.get_by_role("button", name="cache (not reachable)")).to_be_visible()
        info.get_by_role("button", name="db", exact=True).first.click()
        expect(chosen).to_have_attribute("data-app", "db")

        page.get_by_text("As a list").click()
        listed = page.locator("#topo-list")
        expect(listed).to_contain_text("web on phone-1, running. Needs db, cache (not reachable). Needed by db.")
        expect(listed).to_contain_text("Not on any phone")
        page.locator(".topo-hit[data-key='phone:phone-1']").focus()
        page.keyboard.press("Enter")
        expect(page.locator("#phone-modal")).to_be_visible()

    def test_locking_clears_the_cluster_map(self):
        self.get_json["/api/topology"] = self.topology(1, [("private-notes", "phone-1", "running")])
        self.open_map()
        self.page.locator(".topo-app").click()
        self.page.evaluate("clearToken(true)")
        self.assertFalse(self.page.evaluate("document.getElementById('topo-card').open"))
        self.assertEqual(self.page.evaluate("[_topo, _topoPick, document.getElementById('topo-card').textContent.includes('private-notes')]"), [None, "", False])

    def test_cluster_map_stays_readable_with_many_phones_and_bad_data(self):
        apps = [(f"application-{i}", f"phone-{i % 20 + 1}", "running") for i in range(60)]
        data = self.topology(20, apps)
        data["links"] = [{"from": f"application-{i}", "to": f"application-{(i + 7) % 60}", "kind": "link", "ok": True} for i in range(60)]
        data["links"].append({"from": "nobody", "to": "application-1", "kind": "link", "ok": False})
        self.get_json["/api/topology"] = data
        self.open_map()
        for width in (1280, 320):
            self.page.set_viewport_size({"width": width, "height": 800})
            expect(self.page.locator(".topo-svg")).to_have_attribute("width", str(self.page.evaluate("document.getElementById('topo-map').clientWidth")))
            self.assertEqual(self.page.locator(".topo-app").count(), 60)
            # no two phones overlap, and nothing sticks out
            self.assertEqual(self.page.evaluate("""() => {
              const all = Array.from(document.querySelectorAll('.topo-hit .shell'), e => e.getBoundingClientRect());
              const map = document.getElementById('topo-map').getBoundingClientRect();
              return all.filter((a, i) => a.left < map.left - 1 || a.right > map.right + 1
                || all.some((b, j) => j > i && a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom)).length; }"""), 0)
        expect(self.page.locator("#topo-quiet")).to_be_visible()
        self.assertEqual(self.page.locator(".topo-svg .wire path").count(), 0)
        self.page.evaluate("pickTopologyApp('application-7')")
        self.assertEqual(self.page.locator(".topo-svg .wire.on path").count(), 2)

    def test_choosing_an_app_marks_the_map_that_is_there(self):
        apps = [("web-with-a-very-long-name-that-is-cut", "phone-1", "running"), ("db", "phone-2", "running"), ("cache", "phone-2", "running"),
                ("queue", "phone-3", "stopped"), ("ghost", "", "missing"), ("alone", "phone-3", "running")]
        data = self.topology(3, apps)
        data["links"] = [{"from": f, "to": t, "kind": "link", "ok": ok} for f, t, ok in (
            (apps[0][0], "db", True), ("db", "cache", True), ("cache", "queue", False), ("db", "ghost", False), ("alone", apps[0][0], True))]
        self.get_json["/api/topology"] = data
        self.open_map()
        expect(self.page.locator(".topo-svg")).to_be_visible()
        # The same as a map that is drawn from nothing, whatever was chosen before.
        self.assertEqual(self.page.evaluate("""names => {
          const svg = document.querySelector('.topo-svg'), first = document.querySelector('#topo-problems li'), wrong = [];
          for (const name of names) {
            pickTopologyApp(name);
            const shown = document.querySelector('.topo-svg');
            if (shown !== svg || !first.isConnected) wrong.push('drawn again: ' + name);
            // an emptied class list differs only by its order, so compare names, attributes and text
            const say = n => [n.nodeName, n.textContent, ...Array.from(n.attributes || [], a => a.name + '=' + (a.name === 'class' ? a.value.split(' ').sort().join(' ') : a.value)).sort()].join('|');
            const flat = root => [root, ...root.querySelectorAll('*')].map(say);
            const a = flat(shown), b = flat(_topoSvg(_topoWidth));
            if (a.length !== b.length || a.some((x, i) => x !== b[i])) wrong.push(name + ': ' + a.find((x, i) => x !== b[i]));
          }
          return wrong; }""", [apps[0][0], "db", "db", "", "ghost", "cache", "alone", "queue", ""]), [])
        # The button that chose the app keeps the keyboard.
        show = self.page.get_by_role("button", name="Show cache on the map")
        show.focus()
        self.page.keyboard.press("Enter")
        expect(self.page.locator(".topo-svg [aria-pressed='true']")).to_have_attribute("data-app", "cache")
        expect(show).to_be_focused()
        self.page.locator("[data-app='db']").click()
        expect(self.page.locator("[data-app='db']")).to_be_focused()
        self.assertEqual(self.page.locator(".topo-svg [tabindex='0']").count(), 1)
        self.page.keyboard.press("Enter")
        expect(self.page.locator(".topo-svg [aria-pressed='true']")).to_have_count(0)
        expect(self.page.locator("#topo-info")).to_be_hidden()

    def test_app_storage_volumes_card_and_lock_scrubbing(self):
        page = self.page
        asked = []
        page.on("request", lambda r: asked.append(r.url) if "/api/storage/volumes" in r.url else None)
        self.get_json["/api/storage/volumes"] = {
            "supported": True,
            "total_bytes": 642252800,
            "total_mb": 612.5,
            "nodes_checked": ["phone-a"],
            "nodes_skipped": [],
            "warnings": [],
            "volumes": [
                {
                    "app": "vault-<img src=x onerror=alert(1)>",
                    "node_id": "phone-a",
                    "bytes": 314572800,
                    "mb": 300.0,
                    "file_count": 420,
                    "truncated": False,
                    "mount_free_mb": 4096.0,
                    "mount_total_mb": 8192.0,
                    "mount_used_pct": 50.0,
                    "quota_mb": 250.0,
                    "quota_pct": 120.0,
                    "status": "over_quota",
                },
                {
                    "app": "memos-notes",
                    "node_id": "phone-a",
                    "bytes": 235929600,
                    "mb": 225.0,
                    "file_count": 90,
                    "truncated": False,
                    "age_sec": 240,
                    "mount_free_mb": 4096.0,
                    "mount_total_mb": 8192.0,
                    "mount_used_pct": 50.0,
                    "quota_mb": 250.0,
                    "quota_pct": 90.0,
                    "status": "warn",
                },
                {
                    "app": "ntfy-alerts",
                    "node_id": "phone-a",
                    "bytes": 91750400,
                    "mb": 87.5,
                    "file_count": 12,
                    "truncated": False,
                    "mount_free_mb": 4096.0,
                    "mount_total_mb": 8192.0,
                    "mount_used_pct": 50.0,
                    "quota_mb": 250.0,
                    "quota_pct": 35.0,
                    "status": "ok",
                },
            ],
        }
        page.set_viewport_size({"width": 320, "height": 640})
        page.locator("#tab-apps").click()
        card = page.locator("#ops-volumes-card")
        expect(card).to_be_visible()
        vol_list = page.locator("#ops-volumes-list")
        for needle in ("vault-<img src=x onerror=alert(1)>", "300 MB", "420 files", "90 files, counted 4 min ago", "4.00 GB free", "Over quota", "High", "OK"):
            expect(vol_list).to_contain_text(needle)
        self.assertEqual(vol_list.locator("img").count(), 0)
        self.assertGreaterEqual(vol_list.locator(".bar").count(), 3)
        self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), 320)

        page.locator("#ops-volumes-quota").fill("200")
        page.locator("#btn-volumes-refresh").click()
        self.assertTrue(any("quota_mb=200" in u for u in asked), asked)

        page.evaluate("clearToken(true)")
        expect(vol_list).not_to_contain_text("memos-notes")
        expect(vol_list).not_to_contain_text("Over quota")
        expect(page.locator("#ops-volumes-quota")).to_have_value("")

    def test_selftest_sensors_and_bench_card_and_lock_scrubbing(self):
        page = self.page
        self.get_json["/api/sensors"] = {
            "kinds": ["camera", "imu", "oled"],
            "bridge_count": 2,
            "active_count": 1,
            "nodes": [
                {
                    "node_id": "phone-a",
                    "role": "worker",
                    "tier": 1,
                    "online": True,
                    "sensors": {
                        "camera": {
                            "kind": "camera",
                            "configured": True,
                            "enabled": True,
                            "running": True,
                            "state": "running",
                            "target": "rtsp://192.168.1.10:8555",
                        },
                        "imu": {
                            "kind": "imu",
                            "configured": True,
                            "enabled": False,
                            "running": False,
                            "state": "stopped",
                            "target": "http://192.168.1.10:8099",
                        },
                        "oled": {
                            "kind": "oled",
                            "configured": False,
                            "enabled": False,
                            "running": False,
                            "state": "unconfigured",
                            "target": "",
                        },
                    },
                }
            ],
            "bridges": [],
        }
        self.get_json["/api/selftest"] = {
            "running": False, "started_at": None, "finished_at": None,
            "dry_run": True, "node": None, "ok": None,
            "passed": 0, "failed": 0, "skipped": 0, "steps": [], "error": "",
            "dashboard_require_auth": True,
        }
        self.get_json["/api/bench"] = {
            "running": False, "started_at": None, "finished_at": None,
            "mode": "", "node": None, "ok": None, "results": None, "error": "",
            "dashboard_require_auth": True,
        }
        page.locator("#tab-settings").click()
        expect(page.locator("#ops-selftest-card")).to_be_visible()
        sensors = page.locator("#ops-sensors-list")
        for text in ("phone-a", "camera: running", "imu: stopped", "oled: off", "rtsp://192.168.1.10:8555"):
            expect(sensors).to_contain_text(text)

        self.responses["/api/selftest"] = {
            "started": True, "running": True, "started_at": 100, "finished_at": None,
            "dry_run": True, "node": None, "ok": None,
            "passed": 0, "failed": 0, "skipped": 0, "steps": [], "error": "",
            "dashboard_require_auth": True,
        }
        self.get_json["/api/selftest"] = {
            "running": False, "started_at": 100, "finished_at": 102,
            "dry_run": True, "node": None, "ok": False,
            "passed": 1, "failed": 1, "skipped": 1,
            "steps": [
                {"step": "Node answers", "status": "PASS", "node": "phone-a", "detail": "pinned TLS, 2 ms", "fix": ""},
                {"step": "Backups writable", "status": "FAIL", "node": "phone-a", "detail": "disk full", "fix": "Run `pc storage-audit --volumes`"},
                {"step": "Job round trip", "status": "SKIP", "node": "phone-a", "detail": "Dry run", "fix": ""},
            ],
            "error": "",
            "dashboard_require_auth": True,
        }
        page.locator("#btn-selftest-dry").click()
        st_box = page.locator("#ops-selftest-results")
        for text in ("PASS", "FAIL", "SKIP", "disk full", "Copy fix"):
            expect(st_box).to_contain_text(text)
        self.assertEqual([c for c in self.calls if c[0] == "/api/selftest"], [("/api/selftest", {"dry_run": True})])

        self.responses["/api/bench"] = {
            "started": True, "running": True, "started_at": 200, "finished_at": None,
            "mode": "cpu", "node": None, "ok": None, "results": None, "error": "",
            "dashboard_require_auth": True,
        }
        self.get_json["/api/bench"] = {
            "running": False, "started_at": 200, "finished_at": 201,
            "mode": "cpu", "node": None, "ok": True,
            "results": {
                "kind": "cpu",
                "rows": [
                    {"target": "master", "metric": "CPU (SHA-256 + Int)", "value": "42.5 score", "detail": "4250 ops/s", "ok": True}
                ],
            },
            "error": "",
            "dashboard_require_auth": True,
        }
        page.locator("#ops-bench-mode").select_option("cpu")
        page.locator("#btn-bench-run").click()
        bench_box = page.locator("#ops-bench-results")
        expect(bench_box).to_contain_text("42.5 score")
        self.assertEqual([c for c in self.calls if c[0] == "/api/bench"], [("/api/bench", {"mode": "cpu"})])

        page.evaluate("clearToken(true)")
        expect(st_box).not_to_contain_text("disk full")
        expect(sensors).not_to_contain_text("rtsp://192.168.1.10:8555")
        expect(bench_box).not_to_contain_text("42.5 score")
        self.assertEqual(page.evaluate("[_selftestPollTimer, _benchPollTimer]"), [None, None])


if __name__ == "__main__":
    unittest.main()
