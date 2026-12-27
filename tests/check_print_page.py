"""Optional browser checks of the print lab page. Run with PYTHONPATH=. python3 tests/check_print_page.py.

PC_PLAYWRIGHT_BUNDLED=1 uses Playwright's own pinned Chromium instead of a `chromium` on PATH.
"""

from __future__ import annotations

import os
import shutil
import sys
import threading
import unittest
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
from print_page_fake import TOKEN, FakeHub, make_server  # noqa: E402

VIEWS = ("printers", "queue", "history", "cameras", "settings")

# Text whose colour is too close to what lies behind it (WCAG AA), as [ratio, text]
CONTRAST = """() => {
  const rgb = c => (c.match(/[0-9.]+/g) || []).map(Number);
  const lum = c => { const v = c.slice(0, 3).map(x => { x /= 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; });
                     return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]; };
  const bad = [];
  document.querySelectorAll('body *').forEach(n => {
    if (!n.getClientRects().length || n.closest('.shot, .none, [aria-disabled=true], .sr') || n.disabled) return;
    if (![...n.childNodes].some(t => t.nodeType === 3 && t.data.trim())) return;
    let back = n;
    while (back && (rgb(getComputedStyle(back).backgroundColor)[3] === 0)) back = back.parentElement;
    const s = getComputedStyle(n), a = lum(rgb(s.color)), b = lum(rgb(getComputedStyle(back || document.body).backgroundColor));
    const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05), size = parseFloat(s.fontSize);
    if (ratio < (size >= 24 || (size >= 18.6 && Number(s.fontWeight) >= 700) ? 3 : 4.5)) bad.push([ratio.toFixed(2), n.textContent.slice(0, 40)]);
  });
  return bad;
}"""
SMALL_TARGETS = """() => [...document.querySelectorAll('button, select, summary, a.btn, nav a, input:not(.sr)')]
  .filter(n => n.getClientRects().length && !(n.type === 'checkbox' && n.closest('label').offsetHeight >= 44))
  .map(n => [Math.round(n.getBoundingClientRect().width), Math.round(n.getBoundingClientRect().height), n.textContent.slice(0, 30) || n.id])
  .filter(x => x[0] < 44 || x[1] < 44)"""


class PrintPage(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.driver = sync_playwright().start()
        cls.addClassCleanup(cls.driver.stop)
        bundled = bool(os.environ.get("PC_PLAYWRIGHT_BUNDLED"))
        cls.browser = cls.driver.chromium.launch(executable_path=None if bundled else shutil.which("chromium"))
        cls.addClassCleanup(cls.browser.close)

    def open(self, printers: int = 7, *, new: bool = True, token: str = TOKEN, view: str = "printers", width: int = 1280, **more: object) -> None:
        self.hub = FakeHub(printers, new=new)
        prepare = more.pop("prepare", None)
        if prepare:
            prepare(self.hub)
        server = make_server(self.hub)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        context = self.browser.new_context(viewport={"width": width, "height": 800}, **more)
        self.addCleanup(context.close)
        if token:
            context.add_init_script(f"sessionStorage.setItem('pc_hub_token', '{token}')")
        self.page = context.new_page()
        self.page.set_default_timeout(5000)
        self.errors: list[str] = []
        self.page.on("pageerror", lambda exc: self.errors.append(str(exc)))
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "warning" or "Content Security" in m.text else None)
        self.page.goto(f"http://127.0.0.1:{server.server_address[1]}/#{view}")
        expect(self.page.locator("#sum")).not_to_have_text("Asking the printers")

    def tearDown(self) -> None:
        self.assertEqual(self.errors, [])

    def card(self, name: str) -> object:
        return self.page.locator(f".card[aria-label='{name}']")

    def calls(self) -> list[tuple[str, str, object]]:
        return self.hub.calls

    def update(self) -> None:
        """Ask the hub again and wait until its answer is on the page."""
        before = sum(x == "/api/status" for x in self.hub.asked)
        self.page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        while sum(x == "/api/status" for x in self.hub.asked) <= before:
            self.page.wait_for_timeout(20)
        self.page.wait_for_function("performance.getEntriesByName(location.origin + '/api/status').slice(-1)[0].responseEnd > 0")
        self.page.wait_for_timeout(100)

    def test_every_view_fits_a_narrow_phone_and_can_be_read_and_pressed(self) -> None:
        for scheme in ("dark", "light"):
            for new in (True, False):
                self.open(new=new, width=320, color_scheme=scheme, reduced_motion="reduce")
                for view in VIEWS:
                    with self.subTest(scheme=scheme, new=new, view=view):
                        self.page.evaluate(f"location.hash = '{view}'")
                        expect(self.page.locator(f"#v-{view}")).to_be_visible()
                        self.page.evaluate("document.querySelectorAll('details').forEach(d => { d.open = true; })")
                        if view == "settings":
                            self.page.locator("#s-list button").first.click()
                        self.page.wait_for_timeout(150)
                        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 320)
                        self.assertEqual(self.page.evaluate(CONTRAST), [])
                        self.assertEqual(self.page.evaluate(SMALL_TARGETS), [])

    def test_bed_is_clear_names_the_job_that_starts_and_tells_the_hub(self) -> None:
        self.open()
        key = self.card("Prusa CORE One").locator(".bigkey")
        expect(key).to_contain_text("Bed is clear")
        expect(key).to_contain_text("Then starts: hinge_set_v3")
        key.click()
        expect(self.page.locator("#toast")).to_contain_text("hinge_set_v3")
        self.assertEqual(self.calls(), [("POST", "/api/printers/prusa-core-one/bed-clear", {"print_id": "print-1", "job_id": "job-a"})])

    def test_a_page_left_open_since_an_older_print_starts_nothing(self) -> None:
        self.open()
        self.hub.printers[1]["last_print_id"] = "print-later"
        self.card("Prusa CORE One").locator(".bigkey").click()
        expect(self.page.locator("#toast")).to_contain_text("please look at the bed again")
        self.assertFalse(self.hub.printers[1]["bed_clear"])

    def test_where_nobody_confirmed_the_bed_the_page_asks_before_it_starts(self) -> None:
        """Without auto_next the hub says bed_clear, but nobody has looked."""
        self.open(prepare=lambda hub: hub.printers[1].update(auto_next=False, bed_clear=True))
        key = self.card("Prusa CORE One").locator(".bigkey")
        expect(key).to_contain_text("Start hinge_set_v3")
        key.click()
        expect(self.card("Prusa CORE One").get_by_role("button", name="Not yet")).to_be_focused()
        self.assertEqual(self.calls(), [])
        self.card("Prusa CORE One").get_by_role("button", name="Yes, start").click()
        expect(self.page.locator("#toast")).to_contain_text("hinge_set_v3 starts on Prusa CORE One")
        self.assertEqual([c[1] for c in self.calls()], ["/api/queue/job-a/start"])

    def test_a_file_for_another_printer_starts_only_after_a_question(self) -> None:
        self.open(prepare=lambda hub: hub.queue[1].update(made_for="Snapmaker U1"))
        card = self.card("Prusa CORE One")
        card.locator(".bigkey").click()
        expect(card).to_contain_text("hinge_set_v3 was sliced for another printer: Snapmaker U1")
        card.get_by_role("button", name="Do not start").click()
        self.assertEqual(self.calls(), [])
        card.locator(".bigkey").click()
        card.get_by_role("button", name="Yes, the bed is clear, start").click()
        expect(self.page.locator("#toast")).to_contain_text("hinge_set_v3")
        self.assertEqual([c[1] for c in self.calls()], ["/api/printers/prusa-core-one/bed-clear"])

    def test_the_hub_says_why_nothing_started(self) -> None:
        self.open()
        self.page.route("**/bed-clear", lambda route: route.fulfill(json={"ok": True, "started": False, "reason": "the printer does not answer"}))
        self.card("Prusa CORE One").locator(".bigkey").click()
        expect(self.page.locator("#toast")).to_contain_text("Nothing starts on Prusa CORE One: the printer does not answer")

    def test_a_double_click_never_stops_a_printer_but_two_presses_do(self) -> None:
        self.open()
        stop = self.card("Snapmaker U1").get_by_role("button", name="Emergency stop")
        stop.dblclick()
        sure = self.card("Snapmaker U1").get_by_role("button", name="Press again to stop now")
        expect(sure).to_be_visible()
        self.assertEqual(self.calls(), [])
        self.update()  # an answer of the hub in between does not take the question away
        self.page.wait_for_timeout(300)  # presses in the first 0.3 s do not count
        sure.click()
        expect(self.card("Snapmaker U1").locator(".state")).to_have_text("Stopped by a fault")
        self.assertEqual(self.calls(), [("POST", "/api/printers/snapmaker-u1/command", {"action": "estop"})])

    def test_cancel_asks_first_and_offers_to_keep_printing(self) -> None:
        self.open()
        card = self.card("Snapmaker U1")
        card.get_by_role("button", name="Cancel", exact=True).press("Enter")
        expect(card.get_by_role("button", name="Keep printing")).to_be_focused()
        self.page.keyboard.press("Escape")
        expect(card.get_by_role("button", name="Cancel", exact=True)).to_be_focused()
        self.assertEqual(self.calls(), [])
        card.get_by_role("button", name="Cancel", exact=True).click()
        self.update()
        card.get_by_role("button", name="Cancel the print").click()
        expect(card.locator(".state")).to_have_text("Ready")
        self.assertEqual(self.calls(), [("POST", "/api/printers/snapmaker-u1/command", {"action": "cancel"})])

    def test_an_update_leaves_everything_alone_that_did_not_change(self) -> None:
        self.open()
        card = self.card("Snapmaker U1")
        card.locator("summary").click()
        auto = card.get_by_text("Start the next job by itself")
        expect(auto).to_be_visible()
        card.get_by_role("button", name="Edit").focus()
        self.page.evaluate("window.scrollTo(0, 120)")
        # The page marks the cards that came into view a moment after the scroll; an observer made now is told after the page's.
        self.page.evaluate("""() => new Promise(done => requestAnimationFrame(() => {
            new IntersectionObserver((_, me) => { me.disconnect(); done(); }).observe(document.getElementById('fleet')); }))""")
        self.page.evaluate("""() => { window.changes = []; new MutationObserver(l => l.forEach(m => window.changes.push(m.type + ' ' + (m.target.className || m.target.nodeName))))
            .observe(document.getElementById('fleet'), {childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ['class', 'hidden', 'aria-label', 'data-state']}); }""")
        self.update()
        self.assertEqual(self.page.evaluate("window.changes"), [])
        self.hub.tick()
        self.hub.printers[0]["telemetry"]["progress_pct"] = 70.0
        self.update()
        expect(card.locator(".pct")).to_have_text("70%")
        self.assertLess(self.page.evaluate("window.changes.length"), 40)
        expect(card.get_by_role("button", name="Edit")).to_be_focused()
        self.assertEqual(self.page.evaluate("window.scrollY"), 120)
        expect(auto).to_be_visible()

    def test_a_form_that_is_being_filled_in_survives_updates(self) -> None:
        self.open(view="settings")
        self.page.locator("#p-new").click()
        self.page.locator("#p-preset").select_option("prusa-mk4s")
        self.page.locator("#p-host").fill("192.168.1.77")
        self.hub.tick()
        self.hub.printers.pop()
        self.update()
        expect(self.page.locator("#p-host")).to_be_focused()
        expect(self.page.locator("#p-host")).to_have_value("192.168.1.77")
        self.page.locator("#p-form .main").click()
        expect(self.page.locator("#p-form")).to_be_hidden()
        method, path, body = self.calls()[-1]
        self.assertEqual((method, path), ("POST", "/api/printers"))
        self.assertEqual({k: body[k] for k in ("id", "preset_id", "driver", "host", "port", "auto_pause", "auto_next")},
                         {"id": "prusa-mk4s", "preset_id": "prusa-mk4s", "driver": "prusalink", "host": "192.168.1.77", "port": 80, "auto_pause": False, "auto_next": False})
        self.assertNotIn("api_key", body)

    def test_editing_keeps_saved_secrets(self) -> None:
        self.open(prepare=lambda hub: hub.printers[0].update(camera_url="http://***REDACTED***@192.168.1.50/snap"))
        self.card("Snapmaker U1").locator("summary").click()
        self.card("Snapmaker U1").get_by_role("button", name="Edit").click()
        expect(self.page.locator("#p-name")).to_have_value("Snapmaker U1")
        self.page.locator("#p-form .main").click()
        expect(self.page.locator("#p-form")).to_be_hidden()
        body = self.calls()[-1][2]
        self.assertEqual(body["id"], "snapmaker-u1")
        self.assertFalse({"api_key", "access_code", "camera_url"} & set(body))
        self.assertNotIn("REDACTED", str(body))

    def test_without_a_token_the_page_only_looks_and_never_repeats_a_refused_command(self) -> None:
        self.open(token="")
        expect(self.page.locator("#lock")).to_be_visible()
        self.card("Snapmaker U1").get_by_role("button", name="Pause").click()
        expect(self.page.locator("#lock-token")).to_be_focused()
        expect(self.page.locator("#lock-say")).to_contain_text("Nothing was changed")
        self.page.locator("#lock-token").fill(TOKEN)
        self.page.keyboard.press("Enter")
        expect(self.page.locator("#lock")).to_be_hidden()
        self.assertEqual(self.page.evaluate("sessionStorage.getItem('pc_hub_token')"), TOKEN)
        self.assertEqual(len(self.calls()), 1)
        self.card("Snapmaker U1").get_by_role("button", name="Pause").click()
        expect(self.card("Snapmaker U1").locator(".state")).to_have_text("Paused")

    def test_jobs_are_moved_with_keys_and_by_dragging(self) -> None:
        self.open(view="queue")
        rows = self.page.locator("#q-wait .name")
        expect(rows).to_have_text(["hinge_set_v3", "desk_hook_x6", "lamp_shade_vase_mode"])
        down = self.page.get_by_role("button", name="Move hinge_set_v3 down")
        down.press("Enter")
        expect(rows).to_have_text(["desk_hook_x6", "hinge_set_v3", "lamp_shade_vase_mode"])
        expect(down).to_be_focused()
        expect(self.page.locator("#aloud")).to_have_text("hinge_set_v3 is now number 2 of 3")
        grip = self.page.locator("#q-wait .grip")
        start, end = grip.nth(2).bounding_box(), grip.nth(0).bounding_box()
        self.page.mouse.move(start["x"] + 20, start["y"] + 20)
        self.page.mouse.down()
        self.page.mouse.move(end["x"] + 20, end["y"] + 5, steps=6)
        self.update()  # does not pull the job out of the hand
        self.page.mouse.up()
        expect(rows).to_have_text(["lamp_shade_vase_mode", "desk_hook_x6", "hinge_set_v3"])
        self.update()
        expect(rows).to_have_text(["lamp_shade_vase_mode", "desk_hook_x6", "hinge_set_v3"])
        self.assertEqual([j["id"] for j in self.hub.queue if j["status"] == "queued"], ["job-c", "job-b", "job-a"])

    def test_a_job_for_any_printer_asks_which_bed_is_clear(self) -> None:
        self.open(view="queue", prepare=lambda hub: hub.printers[1].update(material="PLA"))
        self.page.get_by_role("button", name="Start desk_hook_x6").click()
        row = self.page.locator("#q-wait .job", has_text="desk_hook_x6")
        expect(row).to_contain_text("Which bed is clear?")
        expect(row.get_by_role("button", name="Not now")).to_be_focused()
        self.update()
        self.assertEqual(row.locator("button.main").all_text_contents(), ["Prusa CORE One", "Sovol SV08"])
        self.assertEqual(self.calls(), [])
        row.get_by_role("button", name="Sovol SV08").click()
        expect(self.page.locator("#q-now")).to_contain_text("desk_hook_x6")
        self.assertEqual(self.calls(), [("POST", "/api/queue/job-b/start", {"printer_id": "sovol-sv08"})])

    def test_a_file_that_was_sent_but_not_started_says_why(self) -> None:
        self.open(view="queue")
        self.page.route("**/upload?*", lambda route: route.fulfill(status=201, json={
            "ok": True, "filename": "part.gcode", "print_started": False, "driver_result": {"detail": "The file was sent, but not started: the printer is printing"}}))
        self.page.locator("#up-file").set_input_files({"name": "part.gcode", "mimeType": "text/plain", "buffer": b"G28"})
        self.page.locator("#up-mode").select_option("print=1")
        self.page.locator("#up-clear").check()
        self.page.locator("#up-go").click()
        expect(self.page.locator("#toast")).to_contain_text("not started: the printer is printing")

    def test_files_are_sent_with_progress(self) -> None:
        self.open(view="queue")
        big = {"name": "part.gcode", "mimeType": "text/plain", "buffer": b"G1 X1\n" * 200_000}
        self.page.evaluate("""() => { window.seen = []; new MutationObserver(() => window.seen.push(document.getElementById('up-bar').getAttribute('aria-valuenow')))
            .observe(document.getElementById('up-bar'), {attributes: true}); }""")
        self.page.locator("#up-file").set_input_files([big, {**big, "name": "photo.jpg"}])
        expect(self.page.locator("#toast")).to_contain_text("photo.jpg is not a sliced file")
        self.page.locator("#up-printer").select_option("any")
        self.page.locator("#up-mat").select_option("PETG")
        self.page.locator("#up-go").click()
        expect(self.page.locator("#q-wait .job")).to_have_count(4)
        self.assertEqual(self.calls()[0][1], "/api/printers/any/upload?queue=1&material=PETG")
        self.assertGreater(self.calls()[0][2], 1_200_000)
        self.assertIn("100", self.page.evaluate("window.seen"))

    def test_starting_right_after_sending_needs_a_clear_bed(self) -> None:
        self.open(view="queue")
        self.page.locator("#up-file").set_input_files({"name": "part.gcode", "mimeType": "text/plain", "buffer": b"G28"})
        self.page.locator("#up-mode").select_option("print=1")
        self.page.locator("#up-go").click()
        expect(self.page.locator("#up-clear")).to_be_focused()
        self.assertEqual(self.calls(), [])
        self.page.locator("#up-clear").check()
        self.page.locator("#up-go").click()
        expect(self.page.locator("#up-prog")).to_be_hidden()
        self.assertEqual(self.calls()[0][1], "/api/printers/snapmaker-u1/upload?print=1&bed_clear=1")

    def test_an_older_hub_shows_no_keys_it_does_not_understand(self) -> None:
        self.open(new=False)
        key = self.card("Prusa CORE One").locator(".bigkey")
        expect(key).to_contain_text("Start hinge_set_v3")
        key.click()
        self.assertEqual(self.calls(), [])
        self.card("Prusa CORE One").get_by_role("button", name="Yes, start").click()
        expect(self.page.locator("#toast")).to_contain_text("hinge_set_v3 starts")
        expect(self.card("Snapmaker U1").locator(".when")).to_contain_text("about 1")
        self.page.evaluate("location.hash = 'queue'")
        expect(self.page.locator("#q-wait .job")).not_to_have_count(0)
        self.assertEqual(self.page.get_by_role("button", name="Print again").count() + self.page.locator("#q-wait").get_by_text("Down").locator("visible=true").count(), 0)
        self.page.evaluate("location.hash = 'history'")
        expect(self.page.locator("#h-say")).to_contain_text("does not keep a history yet")

    def test_history_shows_totals_costs_and_more_on_request(self) -> None:
        self.open(view="history")
        expect(self.page.locator("#h-list li")).to_have_count(50)
        expect(self.page.locator("#h-sum")).to_contain_text("290.88 €")
        self.page.locator("#h-more").click()
        expect(self.page.locator("#h-list li")).to_have_count(64)
        expect(self.page.locator("#h-more")).to_be_hidden()
        self.page.locator("#h-who").select_option("prusa-mini")
        expect(self.page.locator("#h-list li")).to_have_count(9)

    def test_names_are_only_ever_text(self) -> None:
        nasty = "<img src=x onerror=alert(1)>"

        def prepare(hub: FakeHub) -> None:
            hub.printers[0]["name"] = nasty
            hub.queue[1]["filename"] = nasty + ".gcode"
            hub.alerts[0]["message"] = nasty

        self.open(prepare=prepare)
        for view in VIEWS:
            self.page.evaluate(f"location.hash = '{view}'")
            expect(self.page.locator(f"#v-{view}")).to_be_visible()
            self.assertEqual(self.page.locator("img[onerror]").count(), 0)
        self.page.evaluate("location.hash = 'printers'")
        expect(self.page.locator(".card h3").first).to_have_text(nasty)

    def test_pictures_come_only_from_cameras_in_sight(self) -> None:
        self.open(28, view="cameras", width=375)
        expect(self.page.locator(".shot img:not(.noimg)").first).to_be_visible()
        asked = {x.split("/")[3] for x in self.hub.asked if "/snapshot" in x}
        self.assertLess(len(asked), 8)
        self.page.evaluate("location.hash = 'printers'")
        expect(self.page.locator("#v-printers")).to_be_visible()
        self.page.wait_for_timeout(200)
        count = sum("/snapshot" in x for x in self.hub.asked)
        self.update()
        self.assertEqual(sum("/snapshot" in x for x in self.hub.asked), count)

    def test_an_emergency_stop_does_not_wait_for_cameras_that_hang(self) -> None:
        """A browser opens only 6 connections to one hub."""
        self.open(16, view="cameras", prepare=lambda hub: hub.hang_pictures.set())
        self.addCleanup(self.hub.hang_pictures.clear)
        self.page.wait_for_timeout(1500)
        self.assertGreater(sum("/snapshot" in x for x in self.hub.asked), 1)
        self.page.evaluate("location.hash = 'printers'")
        stop = self.card("Snapmaker U1").get_by_role("button", name="Emergency stop")
        stop.click()
        self.page.wait_for_timeout(400)
        self.card("Snapmaker U1").get_by_role("button", name="Press again").click()
        expect(self.page.locator("#toast")).to_contain_text("emergency stop sent", timeout=4000)
        self.assertEqual([c[1] for c in self.calls()], ["/api/printers/snapmaker-u1/command"])

    def test_every_camera_gets_its_turn(self) -> None:
        self.open(view="cameras")
        with_camera = self.page.locator("#cams .shot").count()
        for _ in range(100):
            if len({x.split("/")[3] for x in self.hub.asked if "/snapshot" in x}) == with_camera:
                break
            self.page.wait_for_timeout(50)
        self.assertEqual(len({x.split("/")[3] for x in self.hub.asked if "/snapshot" in x}), with_camera)

    def test_a_hidden_page_asks_for_nothing(self) -> None:
        self.open(view="cameras")
        self.page.evaluate("""() => { Object.defineProperty(document, 'hidden', {get: () => window.away, configurable: true});
            window.away = true; document.dispatchEvent(new Event('visibilitychange')); }""")
        self.page.wait_for_timeout(300)
        count = len(self.hub.asked)
        self.page.wait_for_timeout(6000)  # longer than the time between two updates
        self.assertEqual(len(self.hub.asked), count)
        self.page.evaluate("window.away = false")
        self.update()

    def test_a_camera_fills_the_screen_and_gives_the_keyboard_back(self) -> None:
        self.open(view="cameras")
        first = self.page.locator(".shot").first
        first.press("Enter")
        expect(self.page.locator("#full-name")).to_have_text("Snapmaker U1")
        expect(self.page.locator("#full-close")).to_be_focused()
        self.page.keyboard.press("ArrowRight")
        expect(self.page.locator("#full-name")).to_have_text("Prusa CORE One")
        self.page.locator("#full-close").click()
        expect(self.page.locator("#full")).to_be_hidden()
        expect(first).to_be_focused()

    def test_a_silent_hub_is_shown_as_such(self) -> None:
        self.open()
        self.hub.fail_with = 500
        self.update()
        expect(self.page.locator("#live")).to_contain_text("No answer since")
        self.errors.clear()
        self.hub.fail_with = 0
        self.update()
        expect(self.page.locator("#live")).to_have_text("Live")

    def test_the_first_printer_is_added_from_the_empty_page(self) -> None:
        self.open(0)
        self.page.locator("#empty-add").click()
        expect(self.page.locator("#p-form")).to_be_visible()
        expect(self.page.locator("#p-preset")).to_be_focused()


if __name__ == "__main__":
    unittest.main()
