"""The print lab page, as far as it can be checked without a browser (tests/check_print_page.py needs one)."""

from __future__ import annotations

import gzip
import re
import shutil
import subprocess
import unittest

from print_page_fake import FakeHub, load_hub, make_server


class PrintPageSource(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.page = load_hub()._WEB_UI_HTML
        cls.style = cls.page.split("<style>")[1].split("</style>")[0]
        cls.script = cls.page.split("<script>")[1].split("</script>")[0]
        cls.body = cls.page.split("</style>")[1].split("<script>")[0]

    def test_nothing_comes_from_outside_and_names_stay_text(self) -> None:
        for word in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "url(", "@import", "<link", "src=\"http"):
            self.assertNotIn(word, self.page)
        self.assertNotRegex(self.body, r"\son[a-z]+=")
        addresses = {a for a in re.findall(r"https?://[^\s\"'<]+", self.page) if not re.match(r"http://(192\.168\.|10\.)", a)}
        self.assertEqual(addresses, {"http://www.w3.org/2000/svg"})  # a name, never asked for

    def test_every_element_the_script_asks_for_exists(self) -> None:
        ids = re.findall(r'\sid="([^"]+)"', self.body)
        self.assertEqual(len(ids), len(set(ids)))
        asked = set(re.findall(r'\$\("([^"]+)"\)', self.script)) - {"c-", "p-", "v-"}
        self.assertEqual(asked - set(ids), set())
        self.assertGreater(len(asked), 60)

    def test_every_field_has_a_name_for_screen_readers(self) -> None:
        fields = re.findall(r"<(?:input|select)\b[^>]*>", self.body)
        self.assertGreater(len(fields), 25)
        for field in fields:
            if " hidden" in field or "aria-label=" in field:
                continue
            name = re.search(r'id="([^"]+)"', field)
            assert name is not None, field
            before = self.body[: self.body.index(field)]
            inside = before.rfind("<label") > before.rfind("</label>")
            self.assertTrue(inside or f'for="{name.group(1)}"' in self.body, field)

    def test_old_phone_browsers_understand_it(self) -> None:
        """Chrome 80: no space between flex items, and none of the newer words."""
        for rule in re.findall(r"\{([^{}]*)\}", self.style):
            if re.search(r"display:\s*(inline-)?flex", rule):
                self.assertNotRegex(rule, r"(^|;)\s*(row-|column-)?gap:", rule)
        for word in ("aspect-ratio", "inset:", ":is(", ":where(", ":has(", "color-mix", "dvh", "@layer", "@container", "oklch"):
            self.assertNotIn(word, self.style)
        for word in ("replaceChildren", "replaceAll", ".at(", "??=", "||=", "&&=", "structuredClone", "Object.hasOwn", "<dialog"):
            self.assertNotIn(word, self.page)

    def test_it_stays_small(self) -> None:
        self.assertLess(len(gzip.compress(self.page.encode("utf-8"), 6)), 36_000)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_the_script_can_be_read(self) -> None:
        run = subprocess.run([shutil.which("node") or "node", "--check", "-"], input=self.script, capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_the_pretend_hub_starts(self) -> None:
        server = make_server(FakeHub(2))
        server.server_close()


if __name__ == "__main__":
    unittest.main()
