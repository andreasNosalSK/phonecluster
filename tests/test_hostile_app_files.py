"""Compose files and model addresses from the internet that want to stall the Master, or more than they should get."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from phonecluster.app_split import parse_env_text, split_compose
from phonecluster.compose_import import ComposeError, convert_compose_service, parse_compose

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


if __name__ == "__main__":
    unittest.main()
