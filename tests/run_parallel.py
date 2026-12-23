#!/usr/bin/env python3
"""Run the unit tests with one process per test file, several at a time.

    python3 tests/run_parallel.py            up to four processes at once
    python3 tests/run_parallel.py -j 2       at most two at once
    python3 tests/run_parallel.py test_qr.py test_usb*.py   only these files

Runs the same tests as `python3 -W error -m unittest discover -s tests`. Every file gets its own HOME, so
files cannot trip over each other's settings. A file that fails has its whole output printed.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import NamedTuple

TESTS = Path(__file__).resolve().parent
FILE_TIMEOUT_SEC = 900.0  # a hung test must show its output, not run into the CI job's own limit


class Result(NamedTuple):
    ok: bool
    tests: int
    skipped: int
    seconds: float
    output: str


def run_file(path: Path) -> Result:
    argv = [sys.executable, "-W", "error", "-m", "unittest", "discover", "-s", str(path.parent), "-p", path.name, "-v"]
    started = time.monotonic()
    home = tempfile.mkdtemp(prefix="pc-test-home-")
    # A file, not a pipe: a helper process a test leaves behind would keep a pipe open.
    with tempfile.TemporaryFile() as out:
        try:
            code = subprocess.run(argv, cwd=path.parent.parent, env={**os.environ, "HOME": home}, stdin=subprocess.DEVNULL,
                                  stdout=out, stderr=subprocess.STDOUT, timeout=FILE_TIMEOUT_SEC).returncode
            note = ""
        except subprocess.TimeoutExpired:
            code, note = 124, f"\nstopped after {FILE_TIMEOUT_SEC:g}s\n"
        out.seek(0)
        output = out.read().decode("utf-8", "replace") + note
    shutil.rmtree(home, ignore_errors=True)
    ran = re.findall(r"^Ran (\d+) tests? in ", output, re.M)
    skipped = re.findall(r"^OK \(.*?skipped=(\d+)", output, re.M)
    tests = int(ran[-1]) if ran else 0
    # No tests at all means the file was not really checked (Python before 3.12 calls that a success).
    return Result(code == 0 and tests > 0, tests, int(skipped[-1]) if skipped else 0, time.monotonic() - started, output)


def pick_files(patterns: list[str]) -> list[Path]:
    """Matching test files, biggest first: a long one started last would keep the others waiting."""
    files: set[Path] = set()
    for pattern in patterns or ["test*.py"]:
        found = [p for p in TESTS.glob(Path(pattern).name) if p.is_file()]
        if not found:
            raise SystemExit(f"no test file matches {pattern!r}")
        files.update(found)
    return sorted(files, key=lambda p: (-p.stat().st_size, p.name))


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Run the unit tests with one process per test file.")
    parser.add_argument("-j", "--jobs", type=int, default=min(4, os.cpu_count() or 1),
                        help="processes at once (default: one per CPU, at most 4)")
    parser.add_argument("files", nargs="*", help="test files or patterns (default: all)")
    args = parser.parse_args(argv)
    files = pick_files(args.files)
    started = time.monotonic()
    results: dict[str, Result] = {}
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        running = {pool.submit(run_file, path): path.name for path in files}
        for future in as_completed(running):
            name, res = running[future], future.result()
            results[name] = res
            note = f", {res.skipped} skipped" if res.skipped else ""
            print(f"{'ok  ' if res.ok else 'FAIL'} {name}: {res.tests} tests in {res.seconds:.1f}s{note}", flush=True)
            if not res.ok:
                print(res.output, flush=True)
    failed = sorted(name for name, res in results.items() if not res.ok)
    print(f"\nRan {sum(r.tests for r in results.values())} tests from {len(results)} files in {time.monotonic() - started:.1f}s"
          f" ({sum(r.skipped for r in results.values())} skipped)")
    print(f"FAILED: {', '.join(failed)}" if failed else "OK")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
