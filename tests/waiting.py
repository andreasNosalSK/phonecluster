"""Waiting in tests: for a condition, never for a fixed time.

A busy computer can hold up any thread or process for seconds, so a test must not guess how long
something takes. The limit only ends a test that would hang; a normal run never gets near it.
"""

from __future__ import annotations

import time
from typing import Any, Callable


def wait_until(check: Callable[[], Any], what: str = "the expected state", timeout: float = 60.0) -> Any:
    """The first true result of `check`, which is asked again and again."""
    end = time.monotonic() + timeout
    while True:
        found = check()
        if found:
            return found
        if time.monotonic() > end:
            raise AssertionError(f"waited {timeout:g} s for {what}")
        time.sleep(0.01)
