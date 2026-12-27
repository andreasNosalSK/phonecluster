"""For tests of what follows a detection, not of the detection itself (that is tests/test_print_ai.py)."""

from __future__ import annotations

from typing import Any, Callable


def failure_is(bad: bytes) -> Callable[..., dict[str, Any]]:
    """In place of `PictureWatch.look`: exactly this picture shows a failure."""

    def look(_printer_id: str, data: bytes, **_options: Any) -> dict[str, Any]:
        failed = data == bad
        return {
            "score": 0.9 if failed else 0.0, "is_failure": failed, "label": "looks_different" if failed else "ok",
            "reason": "9% of the picture changed" if failed else "", "confidence": 0.0,
            "backend": "stdlib-picture-watch", "latency_ms": 0.1,
        }

    return look
