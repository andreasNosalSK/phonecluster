"""Checking print pictures: what the programs see in them, when they look and what they tell a person."""

from __future__ import annotations

import importlib.util
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable

REPO = Path(__file__).resolve().parent.parent


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"print_ai_{name}", REPO / "scripts" / "apps" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


hub_mod = _load("printfarm_hub")


def _wait_for(what: Callable[[], Any], seconds: float = 10.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if what():
            return True
        time.sleep(0.005)
    return bool(what())


def _hub(*names: str, **options: Any) -> Any:
    hub = hub_mod.PrintFarmHub(allow_loopback_urls=True, **options)
    for name in names or ("a",):
        hub.upsert_printer({
            "id": name, "driver": "moonraker", "host": "127.0.0.1", "port": 9, "camera_url": f"http://127.0.0.1:9/{name}",
        })
    return hub


class _Turns(dict):
    """Counts who asked for a picture so far."""

    asked = 0

    def setdefault(self, *args: Any) -> Any:
        self.asked += 1  # the hub holds its lock here
        return super().setdefault(*args)


class TestSnapshots(unittest.TestCase):
    def _ask_at_once(self, answer: Callable[[], Any], askers: int = 4) -> tuple[Any, list[Any], list[int]]:
        """The camera answers only after everybody asked."""
        fetches: list[int] = []
        got: list[Any] = []

        def camera(*_args: Any) -> tuple[int, bytes, str]:
            fetches.append(1)
            _wait_for(lambda: hub._snapshot_turns.asked >= askers)
            return answer()

        def ask() -> None:
            try:
                got.append(hub.fetch_printer_snapshot("a")[0])
            except OSError as exc:
                got.append(str(exc))

        hub = _hub(http_bytes_fn=camera)
        hub._snapshot_turns = _Turns()
        threads = [threading.Thread(target=ask, daemon=True) for _ in range(askers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        return hub, got, fetches

    def test_the_page_and_the_check_share_one_fetch(self) -> None:
        _hub_, got, fetches = self._ask_at_once(lambda: (200, b"\xff\xd8picture", "image/jpeg"))
        self.assertEqual((got, len(fetches)), ([b"\xff\xd8picture"] * 4, 1))

    def test_a_dead_camera_is_waited_for_once(self) -> None:
        def answer() -> Any:
            raise OSError("timed out")

        hub, got, fetches = self._ask_at_once(answer)
        self.assertEqual((got, len(fetches)), (["timed out"] * 4, 1))
        with self.assertRaisesRegex(OSError, "timed out"):
            hub.fetch_printer_snapshot("a")
        self.assertEqual(len(fetches), 2, "asked later: the camera gets another try")


if __name__ == "__main__":
    unittest.main()
