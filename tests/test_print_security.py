"""Printers, cameras, files and web pages that mean harm or are broken, against the PrintFarm Hub.

Everything runs on loopback; the simulated printers are those of test_print_drivers.py and test_print_jobs.py.
"""

from __future__ import annotations

import socket
import threading
import time
import unittest
from typing import Any

from tests import test_print_drivers as drivers

hub_mod = drivers.hub_mod
JPEG = b"\xff\xd8\xff\xe0" + b"x" * 200 + b"\xff\xd9"


class Trickler:
    """Sends the start of an answer and then one byte now and then, until the other side has had enough."""

    def __init__(self, start: bytes) -> None:
        self.start = start
        self.gone = threading.Event()
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = int(self._listener.getsockname()[1])
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        try:
            while True:
                conn, _addr = self._listener.accept()
                threading.Thread(target=self._trickle, args=(conn,), daemon=True).start()
        except OSError:
            pass

    def _trickle(self, conn: socket.socket) -> None:
        with conn:
            try:
                conn.recv(65536)
                conn.sendall(self.start)
                while True:
                    time.sleep(0.02)
                    conn.sendall(b"x")
            except OSError:
                self.gone.set()

    def close(self) -> None:
        self._listener.close()


class TestSlowDevices(unittest.TestCase):
    def test_an_answer_that_never_ends_is_given_up(self) -> None:
        hub = hub_mod.PrintFarmHub(allow_loopback_urls=True)
        for start in (b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n", b"HTTP/1.1 200 OK\r\nX-Long: "):
            device = Trickler(start)
            self.addCleanup(device.close)
            url = f"http://127.0.0.1:{device.port}/"
            for ask in (
                lambda: hub._http_call(url, timeout=0.3),
                lambda: hub._http_call(url, timeout=0.3, keep="p1"),
                lambda: hub._http_fetch_bytes(url, timeout=0.3),
            ):
                device.gone.clear()
                results: list[Any] = []

                def run() -> None:
                    try:
                        results.append(ask())
                    except (OSError, ValueError) as exc:
                        results.append(exc)

                thread = threading.Thread(target=run, daemon=True)
                thread.start()
                thread.join(8.0)
                self.assertTrue(results, f"still waiting after {start!r}")
                if isinstance(results[0], tuple):
                    self.assertFalse(results[0][0], results)
                self.assertTrue(device.gone.wait(8.0), "the connection stayed open")


if __name__ == "__main__":
    unittest.main()
