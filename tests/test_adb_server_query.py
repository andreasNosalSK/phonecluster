"""The USB hub watchdog asks the running adb server instead of starting `adb` every few seconds."""

from __future__ import annotations

import socket
import threading
import unittest
from unittest import mock

from phonecluster import usbhub

SERIAL = "R58M123ABC"


class FakeAdbServer:
    """Answers like `adb server`: 4 hex digits of length + request, then OKAY + length + text."""

    def __init__(self, answers: dict[str, str], cut: bool = False) -> None:
        self.answers, self.cut = answers, cut
        self.asked: list[str] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn, conn.makefile("rb") as fh:
                while True:
                    head = fh.read(4)
                    if not head:
                        break
                    request = fh.read(int(head, 16)).decode()
                    self.asked.append(request)
                    if request == f"host:transport:{SERIAL}":
                        conn.sendall(b"OKAY")
                    elif request in self.answers:
                        body = self.answers[request].encode()
                        conn.sendall(b"OKAY" + b"%04x" % (len(body) + (5 if self.cut else 0)) + body)
                        break
                    else:
                        conn.sendall(b"FAIL0007unknown")
                        break

    def __enter__(self) -> "FakeAdbServer":
        real = socket.create_connection
        port = self.sock.getsockname()[1]
        self.patch = mock.patch.object(usbhub.socket, "create_connection", lambda _addr, timeout: real(("127.0.0.1", port), timeout=timeout))
        self.patch.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.patch.stop()
        self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()
        self.thread.join(timeout=20.0)


class AdbServerQueryTests(unittest.TestCase):
    ANSWERS = {
        "host:devices-l": f"{SERIAL}   device usb:1-1 product:a model:Pixel_3 device:b transport_id:4\n",
        "host:list-forward": f"{SERIAL} tcp:18765 tcp:8765\n",
        "reverse:list-forward": "UsbFfs tcp:8888 tcp:8888\n",
    }
    PLAN = {
        "forward_rules": [{"serial": SERIAL, "local_port": 18765, "remote_port": 8765}],
        "reverse_rules": [{"serial": SERIAL, "remote_port": 8888, "local_port": 8888}],
    }

    def test_steady_state_starts_no_adb(self) -> None:
        with FakeAdbServer(self.ANSWERS) as server, mock.patch.object(usbhub.shutil, "which", return_value="/usr/bin/adb"), \
                mock.patch.object(usbhub.subprocess, "run") as run, mock.patch.object(usbhub.subprocess, "check_output") as out:
            devices = usbhub.list_adb_devices(ask_server=True)
            res = usbhub.apply_adb_usb_hub(self.PLAN, ask_server=True)
        run.assert_not_called()
        out.assert_not_called()
        self.assertEqual([(d["serial"], d["state"], d["model"]) for d in devices], [(SERIAL, "device", "Pixel_3")])
        self.assertEqual((res["unchanged"], res["applied"], res["failed"]), (2, 0, 0))
        self.assertEqual(server.asked, ["host:devices-l", "host:list-forward", f"host:transport:{SERIAL}", "reverse:list-forward"])

    def test_falls_back_to_adb(self) -> None:
        listing = b"List of devices attached\n" + self.ANSWERS["host:devices-l"].encode()
        for name, server in (("refused", FakeAdbServer({})), ("cut off", FakeAdbServer(self.ANSWERS, cut=True))):
            with self.subTest(name), server, mock.patch.object(usbhub.subprocess, "check_output", return_value=listing) as out:
                self.assertEqual(len(usbhub.list_adb_devices(adb_bin="/usr/bin/adb", ask_server=True)), 1)
                out.assert_called_once()
        with mock.patch.object(usbhub.socket, "create_connection", side_effect=ConnectionRefusedError):
            self.assertIsNone(usbhub.ask_adb_server("host:devices-l"))
        with mock.patch.dict("os.environ", {"ADB_SERVER_SOCKET": "tcp:pi:5037"}), \
                mock.patch.object(usbhub.socket, "create_connection") as connect:
            self.assertIsNone(usbhub.ask_adb_server("host:devices-l"))
            connect.assert_not_called()

    def test_only_the_background_loop_with_the_normal_adb_asks_the_server(self) -> None:
        for adb_bin, expected in ((None, True), ("/opt/adb", False)):
            dog = usbhub.UsbHubWatchdog(adb_bin=adb_bin)
            self.assertFalse(dog._ask_server)
            with mock.patch.object(dog, "sync_once", side_effect=lambda dog=dog: dog.stop()):
                dog.run()
            self.assertEqual(dog._ask_server, expected)


if __name__ == "__main__":
    unittest.main()
