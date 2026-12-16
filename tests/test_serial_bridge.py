"""pc serial-bridge: USB serial adapters on the Master shared with apps on the phones over TCP."""

from __future__ import annotations

import io
import json
import os
import select
import socket
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import serial_bridge as sb
from phonecluster.usb_hardening import generate_usb_isolation_rules

BY_ID = "usb-ITead_Sonoff_Zigbee_3.0_USB_Dongle_Plus_1234-if00-port0"


def _wait(pred, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.01)
    return pred()


def _recv_exact(sock: socket.socket, n: int, timeout: float = 10.0) -> bytes:
    sock.settimeout(timeout)
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            break
        out += chunk
    return out


def _read_fd_exact(fd: int, n: int, timeout: float = 10.0) -> bytes:
    out = b""
    deadline = time.monotonic() + timeout
    while len(out) < n and time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            out += os.read(fd, n - len(out))
    return out


@unittest.skipUnless(hasattr(os, "openpty"), "needs POSIX pseudo-terminals")
class TestRelay(unittest.TestCase):
    """The bridge opens the slave end of a pty with the real raw-mode settings; the test is the radio."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dev = Path(self._tmp.name) / "dev"
        (self.dev / "serial" / "by-id").mkdir(parents=True)
        (self.dev / "ttyUSB0").write_text("")
        (self.dev / "serial" / "by-id" / BY_ID).symlink_to("../../ttyUSB0")
        self.radio, slave = os.openpty()
        self.slave_name = os.ttyname(slave)
        os.close(slave)
        self.stop = threading.Event()

    def tearDown(self) -> None:
        self.stop.set()
        if getattr(self, "thread", None):
            self.thread.join(timeout=10)
        for fd in (self.radio,):
            try:
                os.close(fd)
            except OSError:
                pass
        self._tmp.cleanup()

    def start(self, allowed: list[str] | None = None) -> sb.SerialBridge:
        cfg = sb.BridgeConfig(name="zigbee", device=f"/dev/serial/by-id/{BY_ID}", port=0, bind="127.0.0.1")
        self.bridge = sb.SerialBridge(
            cfg, sb.parse_allow(allowed if allowed is not None else ["127.0.0.1"]), dev_root=self.dev,
            opener=lambda path, baud: sb.open_serial(self.slave_name, baud), reopen_interval=0.05)
        self.thread = threading.Thread(target=self.bridge.serve_forever, args=(self.stop,), daemon=True)
        self.thread.start()
        self.assertTrue(self.bridge.ready.wait(10))
        self.assertTrue(_wait(lambda: self.bridge.stats["reopens"] >= 1))
        return self.bridge

    def connect(self) -> socket.socket:
        sock = socket.create_connection(("127.0.0.1", self.bridge.port), timeout=10)
        self.addCleanup(sock.close)
        return sock

    def test_bytes_pass_both_ways_unchanged(self) -> None:
        self.start()
        client = self.connect()
        self.assertTrue(_wait(lambda: self.bridge.stats["clients"] == 1))
        payload = bytes(range(256)) * 4  # every byte value, incl. CR, LF, Ctrl-C and XON/XOFF
        client.sendall(payload)
        self.assertEqual(_read_fd_exact(self.radio, len(payload)), payload)
        os.write(self.radio, payload[::-1])
        self.assertEqual(_recv_exact(client, len(payload)), payload[::-1])

    def test_newest_client_replaces_the_previous_one(self) -> None:
        self.start()
        first = self.connect()
        self.assertTrue(_wait(lambda: self.bridge.stats["clients"] == 1))
        second = self.connect()
        self.assertTrue(_wait(lambda: self.bridge.stats["clients"] == 2))
        first.settimeout(10)
        self.assertEqual(first.recv(10), b"", "the old connection is closed")
        os.write(self.radio, b"hello")
        self.assertEqual(_recv_exact(second, 5), b"hello")

    def test_addresses_outside_the_allow_list_are_refused(self) -> None:
        self.start(allowed=["10.77.0.0/16"])
        client = self.connect()
        client.settimeout(10)
        self.assertEqual(client.recv(10), b"")
        self.assertTrue(_wait(lambda: self.bridge.stats["refused"] == 1))
        self.assertEqual(self.bridge.stats["clients"], 0)

    def test_unplugged_adapter_drops_the_client_and_reopens_when_back(self) -> None:
        self.start()
        client = self.connect()
        self.assertTrue(_wait(lambda: self.bridge.stats["clients"] == 1))
        # Unplug: the device node disappears and the open tty starts failing.
        (self.dev / "serial" / "by-id" / BY_ID).unlink()
        os.close(self.radio)
        client.settimeout(10)
        self.assertEqual(client.recv(10), b"", "the app is disconnected so it resynchronises with the radio")
        refused = self.connect()
        refused.settimeout(10)
        self.assertEqual(refused.recv(10), b"", "nobody can connect while the adapter is missing")
        # Plug back in (a new tty pair stands in for the re-enumerated device).
        self.radio, slave = os.openpty()
        self.slave_name = os.ttyname(slave)
        os.close(slave)
        (self.dev / "serial" / "by-id" / BY_ID).symlink_to("../../ttyUSB0")
        self.assertTrue(_wait(lambda: self.bridge.stats["reopens"] >= 2))
        again = self.connect()
        self.assertTrue(_wait(lambda: self.bridge.stats["clients"] == 2))
        again.sendall(b"ping")
        self.assertEqual(_read_fd_exact(self.radio, 4), b"ping")


class TestConfigAndHelpers(unittest.TestCase):
    def test_device_references(self) -> None:
        self.assertEqual(sb.normalize_device("ttyUSB0"), "/dev/ttyUSB0")
        self.assertEqual(sb.normalize_device("/dev/ttyACM1"), "/dev/ttyACM1")
        self.assertEqual(sb.normalize_device(BY_ID), f"/dev/serial/by-id/{BY_ID}")
        for bad in ("/dev/sda", "/etc/passwd", "/dev/serial/by-id/../../sda", "x y"):
            with self.subTest(ref=bad), self.assertRaises(ValueError):
                sb.normalize_device(bad)

    def test_allow_list(self) -> None:
        nets = sb.parse_allow(["10.77.0.0/16", "192.168.1.20", "::1"])
        self.assertTrue(sb.is_allowed("10.77.3.2", nets))
        self.assertTrue(sb.is_allowed("::ffff:192.168.1.20", nets))
        self.assertTrue(sb.is_allowed("::1", nets))
        self.assertFalse(sb.is_allowed("192.168.1.21", nets))
        self.assertFalse(sb.is_allowed("not-an-ip", nets))
        with self.assertRaises(ValueError):
            sb.parse_allow(["10.77.0.0/99"])

    def test_cluster_nodes_are_allowed_by_default(self) -> None:
        cfg = SimpleNamespace(nodes=[SimpleNamespace(host="10.77.1.2"), SimpleNamespace(host="phone2.lan"),
                                     SimpleNamespace(host="unresolvable.invalid")])

        def resolver(host, _port):
            if host == "phone2.lan":
                return [(None, None, None, None, ("192.168.1.42", 0))]
            raise OSError("no such host")

        self.assertEqual(sb.cluster_node_addresses(cfg, resolver=resolver), ["127.0.0.1", "::1", "10.77.1.2", "192.168.1.42"])

    def test_saved_bridges_round_trip_and_conflicts_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bridges.json"
            a = sb.BridgeConfig.from_dict({"name": "zigbee", "device": f"/dev/serial/by-id/{BY_ID}"})
            b = sb.BridgeConfig.from_dict({"name": "lora", "device": "/dev/ttyACM0", "port": 6639, "baud": 9600,
                                           "allow": ["10.77.0.0/16"]})
            sb.save_bridges([a, b], path)
            self.assertEqual(sb.load_bridges(path), [a, b])
            for clash in (sb.BridgeConfig(name="other", device=a.device, port=7000),
                          sb.BridgeConfig(name="other", device="/dev/ttyUSB3", port=a.port),
                          sb.BridgeConfig(name="zigbee", device="/dev/ttyUSB3", port=7000)):
                with self.subTest(clash=clash), self.assertRaises(ValueError):
                    sb.save_bridges([a, clash], path)
        for bad in ({"name": "z", "device": "/dev/ttyUSB0", "port": 80}, {"name": "z", "device": "/dev/ttyUSB0", "baud": 1234},
                    {"name": "Z", "device": "/dev/ttyUSB0"}, {"name": "z", "device": "/dev/ttyUSB0", "bind": "nope"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sb.BridgeConfig.from_dict(bad)

    def test_service_unit(self) -> None:
        unit = sb.systemd_unit(pc_path="/home/pi/.local/bin/pc", user="pi", config_path="/home/pi/phonecluster/config/cluster.json")
        self.assertIn("ExecStart=/home/pi/.local/bin/pc --config /home/pi/phonecluster/config/cluster.json serial-bridge run", unit)
        self.assertIn("SupplementaryGroups=dialout", unit)
        self.assertIn("User=pi", unit)
        with self.assertRaises(ValueError):
            sb.systemd_unit(pc_path="/bin/pc\nExecStartPre=/bin/evil", user="pi", config_path="/c.json")

    def test_usb_isolation_opens_the_bridge_ports(self) -> None:
        cfg = SimpleNamespace(gateway=SimpleNamespace(enabled=False, port=8888), nodes=[])
        spec = generate_usb_isolation_rules(cfg, serial_bridge_ports=[6638, 6639])
        text = json.dumps(spec)
        self.assertIn("tcp dport 6638 accept", text)
        self.assertIn("tcp dport 6639 accept", text)
        self.assertEqual(spec.get("serial_bridge_ports", spec.get("options", {}).get("serial_bridge_ports")), [6638, 6639])


class TestCli(unittest.TestCase):
    def test_add_list_remove(self) -> None:
        from phonecluster.cli import main

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"HOME": tmp}), \
                mock.patch.object(sb, "list_adapters", return_value=[{"by_id": f"/dev/serial/by-id/{BY_ID}", "tty": "/dev/ttyUSB0"}]):
            def run(*argv: str) -> tuple[int, str]:
                out = io.StringIO()
                with redirect_stdout(out):
                    code = main(["--config", str(Path(tmp) / "cluster.json"), *argv])
                return code, out.getvalue()

            code, out = run("serial-bridge", "add", "zigbee", "/dev/ttyUSB0")
            self.assertEqual(code, 0, out)
            self.assertIn("stable name", out)
            self.assertIn("socket://<master-ip>:6638", out)
            saved = json.loads((Path(tmp) / ".phonecluster" / "serial_bridges.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["bridges"][0]["device"], f"/dev/serial/by-id/{BY_ID}")
            code, out = run("serial-bridge", "list")
            self.assertIn("zigbee", out)
            self.assertIn("tcp port 6638", out)
            code, out = run("serial-bridge", "service")
            self.assertEqual(code, 0)
            self.assertIn("serial-bridge run", out)
            code, _ = run("serial-bridge", "remove", "zigbee")
            self.assertEqual(code, 0)
            self.assertEqual(sb.load_bridges(Path(tmp) / ".phonecluster" / "serial_bridges.json"), [])


if __name__ == "__main__":
    unittest.main()
