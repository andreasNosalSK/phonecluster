"""Background loops do no work, and write nothing, while nothing changes. They still notice every change."""

from __future__ import annotations

import json
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import usb_watchdog, usbhub
from phonecluster.config import create_default_config, load_config, save_config


class UsbHubWatchdogTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "cluster.json"
        self.devices = [{"serial": s, "state": "device"} for s in ("A", "B")]
        config = create_default_config(worker_hosts=[])
        usbhub.sync_usb_hub_into_config(config, usbhub.plan_adb_usb_hub(self.devices))
        save_config(config, self.path)
        self.age_config()
        self.forwards: dict[str, tuple[str, str]] = {}
        self.reverses: dict[str, dict[str, str]] = {"A": {}, "B": {}}
        for patcher in (
            mock.patch.object(usbhub, "list_adb_devices", side_effect=lambda **_k: [dict(d) for d in self.devices]),
            mock.patch.object(usbhub.subprocess, "run", side_effect=self.adb),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.dog = usbhub.UsbHubWatchdog(config_path=self.path, adb_bin="/fixture/adb")

    def age_config(self) -> None:
        """Make the file look settled. Its ctime cannot be set, so the clock moves instead."""
        clock = mock.patch.object(usbhub.time, "time", return_value=time.time() + 60)
        clock.start()
        self.addCleanup(clock.stop)

    def adb(self, command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        args = command[1:]
        out = ""
        if args == ["forward", "--list"]:
            out = "\n".join(f"{s} {port} {dest}" for port, (s, dest) in self.forwards.items())
        elif args[2:] == ["reverse", "--list"]:
            out = "\n".join(f"UsbFfs {port} {dest}" for port, dest in self.reverses[args[1]].items())
        elif args[2:] == ["reverse", "--remove-all"]:
            self.reverses[args[1]].clear()
        else:
            _s, serial, direction, option, port, dest = args
            if option == "--remove":
                raise AssertionError(args)
            if direction == "forward":
                self.forwards[port] = (serial, dest)
            else:
                self.reverses[serial][port] = dest
        return subprocess.CompletedProcess(command, 0, out, "")

    def test_quiet_rounds_reuse_config_and_plan(self) -> None:
        first = self.dog.sync_once()["apply"]
        self.assertGreater(first["applied"], 0)
        self.assertEqual(self.dog.sync_once()["apply"]["unchanged"], first["applied"])
        with mock.patch.object(usbhub, "load_config") as load, mock.patch.object(usbhub, "plan_adb_usb_hub") as plan, \
                mock.patch.object(usbhub, "validate_usb_serial") as check:
            quiet = self.dog.sync_once()
        load.assert_not_called()
        plan.assert_not_called()
        check.assert_not_called()
        self.assertEqual(quiet["apply"], {**first, "applied": 0, "unchanged": first["applied"]})

    def test_lost_tunnels_are_restored_in_the_next_round(self) -> None:
        for _ in range(3):
            self.dog.sync_once()
        want = (dict(self.forwards), {s: dict(r) for s, r in self.reverses.items()})
        self.forwards.pop(next(iter(self.forwards)))
        self.reverses["B"].clear()  # the phone was replugged
        res = self.dog.sync_once()["apply"]
        self.assertEqual(res["applied"], 1 + len(want[1]["B"]))
        self.assertEqual((self.forwards, self.reverses), want)

    def test_a_tunnel_taken_by_another_program_is_reported_every_round(self) -> None:
        for _ in range(3):
            self.dog.sync_once()
        port = next(iter(self.forwards))
        self.forwards[port] = ("B" if self.forwards[port][0] == "A" else "A", "tcp:1")
        for _ in range(3):
            self.assertEqual(self.dog.sync_once()["apply"]["failed"], 1)

    def test_quarantine_saved_in_the_config_applies_in_the_next_round(self) -> None:
        for _ in range(3):
            self.dog.sync_once()
        config = load_config(self.path)
        config.gateway.quarantined_nodes = ["usb1"]
        save_config(config, self.path)
        with mock.patch.object(usbhub, "apply_adb_usb_hub", return_value={"ok": True}):
            self.assertEqual(self.dog.sync_once()["plan"]["quarantined_serials"], ["A"])

    def test_old_gateway_port_is_removed_once(self) -> None:
        self.dog.config_path = self.path
        config = load_config(self.path)
        config.gateway.enabled = True
        config.gateway.port = 8888
        save_config(config, self.path)
        with mock.patch.object(usbhub, "apply_adb_usb_hub", return_value={"ok": True}) as apply:
            self.dog.sync_once()
            config.gateway.port = 8899
            save_config(config, self.path)
            for _ in range(3):
                self.dog.sync_once()
        revoked = [[r["remote_port"] for r in c.args[0]["revoked_reverses"]] for c in apply.call_args_list]
        self.assertEqual(revoked, [[], [8888, 8888], [], []])


class UsbFreezeWatchdogEventTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.now = 1000.0
        self.alerts = mock.Mock()
        self.dog = self.make()

    def make(self) -> usb_watchdog.UsbFreezeWatchdog:
        return usb_watchdog.UsbFreezeWatchdog(SimpleNamespace(alerts=self.alerts), state_dir=self.dir, now_fn=lambda: self.now)

    def absent(self, node: str, action: str = "device_absent", detail: str = "unplugged") -> None:
        self.now += 15
        self.dog._record_event({"node_id": node, "action": action, "ok": True, "detail": detail})

    def test_an_unplugged_phone_is_saved_once_and_keeps_older_events(self) -> None:
        self.absent("p1", "stage1_link_bounce", "real recovery")
        with mock.patch.object(usb_watchdog, "_atomic_write_bytes", wraps=usb_watchdog._atomic_write_bytes) as write:
            for _ in range(300):
                self.absent("p1")
                self.absent("p2")
        self.assertEqual(write.call_count, 2)
        # Still shown as the latest thing known, still alerted (the alert manager has its own cooldown).
        self.assertEqual([(e["node_id"], e["action"]) for e in self.dog._events],
                         [("p1", "stage1_link_bounce"), ("p1", "device_absent"), ("p2", "device_absent")])
        self.assertEqual(self.dog._events[-1]["ts"], int(self.now))
        self.assertEqual(self.alerts.dispatch.call_count, 601)
        self.dog = self.make()  # and after a restart
        with mock.patch.object(usb_watchdog, "_atomic_write_bytes") as write:
            self.absent("p1")
        write.assert_not_called()

    def test_anything_new_is_saved(self) -> None:
        for action, detail in (("device_absent", "a"), ("stage1_link_bounce", "x"), ("stage1_link_bounce", "x"),
                               ("device_absent", "a"), ("deferred_update_lock", "backup"), ("deferred_update_lock", "update")):
            self.absent("p1", action, detail)
        saved = json.loads((self.dir / "usb_watchdog_events.json").read_text())
        self.assertEqual(len(saved), 6)


if __name__ == "__main__":
    unittest.main()
