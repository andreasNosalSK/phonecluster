"""Background loops do no work, and write nothing, while nothing changes. They still notice every change."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import alerts, charge_loop, log_stream, phone_sensors, usb_watchdog, usbhub, wan_failover
from phonecluster.config import AlertsConfig, NodeConfig, create_default_config, load_config, save_config
from phonecluster.usb_hardening import generate_phone_persist_bundle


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


def lookups(answers: dict[str, str]) -> mock._patch:
    """Replace name lookups. Names without an answer cannot be found."""

    def fake(host: str, port: int, *_a: object, **_k: object) -> list[tuple[object, ...]]:
        if host not in answers:
            raise socket.gaierror("Name or service not known")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (answers[host], port))]

    return mock.patch.object(socket, "getaddrinfo", side_effect=fake)


class SlowServiceTests(unittest.TestCase):
    """Things that do not answer are waited for together. The barriers break if they run one after another."""

    def controller(self, **config: object) -> SimpleNamespace:
        cfg = create_default_config(worker_hosts=[f"192.168.7.{i}" for i in range(1, 6)])
        for key, value in config.items():
            setattr(cfg, key, value)
        return SimpleNamespace(config=cfg, config_lock=threading.RLock(), alerts=mock.Mock())

    def snapshots(self, ctl: SimpleNamespace, pct: int) -> list[SimpleNamespace]:
        health = {"battery_pct": pct, "battery_status": "CHARGING"}
        return [SimpleNamespace(node=n, online=True, health=dict(health)) for n in ctl.config.nodes[1:]]

    def test_plugs_are_switched_together_and_reported_in_order(self) -> None:
        ctl = self.controller()
        ids = [n.id for n in ctl.config.nodes[1:]]
        barrier = threading.Barrier(len(ids))
        dead = f"192.168.8.{ids.index(ids[2])}"

        def request(_method: str, url: str, *_a: object) -> tuple[bool, int, str]:
            barrier.wait(timeout=20)
            return (False, 0, "timed out") if f"//{dead}/" in url else (True, 200, "HTTP 200")

        cfg = charge_loop.ChargeLoopConfig(
            enabled=True, node_plugs={n: {"type": "shelly_gen1", "url": f"http://192.168.8.{i}"} for i, n in enumerate(ids)})
        loop = charge_loop.ChargeLoopController(ctl, cfg, http_request_fn=request)
        actions = loop.tick(self.snapshots(ctl, 80), now=1000.0)["actions"]
        self.assertEqual([(a["node_id"], a["action"], a["ok"]) for a in actions],
                         [(n, "turn_off", n != ids[2]) for n in ids])
        self.assertEqual({n for n in ids if loop.is_node_intentionally_off(n)}, set(ids) - {ids[2]})
        ctl.alerts.dispatch.assert_called_once()
        barrier.reset()
        # In the next round only the phone whose plug did not answer is tried again.
        loop._http_request_fn = mock.Mock(return_value=(True, 200, "HTTP 200"))
        self.assertEqual([a["action"] for a in loop.tick(self.snapshots(ctl, 80), now=1015.0)["actions"]],
                         ["hold_off", "hold_off", "turn_off", "hold_off", "hold_off"])
        self.assertEqual(loop._http_request_fn.call_count, 1)

    def test_the_usb_helper_gets_one_request_at_a_time(self) -> None:
        ctl = self.controller()
        ids = [n.id for n in ctl.config.nodes[1:]]
        busy = threading.Lock()

        def call(*_a: object) -> dict[str, object]:
            self.assertTrue(busy.acquire(blocking=False))
            time.sleep(0.01)
            busy.release()
            return {"ok": True}

        cfg = charge_loop.ChargeLoopConfig(enabled=True, backend="uhubctl_socket", node_plugs={n: {"serial": f"S{n}"} for n in ids})
        loop = charge_loop.ChargeLoopController(
            ctl, cfg, socket_call_fn=call, verify_uhubctl_fn=lambda *_a, **_k: {"safe": True, "hub_location": "1-1", "port": 1})
        self.assertEqual([a["ok"] for a in loop.tick(self.snapshots(ctl, 80), now=1000.0)["actions"]], [True] * 5)

    def test_internet_probes_run_together(self) -> None:
        targets = ["1.1.1.1:443", "9.9.9.9:443", "8.8.8.8:443"]
        barrier = threading.Barrier(3)

        def probe(target: str, _timeout: float) -> bool:
            barrier.wait(timeout=20)
            if target.startswith("9."):
                raise OSError("unreachable")
            return target.startswith("8.")

        wan = wan_failover.WanFailoverController(
            self.controller(), wan_failover.WanFailoverConfig(enabled=True, probe_targets=targets), probe_fn=probe)
        wan.tick(now=1000.0)
        self.assertEqual(list(wan._last_probe_results.items()), list(zip(targets, (False, False, True))))

    def test_alert_channels_do_not_wait_for_each_other(self) -> None:
        cfg = AlertsConfig(enabled=True, ntfy_url="https://ntfy.sh/topic", telegram_bot_token="123456:abcdefghijkl",
                           telegram_chat_id="1", discord_webhook_url="https://discord.com/api/webhooks/1/x",
                           webhook_url="http://ha.local:8123/api/webhook/x")
        barrier = threading.Barrier(4)
        opener = mock.Mock()

        def send(req: object, timeout: float) -> object:
            barrier.wait(timeout=20)
            if req.host != "ha.local:8123":  # type: ignore[attr-defined]
                raise OSError("timed out")
            reply = mock.MagicMock()
            reply.__enter__.return_value.status = 200
            return reply

        opener.open.side_effect = send
        names = {"ntfy.sh": "93.184.216.34", "discord.com": "93.184.216.35", "ha.local": "192.168.7.7"}
        with tempfile.TemporaryDirectory() as tmp, lookups(names) as dns:
            manager = alerts.AlertManager(self.controller(alerts=cfg), state_dir=Path(tmp), opener=opener)
            record = manager.dispatch("k", "t", "m", wait=True)["record"]
        self.assertEqual({k: v["ok"] for k, v in record["channels"].items()},
                         {"ntfy": False, "telegram": False, "discord": False, "webhook": True})
        self.assertEqual(list(record["channels"]), ["ntfy", "telegram", "discord", "webhook"])
        self.assertTrue(record["delivered"])
        # One lookup per address to check it. The connection does its own and checks that answer too.
        self.assertEqual(sorted(c.args[0] for c in dns.call_args_list), sorted(names))


class AddressCheckTests(unittest.TestCase):
    PLUG = {"type": "shelly_gen1", "url": "http://plug.local"}

    def test_a_check_without_lookup_makes_none(self) -> None:
        with lookups({}) as dns:
            self.assertEqual(charge_loop.validate_smart_plug_url("http://plug.local/", resolve_dns=False), "http://plug.local")
            phone_sensors.validate_sensor_target_url("http://cam.lan/x", kind="imu", resolve_dns=False)
            for bad in ("http://169.254.169.254/", "http://plug.example.com/", "http://localhost/", "http://[fe80::1]/"):
                with self.assertRaises(ValueError):
                    charge_loop.validate_smart_plug_url(bad, resolve_dns=False)
        dns.assert_not_called()

    def test_names_that_lead_to_forbidden_addresses_are_refused_before_sending(self) -> None:
        for address in ("169.254.169.254", "0.0.0.0", "224.0.0.1", "8.8.8.8", "127.0.0.1", "fe80::1%wlan0", "fd00::a9fe:a9fe%1"):
            with self.subTest(address), lookups({"plug.local": address, "cam.lan": address}) as dns:
                with self.assertRaises(ValueError):
                    charge_loop.build_smart_plug_request(self.PLUG, True)
                self.assertEqual(dns.call_count, 1)
                if address != "127.0.0.1":  # sensors may talk to a service on the same phone
                    with self.assertRaises(ValueError):
                        phone_sensors.validate_sensor_target_url("http://cam.lan/x", kind="imu")
        for address in ("169.254.169.254", "127.0.0.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "0.0.0.0", "fe80::1%wlan0"):
            for channel in ("webhook", "ntfy", "discord", "deadman"):
                with self.subTest(address, channel=channel), lookups({"hook.lan": address}) as dns:
                    with self.assertRaises(ValueError):
                        alerts.validate_alert_url("http://hook.lan/x", channel=channel)
                    self.assertEqual(dns.call_count, 1)

    def test_the_plug_connection_checks_the_address_again(self) -> None:
        """The name may lead elsewhere by the time the request is sent."""
        with lookups({"plug.local": "169.254.169.254"}), mock.patch.object(socket.socket, "connect") as connect:
            ok, _code, detail = charge_loop._default_http_request("GET", "http://plug.local/relay/0", {}, None, 1.0)
        connect.assert_not_called()
        self.assertFalse(ok)
        self.assertIn("non-LAN", detail)


class PhoneSideUsbLoopTests(unittest.TestCase):
    """The scripts that run every 5 seconds on a phone, with stand-ins for `ip`, `sysctl`, `nmcli`, /sys and /proc."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "sys/class/net/usb0").mkdir(parents=True)
        for name in ("all", "usb0"):
            (self.dir / f"proc/sys/net/ipv4/conf/{name}").mkdir(parents=True)
        (self.dir / "bin").mkdir()
        fakes = {
            "ip": 'case "$*" in "-4 -o addr show"*) cat "$FAKE/addr" ;; "addr add"*) echo "inet $3 scope" > "$FAKE/addr" ;; esac',
            "sysctl": 'shift; for a in "$@"; do f="${a%%=*}"; echo "${a#*=}" > "$FAKE/proc/sys/$(echo "$f" | tr . /)"; done',
            "nmcli": ":",
            "grep": 'exec /usr/bin/env -i PATH=/usr/bin:/bin grep "$@"',
        }
        for name, body in fakes.items():
            path = self.dir / "bin" / name
            path.write_text(f'#!/bin/sh\necho "{name} $*" >> "$FAKE/calls"\n{body}\n')
            path.chmod(0o755)
        self.addr = self.dir / "addr"

    def scripts(self, dual_plane: bool) -> dict[str, tuple[str, str]]:
        """name -> (script, the phone's address)"""
        node = NodeConfig(id="usb1", host="10.99.1.2", role="worker")
        if dual_plane:
            node.usb_host, node.wifi_host = "10.99.1.2", "192.168.7.9"
        self.assertEqual(node.has_dual_plane(), dual_plane)
        bundle = generate_phone_persist_bundle(node)
        phone_ip = bundle["phone_ip"]
        source = (Path(__file__).resolve().parent.parent / "scripts/07_usb_hub_router.sh").read_text()
        body = re.search(r'^ *RECON_BODY="#!/bin/sh\n.*?^fi\n"$', source, re.S | re.M)
        assert body is not None
        made = subprocess.run(
            ["bash", "-c", f'{body.group(0)}\nprintf %s "$RECON_BODY"'], capture_output=True, text=True, check=True,
            env={"PATH": os.environ["PATH"], "PHONE_IP": phone_ip, "HOST_IP": "10.99.1.1", "CLUSTER_CIDR": "10.99.0.0/16",
                 "RP_VAL": "2" if dual_plane else "1", "ROUTE_METRIC": "", "STRIP_USB_DEFAULT": ""}).stdout
        return {"bundle": (bundle["reconciler_script"], phone_ip), "router script": (made, phone_ip)}

    def run_once(self, script: str) -> list[str]:
        for real in ("/sys/class/net", "/proc/sys/net"):
            script = script.replace(real, f"{self.dir}{real}")
        script = script.replace("/data/adb", f"{self.dir}/none")
        (self.dir / "calls").write_text("")
        res = subprocess.run([shutil.which("sh") or "/bin/sh", "-c", script], capture_output=True, text=True, timeout=180,
                             env={"PATH": f"{self.dir / 'bin'}:{os.environ['PATH']}", "FAKE": str(self.dir)})
        self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "", ""))
        return (self.dir / "calls").read_text().splitlines()

    def rp_filter(self, name: str) -> Path:
        return self.dir / f"proc/sys/net/ipv4/conf/{name}/rp_filter"

    def test_repairs_a_reset_interface_and_then_only_looks(self) -> None:
        for dual_plane in (True, False):
            want = "2" if dual_plane else "1"
            for name, (script, phone_ip) in self.scripts(dual_plane).items():
                with self.subTest(name, dual_plane=dual_plane):
                    self.addr.write_text("3: usb0 inet 10.15.19.82/24 scope global usb0\n")
                    for conf in ("all", "usb0"):
                        self.rp_filter(conf).write_text("0\n")
                    calls = self.run_once(script)
                    self.assertIn("ip addr flush dev usb0", calls)
                    self.assertIn(f"ip addr add {phone_ip}/30 dev usb0", calls)
                    self.assertEqual(self.rp_filter("usb0").read_text().strip(), want)
                    quiet = self.run_once(script)
                    self.assertEqual([c.split()[:3] for c in quiet], [["ip", "-4", "-o"], ["ip", "route", "replace"]])
                    # The kernel starts again with its default after the phone is replugged.
                    self.rp_filter("usb0").write_text("0\n")
                    self.assertEqual(len(self.run_once(script)), 3)
                    self.assertEqual(self.rp_filter("usb0").read_text().strip(), want)

    def test_an_unreadable_setting_is_written_every_time(self) -> None:
        for name, (script, phone_ip) in self.scripts(False).items():
            with self.subTest(name):
                self.addr.write_text(f"inet {phone_ip}/30 scope\n")
                self.rp_filter("usb0").unlink(missing_ok=True)
                self.assertTrue(any(c.startswith("sysctl ") for c in self.run_once(script)))


class LogFollowTests(unittest.TestCase):
    def test_an_unchanged_answer_is_not_taken_apart_again(self) -> None:
        text = "\n".join(["same line"] * 3 + ["last"])
        service = {"node_id": "p1", "name": "app", "adapter": "tier3_docker", "pid_or_id": "c1"}
        stream = log_stream.ClusterLogStream(fetch_fn=lambda *_a, **_k: {"ok": True, "logs": text}, list_fn=lambda **_k: [dict(service)])

        def poll(tail: int = 200) -> list[str]:
            return [e["message"] for e in stream.poll_once(tail=tail)]

        self.assertEqual(len(poll()), 4)
        with mock.patch.object(log_stream, "_dedup_tail_lines") as compare:
            self.assertEqual((poll(), poll(tail=500)), ([], []))
        compare.assert_not_called()
        text += "\nlast"
        self.assertEqual(poll(), ["last"])  # the same words once more are a new line
        self.assertEqual(poll(), [])
        service["pid_or_id"] = "c2"  # a new container that writes the same lines
        self.assertEqual(len(poll()), 5)


if __name__ == "__main__":
    unittest.main()
