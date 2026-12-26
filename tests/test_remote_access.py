"""pc remote: WireGuard devices with QR codes, Tailscale publishing, the dashboard card and the firewall."""

from __future__ import annotations

import base64
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from phonecluster import remote_access as ra
from phonecluster.config import ClusterConfig, NodeConfig, load_config, save_config

sys.path.insert(0, str(Path(__file__).resolve().parent))
from waiting import wait_until  # noqa: E402

TOKEN = "local-test-token-0123456789"


def _cfg(**kw) -> ClusterConfig:
    return ClusterConfig(cluster_name="t", auth_token=TOKEN,
                         nodes=[NodeConfig(id="pi", host="192.168.1.10", role="master")], **kw)


class FakeRunner:
    """Stands in for wg / wg-quick / systemctl / tailscale; records every command."""

    def __init__(self, up: bool = True, outputs: dict[tuple[str, ...], tuple[int, str]] | None = None) -> None:
        self.calls: list[list[str]] = []
        self.up = up
        self.outputs = outputs or {}

    def __call__(self, argv: list[str], **_kw) -> subprocess.CompletedProcess:
        self.calls.append(list(argv))
        for prefix, (code, out) in self.outputs.items():
            if tuple(argv[:len(prefix)]) == prefix:
                return subprocess.CompletedProcess(argv, code, out, "")
        if argv[:2] == ["wg", "show"]:
            return subprocess.CompletedProcess(argv, 0 if self.up else 1, "", "")
        if argv[:2] == ["systemctl", "restart"]:
            self.up = True
        if argv[:2] == ["wg-quick", "strip"]:
            return subprocess.CompletedProcess(argv, 0, "[Interface]\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def commands(self) -> list[str]:
        return [" ".join(c[:2]) for c in self.calls if c[:2] != ["wg", "show"]]


class TestKeys(unittest.TestCase):
    def test_x25519_matches_rfc_7748(self) -> None:
        h = bytes.fromhex
        alice = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        bob = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        base = (9).to_bytes(32, "little")
        self.assertEqual(ra.x25519(alice, base).hex(), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        self.assertEqual(ra.x25519(bob, base).hex(), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        self.assertEqual(ra.x25519(alice, ra.x25519(bob, base)).hex(), shared)
        self.assertEqual(ra.x25519(bob, ra.x25519(alice, base)).hex(), shared)
        # RFC 7748 5.2, first scalar-multiplication vector
        self.assertEqual(
            ra.x25519(h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                      h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")).hex(),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")

    def test_generated_keys(self) -> None:
        priv = ra.generate_private_key()
        raw = base64.b64decode(priv)
        self.assertEqual((len(raw), raw[0] & 7, raw[31] & 0xC0), (32, 0, 0x40))  # clamped like `wg genkey`
        self.assertEqual(len(base64.b64decode(ra.public_key(priv))), 32)
        for bad in ("", "abc", base64.b64encode(b"x" * 31).decode(), "A" * 43 + "=\nPostUp = rm -rf /"):
            with self.assertRaises(ValueError):
                ra.validate_key(bad)


class TestValidation(unittest.TestCase):
    def test_endpoints(self) -> None:
        self.assertEqual(ra.parse_endpoint("myhome.duckdns.org", 51820), "myhome.duckdns.org:51820")
        self.assertEqual(ra.parse_endpoint("1.2.3.4:4500", 51820), "1.2.3.4:4500")
        self.assertEqual(ra.parse_endpoint("[2001:db8::1]:51820", 1), "[2001:db8::1]:51820")
        for bad in ("", "evil host", "a.b:99999", "x:y", "host\nPostUp=x", "[::1", "-bad.example"):
            with self.assertRaises(ValueError, msg=bad):
                ra.parse_endpoint(bad, 51820)
        self.assertTrue(ra.endpoint_is_private("192.168.1.10:51820"))
        self.assertTrue(ra.endpoint_is_private("pi.local:51820"))
        self.assertFalse(ra.endpoint_is_private("myhome.duckdns.org:51820"))

    def test_subnet_and_names(self) -> None:
        self.assertEqual(str(ra.validate_subnet("10.77.0.0/24")), "10.77.0.0/24")
        for bad in ("8.8.8.0/24", "10.0.0.0/8", "10.77.0.0/30", "nope"):
            with self.assertRaises(ValueError):
                ra.validate_subnet(bad)
        self.assertEqual(ra.validate_device_name(" Phone "), "phone")
        for bad in ("", "a b", "x" * 33, "-x", "na\nme"):
            with self.assertRaises(ValueError):
                ra.validate_device_name(bad)


class TestDevices(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.state = self.root / "remote_access.json"

    def test_setup_add_remove_and_file_permissions(self) -> None:
        st = ra.setup_wireguard("myhome.duckdns.org", state_file=self.state)
        self.assertEqual(oct(self.state.stat().st_mode & 0o777), "0o600")
        server_key = st["wireguard"]["server_private_key"]
        self.assertEqual(ra.setup_wireguard("other.example.org:4500", state_file=self.state)["wireguard"]["server_private_key"],
                         server_key, "re-running setup keeps the server key, so devices keep working")
        phone, phone_priv, _ = ra.add_device("Phone", state_file=self.state)
        laptop, _, st = ra.add_device("laptop", state_file=self.state)
        self.assertEqual((phone["name"], phone["ip"], laptop["ip"]), ("phone", "10.77.0.2", "10.77.0.3"))
        self.assertEqual(ra.public_key(phone_priv), phone["public_key"])
        saved = self.state.read_text(encoding="utf-8")
        self.assertNotIn(phone_priv, saved, "a device's private key is never stored")
        with self.assertRaises(ValueError):
            ra.add_device("phone", state_file=self.state)
        with self.assertRaises(ValueError):
            ra.setup_wireguard("x.example.org", subnet="10.88.0.0/24", state_file=self.state)
        ra.remove_device("phone", state_file=self.state)
        with self.assertRaises(KeyError):
            ra.remove_device("phone", state_file=self.state)
        tablet, _, _ = ra.add_device("tablet", state_file=self.state)
        self.assertEqual(tablet["ip"], "10.77.0.2", "freed addresses are reused")

    def test_add_needs_setup_first(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            ra.add_device("phone", state_file=self.state)
        self.assertIn("pc remote setup wireguard", str(ctx.exception))

    def test_a_tampered_state_file_is_refused_before_anything_is_rendered(self) -> None:
        ra.setup_wireguard("myhome.duckdns.org", state_file=self.state)
        ra.add_device("phone", state_file=self.state)
        good = json.loads(self.state.read_text(encoding="utf-8"))
        tampering = [
            lambda s: s["devices"][0].update(name="phone\nPostUp = touch /tmp/pwned"),
            lambda s: s["devices"][0].update(public_key=s["devices"][0]["public_key"] + "\nPostUp = x"),
            lambda s: s["devices"][0].update(ip="192.168.1.10"),
            lambda s: s["devices"][0].update(ip="10.77.0.1"),
            lambda s: s["wireguard"].update(server_public_key=ra.public_key(ra.generate_private_key())),
            lambda s: s["wireguard"].update(endpoint="x.org\n[Peer]"),
            lambda s: s["wireguard"].update(listen_port="51820\nPostUp=x"),
            lambda s: s["devices"].append(dict(s["devices"][0])),
            lambda s: s.update(mode="ssh"),
        ]
        for i, change in enumerate(tampering):
            bad = json.loads(json.dumps(good))
            change(bad)
            self.state.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaises((ValueError, TypeError), msg=f"tampering #{i}"):
                ra.server_config(ra.load_state(self.state), _cfg())

    def test_server_and_client_configs(self) -> None:
        from phonecluster.config import IngressRouteConfig as IngressRoute

        cfg = _cfg(ingress_routes=[IngressRoute(listen_port=8123, target_node="pi", target_port=8123, proto="tcp",
                                                app_name="homeassistant", enabled=True)])
        ra.setup_wireguard("myhome.duckdns.org", state_file=self.state)
        dev, priv, st = ra.add_device("phone", state_file=self.state)
        server = ra.server_config(st, cfg)
        self.assertIn("ListenPort = 51820", server)
        self.assertIn("Address = 10.77.0.1/24", server)
        self.assertIn(f"PublicKey = {dev['public_key']}\nPresharedKey = {dev['preshared_key']}\nAllowedIPs = 10.77.0.2/32", server)
        self.assertIn("inet phonecluster_remote", server)
        self.assertIn("tcp dport { 8080, 8123 } accept", server)
        self.assertIn('forward iifname \\"%i\\" drop', server, "VPN clients never get routed on to the phones")
        client = ra.client_config(st, dev, priv, dashboard_port=8080,
                                  exposed=[{"app_name": "homeassistant", "port": 8123, "proto": "tcp"}])
        self.assertIn("AllowedIPs = 10.77.0.1/32", client, "only the Master goes through the tunnel")
        self.assertIn("Endpoint = myhome.duckdns.org:51820", client)
        self.assertIn(f"PublicKey = {st['wireguard']['server_public_key']}", client)
        self.assertIn("# homeassistant: 10.77.0.1:8123 (tcp)", client)
        payload = ra.qr_payload(client)
        self.assertNotIn("#", payload)
        self.assertTrue(payload.startswith("[Interface]\nPrivateKey = "))


class TestApplyAndSync(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.state = self.root / "remote_access.json"
        self.conf = self.root / "wireguard" / "pcwg0.conf"
        ra.setup_wireguard("myhome.duckdns.org", state_file=self.state)

    def apply(self, run: FakeRunner, cfg: ClusterConfig | None = None) -> dict:
        return ra.apply_wireguard(ra.load_state(self.state), cfg or _cfg(), conf_path=self.conf, run=run)

    def test_peers_sync_live_and_interface_changes_restart(self) -> None:
        run = FakeRunner(up=False)
        self.assertEqual(self.apply(run)["action"], "restart")
        self.assertEqual(oct(self.conf.stat().st_mode & 0o777), "0o600")
        self.assertIn("systemctl restart", run.commands())
        self.assertEqual(self.apply(FakeRunner())["action"], "none")
        ra.add_device("phone", state_file=self.state)
        run = FakeRunner()
        self.assertEqual(self.apply(run)["action"], "syncconf", "adding a device must not drop connected ones")
        self.assertEqual(run.commands(), ["wg-quick strip", "wg syncconf"])
        self.assertEqual(list(self.conf.parent.glob(".pcwg-sync.*")), [], "the stripped temp file is removed")
        ra.setup_wireguard("myhome.duckdns.org:4500", listen_port=4500, state_file=self.state)
        run = FakeRunner()
        self.assertEqual(self.apply(run)["action"], "restart")

    def test_failures_are_reported(self) -> None:
        with self.assertRaises(RuntimeError):
            self.apply(FakeRunner(up=False, outputs={("systemctl", "restart"): (1, "unit failed")}))

    def test_status_from_wg_dump_and_dashboard_view(self) -> None:
        dev, _, _ = ra.add_device("phone", state_file=self.state)
        ra.add_device("laptop", state_file=self.state)
        dump = ("PRIVKEY\tPUBKEY\t51820\toff\n"
                f"{dev['public_key']}\tPSK\t203.0.113.5:40000\t10.77.0.2/32\t1000\t2048\t4096\t25\n")
        peers = ra.parse_wg_dump(dump)
        self.assertEqual(peers[dev["public_key"]]["endpoint"], "203.0.113.5:40000")
        status = self.root / "status.json"
        ra.write_status(peers, path=status, now=1050)
        view = ra.dashboard_view(_cfg(dashboard_require_auth=True), state_file=self.state, status_path=status,
                                 tailscale=None, now=lambda: 1100)
        by_name = {d["name"]: d for d in view["devices"]}
        self.assertTrue(by_name["phone"]["online"])
        self.assertFalse(by_name["laptop"]["online"])
        self.assertTrue(view["service"]["running"])
        self.assertEqual(view["wireguard"]["dashboard_url"], "http://10.77.0.1:8080")
        later = ra.dashboard_view(_cfg(), state_file=self.state, status_path=status, tailscale=None, now=lambda: 1000 + 600)
        self.assertFalse({d["name"]: d for d in later["devices"]}["phone"]["online"])
        text = json.dumps(view)
        st = ra.load_state(self.state)
        for secret in [st["wireguard"]["server_private_key"], *[d["preshared_key"] for d in st["devices"]]]:
            self.assertNotIn(secret, text, "the dashboard view carries no keys")

    def test_follow_applies_changes_and_writes_status(self) -> None:
        cfg_path = self.root / "cluster.json"
        save_config(_cfg(), cfg_path)
        status = self.root / "run" / "status.json"
        run = FakeRunner(up=False, outputs={("wg", "show", ra.INTERFACE, "dump"): (0, "PRIV\tPUB\t51820\toff\n")})
        stop = threading.Event()
        logs: list[str] = []

        def log(msg: str) -> None:
            logs.append(msg)
            stop.set()

        t = threading.Thread(target=ra.follow, args=(self.state, cfg_path, stop),
                             kwargs={"interval": 0.01, "conf_path": self.conf, "status_path": status, "run": run, "log": log})
        t.start()
        t.join(20.0)
        self.assertFalse(t.is_alive())
        self.assertTrue(self.conf.exists())
        self.assertTrue(status.exists())
        self.assertIn("restart of pcwg0", logs[0])

    def test_follow_reports_a_bad_file_once(self) -> None:
        cfg_path = self.root / "cluster.json"
        save_config(_cfg(), cfg_path)
        self.state.write_text("{not json", encoding="utf-8")
        stop = threading.Event()
        logs: list[str] = []
        run = FakeRunner()
        t = threading.Thread(target=ra.follow, args=(self.state, cfg_path, stop),
                             kwargs={"interval": 0.01, "conf_path": self.conf, "status_path": self.root / "s.json",
                                     "run": run, "log": logs.append})
        t.start()
        wait_until(lambda: logs, "the report")
        threading.Event().wait(0.1)  # about ten more looks
        stop.set()
        t.join(20.0)
        self.assertEqual(len(logs), 1, logs)
        self.assertIn("not applied", logs[0])
        self.assertFalse(self.conf.exists())

    def test_sync_unit(self) -> None:
        unit = ra.sync_unit(pc_path="/usr/bin/pc", config_path="/home/pi/cluster.json",
                            state_file="/home/pi/.phonecluster/remote_access.json")
        self.assertIn("ExecStart=/usr/bin/pc --config /home/pi/cluster.json remote sync --state /home/pi/.phonecluster/remote_access.json", unit)
        self.assertIn("RuntimeDirectory=phonecluster-remote", unit)
        self.assertIn("ProtectHome=read-only", unit)
        with self.assertRaises(ValueError):
            ra.sync_unit(pc_path="/usr/bin/pc; rm -rf /", config_path="/c", state_file="/s")


class TestTailscale(unittest.TestCase):
    def test_reads_status_serve_and_warns_about_funnel(self) -> None:
        status = json.dumps({"BackendState": "Running", "Self": {"DNSName": "pi.tail1234.ts.net.", "TailscaleIPs": ["100.64.0.7"]}})
        serve = json.dumps({"Web": {"pi.tail1234.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8080"}}}},
                            "AllowFunnel": {"pi.tail1234.ts.net:443": True}})
        run = FakeRunner(outputs={("tailscale", "status"): (0, status), ("tailscale", "serve"): (0, serve)})
        info = ra.tailscale_info(run=run, which=lambda _n: "/usr/bin/tailscale")
        self.assertEqual(info["dns_name"], "pi.tail1234.ts.net")
        self.assertTrue(info["running"])
        self.assertEqual(info["serve"], [{"url": "https://pi.tail1234.ts.net/", "proxy": "http://127.0.0.1:8080"}])
        self.assertEqual(info["funnel"], ["pi.tail1234.ts.net:443"])
        self.assertFalse(ra.tailscale_info(run=run, which=lambda _n: None)["installed"])
        self.assertEqual(ra.tailscale_serve_command(8080), ["tailscale", "serve", "--bg", "--https=443", "http://127.0.0.1:8080"])
        self.assertNotIn("funnel", " ".join(ra.tailscale_serve_command(8080)))


class TestCli(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        patch = mock.patch.dict(os.environ, {"HOME": str(self.root)})
        patch.start()
        self.addCleanup(patch.stop)
        os.environ.pop("SUDO_USER", None)
        self.cfg_path = self.root / "cluster.json"
        save_config(_cfg(), self.cfg_path)

    def run_pc(self, *argv: str) -> tuple[int, str]:
        from phonecluster.cli import main

        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            code = main(["--config", str(self.cfg_path), *argv])
        return code, out.getvalue()

    def test_setup_needs_dashboard_login_then_add_shows_a_qr_code(self) -> None:
        code, out = self.run_pc("remote")
        self.assertIn("not set up", out)
        code, out = self.run_pc("remote", "setup", "wireguard", "--endpoint", "myhome.duckdns.org")
        self.assertEqual(code, 2)
        self.assertIn("pc dashboard-login on", out)
        cfg = load_config(self.cfg_path)
        cfg.dashboard_require_auth = True
        save_config(cfg, self.cfg_path)
        code, out = self.run_pc("remote", "setup", "wireguard", "--endpoint", "myhome.duckdns.org")
        self.assertEqual(code, 0, out)
        self.assertIn("pc remote setup wireguard --apply", out)
        conf_file = self.root / "phone.conf"
        code, out = self.run_pc("remote", "add", "phone", "--out", str(conf_file))
        self.assertEqual(code, 0, out)
        self.assertIn("Scan with the WireGuard app", out)
        self.assertIn("▀", out)
        self.assertEqual(oct(conf_file.stat().st_mode & 0o777), "0o600")
        self.assertIn("Endpoint = myhome.duckdns.org:51820", conf_file.read_text(encoding="utf-8"))
        code, out = self.run_pc("remote", "status")
        self.assertIn("phone", out)
        self.assertIn("never connected", out)
        self.assertIn("http://10.77.0.1:8080", out)
        self.assertEqual(self.run_pc("remote", "remove", "phone")[0], 0)
        self.assertEqual(self.run_pc("remote", "remove", "phone")[0], 2)
        code, out = self.run_pc("remote", "off")
        self.assertIn("systemctl disable --now phonecluster-remote-sync.service", out)
        if os.geteuid() != 0:
            self.assertEqual(self.run_pc("remote", "off", "--apply")[0], 2, "--apply needs root")
        state = ra.load_state()
        state["mode"] = ""  # what `off --apply` leaves behind: keys kept, nothing shown as active
        ra.save_state(state)
        self.assertIsNone(ra.dashboard_view(load_config(self.cfg_path), tailscale=None)["wireguard"])
        self.assertIn("not set up", self.run_pc("remote", "status")[1])
        self.assertEqual(ra.wireguard_listen_port(), 0)

    def test_tailscale_setup_preview(self) -> None:
        cfg = load_config(self.cfg_path)
        cfg.dashboard_require_auth = True
        save_config(cfg, self.cfg_path)
        info = {"installed": True, "running": True, "dns_name": "pi.tail1234.ts.net", "ips": [], "serve": [], "funnel": []}
        with mock.patch.object(ra, "tailscale_info", return_value=info):
            code, out = self.run_pc("remote", "setup", "tailscale")
        self.assertEqual(code, 0, out)
        self.assertIn("sudo tailscale serve --bg --https=443 http://127.0.0.1:8080", out)
        with mock.patch.object(ra, "tailscale_info", return_value={**info, "running": False}):
            code, out = self.run_pc("remote", "setup", "tailscale")
        self.assertEqual(code, 1)
        self.assertIn("sudo tailscale up", out)

    def test_netguard_firewall_lets_the_tunnel_in(self) -> None:
        from phonecluster.netguard import build_firewall_guides

        cfg = load_config(self.cfg_path)
        host = {"lan_subnet": "192.168.1.0/24", "is_termux": False}
        guides = build_firewall_guides(cfg, host)
        self.assertIn('"pcwg0"', guides["nftables"])
        self.assertNotIn("udp dport 51820 accept", guides["nftables"])
        ra.setup_wireguard("myhome.duckdns.org", state_file=ra.default_state_file())
        guides = build_firewall_guides(cfg, host)
        self.assertIn("udp dport 51820 accept", guides["nftables"])
        self.assertIn("sudo ufw allow 51820/udp", guides["ufw"])


class TestDashboardApi(unittest.TestCase):
    def setUp(self) -> None:
        import urllib.request

        from phonecluster.dashboard import DashboardHTTPServer
        from phonecluster.master import MasterController

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        patch = mock.patch.dict(os.environ, {"HOME": str(root)})
        patch.start()
        self.addCleanup(patch.stop)
        tpatch = mock.patch.object(ra, "tailscale_info", return_value={"installed": False})
        tpatch.start()
        self.addCleanup(tpatch.stop)
        cfg_path = root / "cluster.json"
        save_config(ClusterConfig(cluster_name="ra", auth_token=TOKEN,
                                  nodes=[NodeConfig(id="pi", host="127.0.0.1", role="master")]), cfg_path)
        self.ctrl = MasterController(load_config(cfg_path))
        self.srv = DashboardHTTPServer(("127.0.0.1", 0), self.ctrl, config_path=cfg_path, enable_usb_watchdog=False,
                                       enable_transport_prober=False, enable_ingress=False, enable_alerts=False)
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def req(self, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
        import urllib.error
        import urllib.request

        data = json.dumps(body).encode() if body is not None else None
        headers = {"Authorization": f"Bearer {token or TOKEN}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        r = urllib.request.Request(f"http://127.0.0.1:{self.srv.server_address[1]}{path}", data=data, headers=headers,
                                   method="POST" if data is not None else "GET")
        try:
            with self.opener.open(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read() or b"{}")

    def test_card_data_and_adding_a_device_needs_login(self) -> None:
        code, view = self.req("/api/remote-access")
        self.assertEqual(code, 200, view)
        self.assertEqual((view["mode"], view["devices"], view["can_change"]), ("", [], False))
        self.assertEqual(self.req("/api/remote-access", token="wrong-token-wrong-token")[0], 401)
        ra.setup_wireguard("myhome.duckdns.org")
        code, out = self.req("/api/remote-access/add", {"name": "phone"})
        self.assertEqual(code, 403)
        self.assertIn("pc dashboard-login on", out["error"])
        self.ctrl.config.dashboard_require_auth = True
        code, out = self.req("/api/remote-access/add", {"name": "phone"})
        self.assertEqual(code, 200, out)
        self.assertEqual(out["device"]["ip"], "10.77.0.2")
        self.assertIn("PrivateKey = ", out["config"])
        self.assertTrue(out["qr_svg"].startswith("<svg"))
        self.assertNotIn("public_key", out["device"])
        code, view = self.req("/api/remote-access")
        self.assertEqual([d["name"] for d in view["devices"]], ["phone"])
        self.assertTrue(view["can_change"])
        self.assertNotIn("PrivateKey", json.dumps(view))
        self.assertEqual(self.req("/api/remote-access/add", {"name": "bad name"})[0], 400)
        self.assertEqual(self.req("/api/remote-access/remove", {"name": "phone"})[0], 200)
        self.assertEqual(self.req("/api/remote-access/remove", {"name": "phone"})[0], 404)


if __name__ == "__main__":
    unittest.main()
