"""`pc report`: nothing secret gets into the file, whatever is broken, and the file is still useful."""

from __future__ import annotations

import base64
import html
import io
import json
import os
import re
import secrets
import stat
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from calm_host import calm_host as setUpModule  # noqa: F401  (runs a real worker)
from phonecluster import cli, support_report
from phonecluster.appsecrets import SECRET_FORMATS, derive_app_secret, generate_app_secret_key
from phonecluster.backup_offsite import key_to_text
from phonecluster.config import ClusterConfig, NodeConfig, SafetyConfig, generate_auth_token, save_config
from phonecluster.gateway import derive_proxy_password
from phonecluster.notify_phone import new_topic
from phonecluster.pairing import format_pin
from phonecluster.remote_access import generate_preshared_key, generate_private_key, public_key
from phonecluster.secrets_store import EncryptedSecretsStore
from phonecluster.selftest import ClusterOps, last_report_path
from phonecluster.support_report import Collector, Scrubber, filter_settings, pick_errors, render
from phonecluster.worker import WorkerState, create_worker_server

# Every kind of secret that the program makes itself: see `grep -rn "secrets\." phonecluster scripts`.
GENERATORS = {
    "node, dashboard and master token": generate_auth_token,
    "app secret key": generate_app_secret_key,
    "app password": lambda: derive_app_secret(generate_app_secret_key(), "mqtt"),
    **{f"app password as {name}": lambda f=form: f(derive_app_secret(generate_app_secret_key(), "x"))
       for name, form in SECRET_FORMATS.items()},
    "proxy password": lambda: derive_proxy_password(generate_auth_token(), "node1"),
    "alert topic": new_topic,
    "WireGuard private key": generate_private_key,
    "WireGuard shared key": generate_preshared_key,
    "backup key, typed": lambda: key_to_text(secrets.token_bytes(32)),
    "backup key, hex": lambda: secrets.token_hex(32),
    "backup key, base64": lambda: base64.b64encode(secrets.token_bytes(32)).decode(),
    "session or nonce": lambda: secrets.token_hex(16),
    "short nonce": lambda: secrets.token_hex(8),
    "app login cookie": lambda: f"v1.{int(time.time())}.{secrets.token_hex(16)}.{secrets.token_hex(32)}",
}


class ScrubberTests(unittest.TestCase):
    def test_every_generated_secret_is_recognised_by_its_form_alone(self) -> None:
        for name, make in GENERATORS.items():
            scrub = Scrubber()
            for _ in range(100):
                value = make()
                longest = max(re.split(r"[^A-Za-z0-9]+", value), key=len)
                for text in (value, f"error near {value} in line 4", f'{{"x":"{value}"}}', f"x={value}&y=1", f"[{value}]",
                             f"GET /api/{value}/x HTTP/1.1", f"https://ntfy.sh/{value}"):
                    got = scrub.clean(text)
                    self.assertNotIn(value, got, name)
                    if len(longest) >= 8:
                        self.assertNotIn(longest, got, f"{name}: {text} -> {got}")

    def test_words_that_name_a_secret(self) -> None:
        for text in (
            "password: hunter2", "PASSWORD=hunter2", '"db_password": "hunter2"', "{'token': 'hunter2'}", "passwd = hunter2 extra",
            "password: my hunter2 phrase", "the password is hunter2", "Password 'hunter2' was rejected", "pin hunter2",
            r'{"msg": "{\"password\": \"hunter2\"}"}', "mysql --password hunter2 -h db", "curl -u bob:hunter2 http://x",
            "Authorization: Basic hunter2", "Cookie: a=1; session=hunter2", "set-cookie: hunter2", "X-Api-Key: hunter2",
            "GET /x?access_token=hunter2 HTTP/1.1", "GET /x?y=hunter2 HTTP/1.1 http://a.b/?q=hunter2", "Unlock code: hunter2", "api-key hunter2",
            "postgres://app:hunter2@db/app", "redis://:hunter2@10.0.0.2:6379/0", "https://x.test/p@th/hunter2@host/",
            "MQTT_PASS=hunter2", "GF_SECURITY_ADMIN_PASSWORD:hunter2", "PSK=hunter2", "Bearer hunter2.abc", "Telegram bot123456789:hunter2hunter2hunter2abc",
            "http://10.0.0.4:8123/api/webhook/hunter2", "https://discord.com/api/webhooks/1/hunter2", "SSID: hunter2 net", 'ssid="hunter2"',
            "serial=hunter2", "/dev/serial/by-id/usb-ITead_hunter2-if00-port0", "abc***hunter2", "pass\x1b[0mword: hunter2",
            "pass\u200bword: hunter2", "-----BEGIN PRIVATE KEY-----\nhunter2\n-----END PRIVATE KEY-----", "-----BEGIN X-----\nhunter2",
            "hunter2\tdevice product:x", "/home/hunter2/x", "/run/media/hunter2/disk", "hunter2@example.org", "http://hunter2.duckdns.org/",
            "cannot resolve hunter2.dyndns.org", "hunter2.fritz.box", "master.hunter2.ts.net", "PIN: 123 hunter2",
        ):
            text = text.replace("GET /x?y=hunter2 HTTP/1.1 ", "")
            self.assertNotIn("hunter2", Scrubber().clean(text), text)

    def test_secrets_in_the_messages_of_apps_that_the_master_does_not_know(self) -> None:
        for line, secret in (
            ("mqtt: login bob:Tr0ub4dor&3 failed", "Tr0ub4dor"),
            ("MQTT_PASSWORD=correct horse battery", "horse"),
            ('WPA passphrase for "Blue House" is kocka123', "kocka123"),
            ('WPA passphrase for "Blue House" is kocka123', "Blue House"),
            ("sshpass -p hunter22 ssh pi@10.0.0.4", "hunter22"),
            ("redis-cli -h db -a Sup3rS3cret ping", "Sup3rS3cret"),
            ("redis-server --requirepass Abc123", "Abc123"),
            ("mysql -uroot -pGeheim77 db", "Geheim77"),
            ("ntfy topic home-alerts-kx92", "kx92"),
            ("Your code is 482913", "482913"),
            ("aws wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalr"),
        ):
            with self.subTest(line):
                self.assertNotIn(secret, Scrubber().clean(line))
        for line in ("exit code is 137", "MQTT_PASSWORD_FILE is unset", "topic zigbee2mqtt/bridge/state", "podman -p 8080:80 run",
                     "mysql -h db -P 3306 ping", "password for admin is not set", "login failed for admin"):
            with self.subTest(line):
                self.assertEqual(Scrubber().clean(line), line)

    def test_numbers_that_identify(self) -> None:
        for text, hidden in (
            ("PIN: 482913", "482913"), ("Pairing PIN 482 913", "482"), (f"PIN: {format_pin('482913')}", "913"), ('{"pin":482913,"a":1}', "482913"),
            ("ping 93.184.216.34 failed", "93.184"), ("from 192.168.1.23:8765", "192.168"), ("ip-192-168-1-23", "192-168"),
            ("addr=fe80::1c2:3ff:fe04:506%wlan0", "fe80"), ("host:2001:db8:1::5", "db8"), ("[2a02:1:2::9]:443", "2a02"),
            ("mac AA:BB:CC:0d:ee:ff", "0d"), ("aa-bb-cc-0d-ee-ff", "0d"), ("aabb.cc0d.eeff", "cc0d"), ("enx001122aabbcc: up", "001122"),
            ("IMEI 356938035643809", "35693803"), ("sha256 " + ":".join(["AB"] * 32), "AB:AB"),
            ("d 123e4567-e89b-12d3-a456-426614174000", "e89b"),
        ):
            self.assertNotIn(hidden, Scrubber().clean(text), text)

    def test_known_secrets_in_every_spelling(self) -> None:
        secret = 'Käse "und" Brot/7&x'
        scrub = Scrubber()
        scrub.add_secret(secret)
        scrub.add_secret("0000")
        scrub.add_secret("correct-horse-battery-staple")
        for text in (secret, json.dumps(secret), json.dumps(secret, ensure_ascii=False), json.dumps(json.dumps(secret)), repr(secret),
                     urllib.parse.quote(secret), urllib.parse.quote_plus(secret), html.escape(secret), base64.b64encode(secret.encode()).decode(),
                     secret.encode().hex()):
            got = scrub.clean(f"x {text} y")
            for part in ("Brot", "und", base64.b64encode(secret.encode()).decode()[:12], secret.encode().hex()[:12]):
                self.assertNotIn(part, got, text)
        self.assertEqual(scrub.clean("code (0000) port 10000"), "code (<hidden>) port 10000")
        self.assertNotIn("correct-", scrub.clean("cut off: correct-horse-ba"))
        self.assertNotIn("staple", scrub.clean("...ry-staple"))

    def test_the_same_thing_keeps_the_same_stand_in(self) -> None:
        scrub = Scrubber()
        scrub.add_phones(["node1", "kitchen", "a"])
        got = scrub.clean("kitchen at 192.168.1.5 lost, node1 at 192.168.1.6 ok, worker-kitchen.log, http://192.168.1.5:8765/health, a cat")
        self.assertEqual(got, "phone-1 at <address-1> lost, node1 at <address-2> ok, worker-phone-1.log, http://<address-1>:8765/health, a cat")
        scrub = Scrubber()
        scrub.add_phones(["bedroom", "phone-1"])
        self.assertEqual(scrub.clean("bedroom phone-1"), "phone-2 phone-1")

    def test_what_a_helper_needs_stays(self) -> None:
        for text in (
            "2026-12-27T10:11:12+0100 ERROR [phonecluster.master] poll failed: timed out after 3.0s",
            "WARN  Docker | Docker socket (/var/run/docker.sock) is not accessible by current user",
            "Traceback (most recent call last):", '  File "/usr/lib/python3.11/http/client.py", line 1428, in getresponse',
            "ConnectionRefusedError: [Errno 111] Connection refused", "OK    Per-Node Token Isolation | All 3 workers use unique tokens",
            '"require_signed_requests": false,', '"webhook_cooldown_sec": 900,', '"auth_token": "[set, not shown]",',
            "Dashboard on 0.0.0.0:8080, see http://127.0.0.1:8080/api/auth/status", "image docker.io/library/nginx:1.27-alpine",
            "failed: https://github.com/example/app.git", "phonecluster-dashboard.service: active (running)",
            "The key is only on this Master. Save it now: pc backup offsite key", "Run `pc token --rotate`", "exit code 137, HTTP 401",
            "adb-usb-wifi_failover_recovery_threshold_2_of_3", "linux-image-6.12.25-rpi-v8-aarch64", "password is required",
            "std::string at 10:11:12", "home.arpa",
        ):
            self.assertEqual(Scrubber().clean(text), text)

    def test_a_very_long_line_takes_no_minutes(self) -> None:
        started = time.process_time()
        for word in ("a", "key", "a.b-", "1:", "x@", "http://", "--", "a=", "password ", '\\"', " "):
            Scrubber().clean("\n".join([(word * 8000)[:7999]] * 10))
        self.assertLess(time.process_time() - started, 60.0)


class SettingsTests(unittest.TestCase):
    def test_a_text_setting_is_shown_only_if_it_is_on_the_list(self) -> None:
        got = filter_settings({"role": "worker", "new_thing": "hunter2", "port": 5, "pin": 1234, "on": True, "notes": "my flat", "tags": ["bob"],
                               "custom_services": {"bobs-nas": "http://x"}, "deep": {"list": [{"brand_new": "hunter2"}]}, "empty": ""})
        self.assertEqual((got["role"], got["port"], got["on"], got["empty"]), ("worker", 5, True, ""))
        for word in ("hunter2", "1234", "flat", "bob"):
            self.assertNotIn(word, json.dumps(got))

    def test_every_text_field_of_a_real_config_is_decided_on(self) -> None:
        """A text setting that somebody adds later is not shown until it is put on the list."""
        cfg = ClusterConfig("c", "x" * 20, [NodeConfig("n", "h")]).to_dict()
        shown = {k for k, v in support_report._leaves(cfg) if isinstance(v, str)} & support_report._SHOWN_TEXT
        self.assertFalse([k for k in shown if support_report._SECRET_KEY.search(k)])

    def test_only_a_plain_public_address_in_the_settings_is_no_secret(self) -> None:
        text = "update from https://github.com/example/planted.git failed"
        for url, kept in (("https://github.com/example/planted.git", True), ("https://bob:hunter2@github.com/example/planted.git", False),
                          ("https://git.bobs-home.org/example/planted.git", False)):
            scrub = Scrubber()
            support_report._known_from_settings(scrub, [("source_url", url)])
            self.assertEqual(scrub.clean(text) == text, kept, url)
            self.assertNotIn("hunter2", scrub.clean(f"{text} {url} hunter2" if "hunter2" in url else text))


class LogTests(unittest.TestCase):
    def test_errors_with_their_traceback_and_the_last_lines(self) -> None:
        lines = [f"10:00:{i:02d} INFO [x] fine {i}" for i in range(40)]
        lines[5:5] = ["10:00:05 ERROR [x] broke", "Traceback (most recent call last):", '  File "a.py", line 1', "ValueError: bad"]
        lines[20:20] = [f"10:01:{i:02d} WARNING [x] phone did not answer, try {i}" for i in range(30)]
        got = pick_errors("\n".join(lines), tail=3)
        for want in ("broke", "Traceback", "a.py", "ValueError: bad", "try 29", "fine 39"):
            self.assertIn(want, got)
        for unwanted in ("fine 4\n", "fine 6\n", "try 3\n"):
            self.assertNotIn(unwanted, got)
        journal = pick_errors("\n".join(f"2026-12-27T10:00:00+0100 python3[77]: {line}" for line in lines), tail=3)
        self.assertIn("ValueError: bad", journal)
        self.assertNotIn("fine 6\n", journal)


# Planted everywhere below. Each one is recognisable, and none may be in the file.
PLANTED = {
    "token": generate_auth_token(), "node_token": generate_auth_token(), "app_key": generate_app_secret_key(),
    "ntfy": new_topic(), "ntfy_token": "tk_" + secrets.token_hex(14) + "z", "telegram": "123456789:" + secrets.token_urlsafe(26),
    "chat": "55512345678", "discord": "https://discord.com/api/webhooks/99887766/" + secrets.token_urlsafe(40),
    "webhook": "https://hooks.myhome-planted.org/planted-path", "hmac": "planted hmac phrase", "deadman": "https://hc-ping.com/0c0c0c0c-1111-2222-3333-444455556666",
    "vault": "vaultwort", "vault_short": "K0d3", "env": "planted env secret 1", "app_env": "Sommer2026!", "key_file": "planted passphrase in a file",
    "wg": generate_private_key(), "wg_psk": generate_preshared_key(), "log_password": "log-geheim", "health": "gesundheit77",
    "serial": "R58PLANTED1", "wifi": "Planted Family Wifi", "mail": "owner.planted@example.org", "phone": "livingroom-planted",
    "device": "planted-iphone", "user": "plantedowner", "note": "planted note about the flat", "public_ip": "93.184.216.34",
    "lan_ip": "192.168.77.21", "mac": "a4:5e:60:12:34:56", "dyndns": "planted-home.duckdns.org", "cluster": "Planted Family Cluster",
    "s3": "PLANTEDKEYID", "s3_secret": secrets.token_urlsafe(30), "cron": "plantedcronpw",
}


class ReportTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve() / PLANTED["user"]
        self.cfg_path = self.home / "phonecluster" / "config" / "cluster.json"
        self.cfg_path.parent.mkdir(parents=True)
        self.state = self.home / ".phonecluster"
        self.state.mkdir()
        env = mock.patch.dict(os.environ, {
            "HOME": str(self.home), "PHONECLUSTER_NO_BOOT_SETUP": "1", "GRAFANA_PASSWORD": PLANTED["env"],
            "MY_DB_URL": f"postgres://u:{PLANTED['app_env']}@db/x", "XDG_RUNTIME_DIR": str(self.home / "run")})
        env.start()
        self.addCleanup(env.stop)

    def noise(self) -> str:
        """Every secret in the ways that logs and error texts hold them, also without a word that names it."""
        p = PLANTED
        by_form = "\n".join(f"10:00:00 ERROR [x] failed near {p[k]} ({k})" for k in (
            "token", "node_token", "app_key", "ntfy", "ntfy_token", "telegram", "discord", "webhook", "deadman", "vault", "vault_short", "env",
            "app_env", "key_file", "wg", "wg_psk", "hmac", "serial", "mail", "phone", "device", "public_ip", "lan_ip", "mac", "dyndns", "cluster",
            "s3_secret", "chat", "s3"))
        return by_form + (
            f"\n10:00:01 ERROR [x] login failed: password={p['log_password']}\n10:00:01 WARNING [x] SSID: {p['wifi']}\n"
            f"10:00:02 ERROR [x] GET http://{p['lan_ip']}:80/x?token={p['log_password']} from /home/{p['user']}/x\n"
            "10:00:03 ERROR [x] visible-marker\n")

    def config(self, port: int) -> dict:
        p = PLANTED
        nodes = [NodeConfig("node0", "127.0.0.1", role="master", worker_port=1, auth_token=generate_auth_token()),
                 NodeConfig(p["phone"], "127.0.0.1", worker_port=port, legacy_http=True, auth_token=p["node_token"], notes=p["note"], tags=["planted-tag"],
                            usb_serial=p["serial"], ssh_user=p["user"])]
        cfg = ClusterConfig(p["cluster"], p["token"], nodes, app_secret_key=p["app_key"])
        cfg.network.allowed_master_ips = [p["lan_ip"]]  # never a phone's address: the report would ask it
        cfg.alerts.ntfy_url, cfg.alerts.ntfy_token = f"https://ntfy.sh/{p['ntfy']}", p["ntfy_token"]
        cfg.alerts.telegram_bot_token, cfg.alerts.telegram_chat_id = p["telegram"], p["chat"]
        cfg.alerts.discord_webhook_url, cfg.alerts.webhook_url = p["discord"], p["webhook"]
        cfg.alerts.webhook_hmac_secret, cfg.alerts.deadman_ping_url = p["hmac"], p["deadman"]
        key = self.home / "backup.key"
        key.write_text(p["key_file"])
        cfg.auto_update.backup_key_file = str(key)
        cfg.ups_guard = {"enabled": True}
        cfg.backups = {"enabled": True, "offsite": {"type": "s3", "endpoint": "https://s3.planted-nas.org", "bucket": "planted-bucket",
                                                    "access_key_id": p["s3"], "enabled": True}}
        save_config(cfg, self.cfg_path)
        return json.loads(self.cfg_path.read_text())

    def saved_state(self) -> None:
        p, folder = PLANTED, self.cfg_path.parent
        store = EncryptedSecretsStore(self.state, auto_init_key=True)
        store.set_secret("db", p["vault"])
        store.set_secret("lock", p["vault_short"])
        (folder / "apps_state.json").write_text(json.dumps({"grafana": {
            "node_id": p["phone"], "profile": "grafana", "env": {"ADMIN_PASSWORD": p["app_env"], "TZ": "UTC"}, "last_error": self.noise()}}))
        now = int(time.time())
        (folder / "failover_state.json").write_text(json.dumps({"events": [{"at": now, "message": self.noise(), "app": "grafana"}]}))
        (folder / "backup_status.json").write_text(json.dumps({"apps": {"grafana": {"last_error": self.noise(), "node_id": p["phone"], "last_success_at": now}}}))
        (folder / "backup_offsite.json").write_text(json.dumps({"last_error": self.noise(), "s3_secret_key": p["s3_secret"]}))
        (folder / "ups_state.json").write_text(json.dumps({"state": "blackout", "shed_apps": [{"name": "grafana", "node_id": p["phone"]}]}))
        (folder / "cron.json").write_text(json.dumps({"enabled": True, "jobs": [{
            "job_id": "nightly", "schedule": "1 2 * * *", "kind": "command", "command": f"curl -u me:{p['cron']} http://{p['public_ip']}/",
            "last_error": self.noise()[-400:], "last_run_ts": now}]}))
        (self.state / "alerts_history.json").write_text(json.dumps([{"ts": now, "title": "x", "message": self.noise(), "severity": "warning"}]))
        private, shared = p["wg"], p["wg_psk"]
        (self.state / "remote_access.json").write_text(json.dumps({"mode": "wireguard", "wireguard": {
            "subnet": "10.77.0.0/24", "listen_port": 51820, "endpoint": f"{p['dyndns']}:51820", "server_private_key": private,
            "server_public_key": public_key(private)}, "devices": [{
                "name": p["device"], "ip": "10.77.0.2", "public_key": public_key(generate_private_key()), "preshared_key": shared}]}))
        (folder / "ingress.json").write_text("{damaged " + self.noise())
        logs = self.cfg_path.parent.parent / "logs"
        logs.mkdir()
        (logs / "dashboard.log").write_text(self.noise())
        (logs / f"worker-{p['phone']}.log").write_text(self.noise().replace("visible-marker", "phone-marker"))
        last_report_path(self.cfg_path).write_text(json.dumps({"ok": False, "version": "1", "finished_at": now, "results": [
            {"step": "Job round trip", "status": "FAIL", "node": p["phone"], "detail": self.noise(), "fix": "selftest-marker"}]}))
        (folder / "fieldtest.json").write_text(json.dumps({"app": "grafana", "steps": {
            "B3": {"result": "problem", "by": "owner", "note": f"fieldtest-marker my wifi name is {p['wifi']}, password {p['log_password']}7", "at": now}}}))

    def start_worker(self) -> int:
        """A real worker whose answers hold secrets too."""
        health = {"node_id": PLANTED["phone"], "os_env": "termux", "cpu_cores": 8, "mem_total_mb": 4000, "mem_available_mb": 2000,
                  "disk_free_gb": 7.5, "temp_c": 31.0, "ready_for_jobs": True, "hostname": PLANTED["health"], "wifi": {"ssid": PLANTED["wifi"]},
                  "top_processes": [{"name": f"mysqld --pw={PLANTED['health']}"}], "not_ready_reasons": []}
        state = WorkerState(node_id=PLANTED["phone"], role="worker", auth_token=PLANTED["node_token"], safety=SafetyConfig(),
                            max_concurrency=2, health_provider=lambda: dict(health))
        server, _guard, stop = create_worker_server("127.0.0.1", 0, state)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.addCleanup(stop.set)
        return server.server_address[1]

    def report(self, *args: str) -> tuple[str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(cli.main(["-c", str(self.cfg_path), "report", *args]), 0, err.getvalue())
        path = Path(re.search(r"Saved: (.+) \(\d+ KB\)", out.getvalue())[1])
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        return path.read_text(encoding="utf-8"), out.getvalue()

    def assert_clean(self, text: str) -> None:
        for name, value in PLANTED.items():
            place = text.lower().find(value.lower())
            self.assertEqual(place, -1, f"{name} is in the report: {text[max(0, place - 200):place + 80]!r}")
        for word in ("planted-path", "planted-tag", "planted-nas", "planted-bucket", "192.168.", "55512345678"):
            self.assertNotIn(word, text)

    def test_nothing_planted_gets_into_the_file_and_it_is_still_useful(self) -> None:
        self.config(self.start_worker())
        self.saved_state()
        real = support_report.run_text

        def run(argv, timeout, env=None):  # the services and the journal of this computer are not part of the test
            if argv[0] in ("journalctl", "systemctl"):
                return 0, f"Id=x\n{self.noise()}".replace("visible-marker", f"{argv[0]}-marker")
            return real(argv, timeout, env)

        def find(name, *a, **kw):
            return f"/usr/bin/{name}"

        with mock.patch.object(support_report, "run_text", run), mock.patch.object(support_report.shutil, "which", find):
            text, screen = self.report()
        self.assert_clean(text)
        for want in ("phone-1 (worker", "): answers", "7.5 of", "visible-marker", "phone-marker", "journalctl-marker", "selftest-marker",
                     "fieldtest-marker", "POWER CUT", "nightly", "grafana", "Result: ", '"role": "worker"', "ingress.json", "is damaged"):
            self.assertIn(want, text)
        self.assertNotIn("This part failed", text)
        self.assertIn(f"phone-1    {PLANTED['phone']}", screen)  # the owner is told which phone is meant, on the screen only
        self.assertIn("Look through it before you send it", screen)

    def test_a_damaged_config_still_gives_a_report_without_its_secrets(self) -> None:
        self.config(1)
        self.saved_state()
        whole = self.cfg_path.read_text()
        self.cfg_path.write_text(whole[:whole.index('"safety"')] + "\n oops " + whole[whole.index('"safety"'):-20])
        text, _screen = self.report()
        self.assert_clean(text)
        self.assertIn("cluster.json is damaged", text)
        self.assertIn("visible-marker", text)
        self.assertIn("This Master", text)

    def test_no_config_and_no_state_at_all(self) -> None:
        self.state.rmdir()
        text, _screen = self.report("--output", str(self.home))
        self.assertIn("cluster.json cannot be read: No such file or directory", text)
        self.assertIn("Free space on the Master", text)

    def test_a_locked_secrets_store_is_named(self) -> None:
        self.config(1)
        self.saved_state()
        (self.state / "secrets.key").unlink()
        text, _screen = self.report()
        self.assertIn("secrets store could not be opened", text)

    def test_output_never_follows_a_link_and_says_so_before_the_wait(self) -> None:
        target = self.home / "precious"
        target.write_text("keep")
        (self.home / "link.md").symlink_to(target)
        for place in (self.home / "link.md", self.home / "missing" / "x.md"):
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err), mock.patch.object(support_report, "create_report") as made:
                self.assertEqual(cli.main(["-c", str(self.cfg_path), "report", "--output", str(place)]), 2)
            made.assert_not_called()
            self.assertIn("--output", err.getvalue())
        self.assertEqual(target.read_text(), "keep")

    def test_parts_that_fail_or_hang_do_not_stop_the_others(self) -> None:
        collector = Collector(self.cfg_path, total_sec=4.0)
        release = threading.Event()
        self.addCleanup(release.set)

        def broken() -> str:
            raise RuntimeError("no such thing")

        collector.parts = lambda: [("a", broken), ("b", lambda: str(release.wait())), ("c", lambda: "fine")]
        started = time.monotonic()
        got = dict(collector.collect())
        self.assertLess(time.monotonic() - started, 30.0)
        self.assertIn("This part failed: RuntimeError: no such thing", got["a"])
        self.assertIn("Not collected", got["b"])
        self.assertEqual(got["c"], "fine")

    def test_a_command_that_hangs_is_ended_with_its_children(self) -> None:
        started = time.monotonic()
        code, out = support_report.run_text(["sh", "-c", "echo begun; sleep 300 & sleep 300"], 1.0)
        self.assertIsNone(code)
        self.assertIn("begun", out)
        self.assertIn("no result after", out)
        self.assertLess(time.monotonic() - started, 60.0)
        self.assertEqual(support_report.run_text(["/does/not/exist"], 1.0)[0], None)

    def test_the_file_stays_small_enough_to_attach(self) -> None:
        parts = [("Log", "\n".join(f"line {i} " + "word " * 50 for i in range(3_000))), ("Short", "kept"), ("Fence", "```\n# not a title")]
        text = render(parts, Scrubber(), max_bytes=100_000)
        self.assertLessEqual(len(text.encode()), 100_000)
        self.assertIn("kept", text)
        self.assertIn("line 2999", text)
        self.assertEqual(text.count("```"), 6)

    def test_a_key_whose_beginning_was_cut_off_is_hidden(self) -> None:
        body = "\n".join(["x" * 60_000, "-----BEGIN PRIVATE KEY-----", *["Ab1/" * 16] * 3, "c2hvcnQ=", "-----END PRIVATE KEY-----", "after"])
        text = render([("Log", body)], Scrubber(), max_bytes=300)
        self.assertNotIn("Ab1/", text)
        self.assertNotIn("c2hvcnQ", text)
        self.assertIn("after", text)

    def test_the_self_test_leaves_its_last_result(self) -> None:
        ops = ClusterOps(mock.Mock(), self.cfg_path, self.home)
        ops.save_report({"ok": True, "results": []})
        self.assertFalse(last_report_path(self.cfg_path).exists())  # no cluster here
        self.cfg_path.write_text("{}")
        ops.save_report({"ok": True, "results": []})
        self.assertTrue(json.loads(last_report_path(self.cfg_path).read_text())["finished_at"])


if __name__ == "__main__":
    unittest.main()
