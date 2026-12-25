"""The dashboard's split dialogs and its cluster map: the endpoints behind them. Nothing outside loopback is contacted."""

from __future__ import annotations

import ast
import http.client
import io
import json
import re
import socket
import ssl
import threading
import time
import unittest
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import auth, dashboard, model_split, split_plans, topology
from phonecluster.app_split import split_compose, write_split
from phonecluster.apps import AppCatalog
from phonecluster.compose_import import ComposeError, parse_compose
from phonecluster.config import NodeConfig, save_config
from phonecluster.pin_updates import HttpClient, SourceError, _NoRedirect
from tests import test_app_split, test_model_split, test_shared_stacks

ROOT = Path(__file__).resolve().parents[1]
SHOP = test_app_split.SHOP
MODEL_URL = "https://huggingface.co/some/model/resolve/main/Tiny-Chat.Q4.gguf"
MODEL = {"pinned_url": MODEL_URL, "sha256": "a" * 64, "source": MODEL_URL}
ARM = {"arm64": True, "ports": [], "user": "", "home": "", "volumes": []}


class Server(test_shared_stacks.Cluster):
    """Three fake phones, a catalog in a temporary folder and a dashboard on loopback."""

    def setUp(self) -> None:
        super().setUp()
        self.dir = self.path.parent
        (self.dir / "apps").mkdir()
        self.apps.catalog = AppCatalog(apps_dir=self.dir / "apps")
        self.free = {"p1": 3000, "p2": 2500, "p3": 2000}
        self.server = dashboard.DashboardHTTPServer(
            ("127.0.0.1", 0), self.ctrl, config_path=self.path, enable_pairing_beacon=False, enable_usb_watchdog=False,
            enable_transport_prober=False, enable_ingress=False, enable_alerts=False)
        self.patch(self.server.ingress_manager, "expose", return_value={})  # no port of the test machine is opened
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.inspected: list[str] = []
        patcher = mock.patch.object(split_plans, "inspect_image", side_effect=lambda image, http: self.inspected.append(image) or dict(ARM))
        patcher.start()
        self.addCleanup(patcher.stop)

    def health(self, node: NodeConfig):
        snap = super().health(node)
        if snap.online:
            snap.health.update(mem_total_mb=4000, cpu_cores=8, arch="aarch64", ready_for_jobs=True)
        else:
            snap.unreachable = True
        return snap

    def worker(self, node, method, path, payload=None, **more):
        code, data = super().worker(node, method, path, payload, **more)
        for guard, port in zip(data.get("service", {}).get("port_guards", []), [p for p in (payload or {}).get("ports", []) if p.get("allow_from")]):
            guard["port"] = port["expose"] or port["internal"]
        return code, data

    def ask(self, method: str, path: str, body=None, token: str | None = None, **headers: str) -> tuple[int, dict, str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=30)
        self.addCleanup(conn.close)
        token = self.cfg.auth_token if token is None else token
        raw = body if isinstance(body, bytes) else None if body is None else json.dumps(body).encode()
        conn.request(method, path, raw, {"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {}),
                                         **{k.replace("_", "-"): v for k, v in headers.items()}})
        resp = conn.getresponse()
        text = resp.read().decode()
        return resp.status, json.loads(text), text

    def split(self, status: int = 200, **body) -> dict:
        got, data, self.text = self.ask("POST", "/api/apps/split-compose", {"mode": "preview", **body})
        self.assertEqual(got, status, data)
        return data

    def model(self, status: int = 200, **body) -> dict:
        got, data, self.text = self.ask("POST", "/api/apps/split-model", {"mode": "preview", **body})
        self.assertEqual(got, status, data)
        return data

    def files(self) -> dict[str, bytes]:
        return {str(p.relative_to(self.dir)): p.read_bytes() for p in self.dir.rglob("*") if p.is_file()}


class GuardTests(Server):
    PATHS = ("/api/apps/split-compose", "/api/apps/split-model")

    def test_login_origin_and_size(self) -> None:
        for path in self.PATHS:
            with self.subTest(path):
                self.assertEqual(self.ask("POST", path, {}, token="")[0], 401)
                self.assertEqual(self.ask("POST", path, {}, token="wrong-token-0123456789")[0], 401)
                self.assertEqual(self.ask("POST", path, {}, Origin="https://evil.example")[0], 403)
                self.assertEqual(self.ask("POST", path, {}, Sec_Fetch_Site="cross-site")[0], 403)
                self.assertEqual(self.ask("GET", path)[0], 404)
        self.assertEqual(self.ask("POST", self.PATHS[1], {"url": "x" * 20_000})[0], 413)
        self.assertEqual(self.ask("GET", "/api/topology", token="")[0], 401)
        self.assertEqual(self.sent, [])

    def test_the_compose_file_has_the_same_limit_as_on_the_command_line(self) -> None:
        self.split(413, compose="#" * (256 * 1024 + 1))
        self.split(413, compose=SHOP, env="#" * (64 * 1024 + 1))

    def test_wrong_types_are_refused(self) -> None:
        for body in ({"compose": 5}, {"compose": ""}, {"compose": SHOP, "env": []}, {"compose": SHOP, "skip": "web"}, {"compose": SHOP, "memory": {"web": True}},
                     {"compose": SHOP, "memory": {"web": 10}}, {"compose": SHOP, "own_folders": "yes"}, {"compose": SHOP, "mode": "run"},
                     {"mode": "deploy"}, {"mode": "save", "plan_id": 5}, {"mode": "save", "plan_id": "x", "overwrite": 1}):
            with self.subTest(body):
                self.assertIn("error", self.split(400, **{"name": "shop", **body}))
        for body in ({}, {"url": 5}, {"url": MODEL_URL, "ctx": "2048"}, {"url": MODEL_URL, "ctx": True}, {"url": MODEL_URL, "sha256": "abc"}):
            with self.subTest(body):
                self.assertIn("error", self.model(400, **body))


class ComposeTests(Server):
    def test_the_preview_tells_everything_and_changes_nothing(self) -> None:
        before = self.files()
        plan = self.split(compose=SHOP, name="shop", memory={"web": 1500})
        self.assertEqual(self.files(), before)
        self.assertEqual(self.sent, [])
        parts = {p["service"]: p for p in plan["parts"]}
        self.assertEqual(set(parts), {"web", "worker", "db", "cache"})
        self.assertEqual((parts["web"]["need_mb"], parts["web"]["node_id"], parts["web"]["free_mb"], parts["web"]["fits"]), (1500, "p1", 3000, True))
        self.assertIn("shop-db", parts["web"]["connects_to"])
        self.assertEqual(parts["db"]["logins"], ["POSTGRES_PASSWORD"])
        self.assertTrue(parts["cache"]["ports"][0]["inside_only"])
        self.assertFalse(parts["web"]["ports"][0]["inside_only"])
        self.assertEqual((plan["deploy"], plan["exists"], plan["fits"]), ("shop-stack", [], True))
        self.assertEqual(sorted(self.inspected), sorted(["example/shop:1.0", "example/shop:1.0", "postgres:16", "redis:7"]))

    def test_no_answer_holds_a_password(self) -> None:
        env = "DB_PASS=hunter2hunter2\nMAIL_URL=smtp://me:mailsecret@mail.example\nTAG=16\n"
        text = SHOP.replace("s3cret", "${DB_PASS}").replace("postgres:16", "postgres:${TAG}") + "\n"
        plan = self.split(compose=text.replace('command: ["work"]', 'command: ["work", "--key=${DB_PASS}"]'), env=env, name="shop")
        self.assertIn("password is also written in a command", self.text)
        self.assertEqual(next(p["image"] for p in plan["parts"] if p["service"] == "db"), "postgres:16")
        answers = [self.text]
        self.split(400, compose=text.replace("image: redis:7", "image: '${DB_PASS}'\n    build: ."), env=env, name="shop")
        answers.append(self.text)
        for broken in ("services:\n  web:\n    environment:\n      PASS hunter2hunter2\n", "services:\n web:\n   hunter2hunter2\n  x: [a\n",
                       "services:\n  web:\n    image: a:1\n    command: \"it's hunter2hunter2\"\n"):
            self.split(400, compose=broken, name="shop")
            answers.append(self.text)
        with mock.patch.object(split_plans, "inspect_image", side_effect=SourceError("no hunter2hunter2 here")):
            self.split(compose=text, env=env, name="shop")
            answers.append(self.text)
        done = self.split(mode="deploy", plan_id=plan["plan_id"])
        self.assertTrue(done["started"])
        answers.append(self.text)
        answers.append(self.ask("GET", "/api/topology")[2])
        for answer in answers:
            for secret in ("hunter2hunter2", "mailsecret", self.cfg.app_secret_key or "no key"):
                self.assertNotIn(secret, answer)

    def test_no_option_of_the_command_line_is_mentioned(self) -> None:
        folder = "\n    volumes: ['share:/data', './app.conf:/etc/app.conf']"
        text = SHOP.replace("image: redis:7", "image: redis:7" + folder).replace('command: ["work"]', 'command: ["work"]' + folder)
        refused = self.split(400, compose=text, name="shop")
        self.assertEqual(refused["fixes"], ["own_folders", "skip_files"])
        self.assertEqual(refused["services"], ["web", "worker", "db", "cache"])
        texts = [self.text]
        self.split(400, compose=SHOP.replace("image: redis:7", "build: ."), name="shop")
        self.assertIn("leave it out", self.text)
        texts.append(self.text)
        self.split(400, compose=SHOP, name="")
        texts.append(self.text)
        self.split(compose=text + "\n", name="shop", own_folders=True, skip_files=True)
        texts.append(self.text)
        self.split(compose="services:\n  a: {image: 'x/a:1', environment: ['HOME_URL', 'B=${B}']}\n", name="shop")
        self.assertIn(".env text", self.text)
        texts.append(self.text)
        for answer in texts:
            self.assertIsNone(re.search(r"(?<![\w-])--[a-z]|pc apps", answer), answer)

    def test_files_named_in_the_yaml_are_reported_and_never_opened(self) -> None:
        text = """services:
  web:
    image: x/web:1
    env_file: [.env, /etc/passwd, ../up.env]
    ports: ["8000:8000"]
"""
        real_open, opened = Path.open, []
        with mock.patch.object(Path, "read_text", side_effect=lambda p, *a, **k: opened.append(str(p)) or "", autospec=True), \
                mock.patch.object(Path, "open", side_effect=lambda p, *a, **k: opened.append(str(p)) or real_open(p, *a, **k), autospec=True):
            plan = self.split(compose=text, name="one")
        self.assertFalse([p for p in opened if "passwd" in p or p.endswith(".env")])
        for name in ("web: .env", "/etc/passwd", "../up.env"):
            self.assertIn(name, "\n".join(plan["warnings"]))
        plan = self.split(compose=text, name="one", env="API_KEY=abcdef123\nMODE=x")
        self.assertNotIn("web: .env was not read", "\n".join(plan["warnings"]))
        self.assertEqual(plan["parts"][0]["logins"], ["API_KEY"], "the pasted text takes the place of .env")

    def test_leaving_out_a_part(self) -> None:
        plan = self.split(compose=SHOP.replace("image: redis:7", "build: ."), name="shop", skip=["cache"], memory={"cache": 500})
        self.assertEqual([p["service"] for p in plan["parts"]], ["db", "web", "worker"])
        self.assertEqual(plan["services"], ["web", "worker", "db", "cache"])

    def test_confirm_starts_what_was_shown(self) -> None:
        plan = self.split(compose=SHOP, name="shop")
        shown = {p["app"]: p["node_id"] for p in plan["parts"]}
        order = sorted(self.free, key=self.free.get)
        self.free = {n: 2900 - 10 * i for i, n in enumerate(order)}  # others would win now, but the plan still works
        self.inspected.clear()
        done = self.split(mode="deploy", plan_id=plan["plan_id"])
        self.assertEqual({a: n for n, a, _ in self.sent}, shown)
        self.assertEqual({s["name"]: s["node_id"] for s in done["services"]}, shown)
        self.assertEqual((done["saved"], self.inspected), (5, []))
        saved = json.loads((self.dir / "apps/custom/shop-stack.json").read_text())
        self.assertTrue(all(not s.get("node") for s in saved["services"]), "a later start may choose other phones")
        self.assertEqual(self.split(409, mode="deploy", plan_id=plan["plan_id"])["code"], "plan_unknown")

    def test_a_plan_that_no_longer_works_is_shown_again_and_nothing_starts(self) -> None:
        plan = self.split(compose=SHOP, name="shop", memory={"web": 2800})
        self.assertEqual(next(p["node_id"] for p in plan["parts"] if p["service"] == "web"), "p1")
        before = self.files()
        self.free = {"p1": 1500, "p2": 3500, "p3": 2000}
        changed = self.split(409, mode="deploy", plan_id=plan["plan_id"])
        self.assertEqual(changed["code"], "plan_changed")
        self.assertEqual((self.sent, self.files()), ([], before))
        new = changed["plan"]
        self.assertEqual(next(p["node_id"] for p in new["parts"] if p["service"] == "web"), "p2")
        self.assertTrue(self.split(mode="deploy", plan_id=new["plan_id"])["started"])
        self.assertIn(("p2", "shop-web"), [s[:2] for s in self.sent])

    def test_nothing_starts_without_room(self) -> None:
        plan = self.split(compose=SHOP, name="shop", memory={"web": 5000})
        self.assertFalse(plan["fits"])
        web = next(p for p in plan["parts"] if p["service"] == "web")
        self.assertEqual((web["node_id"], web["problem"]), (None, "No phone has 5000 MB free for it."))
        self.assertEqual(self.split(409, mode="deploy", plan_id=plan["plan_id"])["code"], "no_room")
        self.assertFalse((self.dir / "apps/custom").exists())
        self.assertFalse(self.split(mode="save", plan_id=plan["plan_id"])["started"])
        self.assertTrue((self.dir / "apps/custom/shop-stack.json").is_file())

    def test_parts_on_one_phone_share_its_memory(self) -> None:
        self.off = {"p2", "p3"}
        plan = self.split(compose=SHOP, name="shop", memory={"web": 1400, "worker": 1400, "db": 1400, "cache": 100})
        self.assertFalse(plan["fits"])
        self.assertEqual(sum(p["fits"] for p in plan["parts"]), 3)

    def test_a_second_click_does_nothing(self) -> None:
        plan = self.split(compose=SHOP, name="shop")
        go, inside = threading.Event(), threading.Event()
        real = self.apps.deploy

        def slow(*args, **kwargs):
            inside.set()
            go.wait(10)
            return real(*args, **kwargs)

        first: list = []
        with mock.patch.object(self.apps, "deploy", side_effect=slow) as deploy:
            thread = threading.Thread(target=lambda: first.append(self.ask("POST", "/api/apps/split-compose", {"mode": "deploy", "plan_id": plan["plan_id"]})))
            thread.start()
            self.assertTrue(inside.wait(10))
            self.assertEqual(self.split(409, mode="deploy", plan_id=plan["plan_id"])["code"], "busy")
            go.set()
            thread.join(20)
            self.assertEqual(deploy.call_count, 1 + 4)  # the template, and each of its apps
        self.assertEqual(first[0][0], 200)

    def test_an_app_with_this_name_is_not_replaced_unasked(self) -> None:
        self.split(mode="save", plan_id=self.split(compose=SHOP, name="shop")["plan_id"])
        plan = self.split(compose=SHOP, name="shop", memory={"web": 1500})
        self.assertEqual(len(plan["exists"]), 5)
        before = self.files()
        self.assertEqual(self.split(409, mode="save", plan_id=plan["plan_id"])["code"], "exists")
        self.assertEqual(self.files(), before)
        self.split(mode="save", plan_id=plan["plan_id"], overwrite=True)
        self.assertEqual(json.loads((self.dir / "apps/custom/shop-web.json").read_text())["min_ram_mb"], 1500)
        (self.dir / "apps/shop-web.json").write_text("{}")
        plan = self.split(compose=SHOP, name="shop")
        self.assertEqual(plan["builtin"], ["shop-web"])
        self.split(409, mode="save", plan_id=plan["plan_id"], overwrite=True)

    def test_images_without_a_version_need_a_yes(self) -> None:
        plan = self.split(compose=SHOP.replace("redis:7", "redis"), name="shop")
        self.assertEqual(plan["unpinned"], ["shop-cache"])
        self.assertEqual(self.split(400, mode="save", plan_id=plan["plan_id"])["code"], "unpinned")
        self.split(mode="save", plan_id=plan["plan_id"], allow_latest=True)

    def test_a_failed_start_can_be_repeated(self) -> None:
        plan = self.split(compose=SHOP, name="shop")
        with mock.patch.object(self.apps, "deploy", return_value={"ok": False, "services": [{"ok": False, "name": "shop-db", "error": "no image"}]}):
            failed = self.split(502, mode="deploy", plan_id=plan["plan_id"])
        self.assertIn("shop-db: no image", failed["error"])
        self.assertTrue(self.split(mode="deploy", plan_id=plan["plan_id"])["started"])

    def test_a_new_phone_needs_a_new_preview(self) -> None:
        plan = self.split(compose=SHOP, name="shop")
        self.cfg.nodes.append(NodeConfig(id="p4", host="192.168.7.44", role="worker", tier=3))
        self.free["p4"], self.temp["p4"], self.running["p4"] = 1000, 30.0, {}
        self.assertEqual(self.split(409, mode="save", plan_id=plan["plan_id"])["code"], "plan_unknown")

    def test_old_plans_are_forgotten(self) -> None:
        first = self.split(compose=SHOP, name="shop")["plan_id"]
        for _ in range(6):
            last = self.split(compose=SHOP, name="shop")["plan_id"]
        self.assertEqual(len(self.server.split_plans._plans), 6)
        self.split(409, mode="save", plan_id=first)
        with mock.patch.object(split_plans.time, "monotonic", return_value=time.monotonic() + 3600):
            self.split(409, mode="save", plan_id=last)

    def test_the_same_result_as_on_the_command_line(self) -> None:
        self.split(mode="save", plan_id=self.split(compose=SHOP, name="shop", memory={"db": 700})["plan_id"])
        other = self.dir / "cli"
        (other / "custom").mkdir(parents=True)
        members = split_plans.host_addresses(self.ctrl.cluster_hosts())
        write_split(split_compose(parse_compose(SHOP), name="shop", base=self.dir / "empty", members=members, memory={"db": 700},
                                  apps_dir=other, inspect=lambda _: dict(ARM)), apps_dir=other)
        here = {p.name: p.read_text() for p in (self.dir / "apps/custom").iterdir() if p.suffix == ".json"}
        self.assertEqual(here, {p.name: p.read_text() for p in (other / "custom").iterdir() if p.suffix == ".json"})


class ModelTests(Server):
    def setUp(self) -> None:
        super().setUp()
        self.info = {**test_model_split.model(layers=32, layer_mb=100, shared_mb=300), **MODEL}
        self.reads: list[tuple] = []

        def read(url, *, public_only=False):
            self.reads.append((url, public_only))
            return self.info

        patcher = mock.patch.object(split_plans, "read_gguf_info", side_effect=read)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_preview_and_start(self) -> None:
        before = self.files()
        plan = self.model(url=MODEL_URL)
        self.assertEqual((self.files(), self.sent), (before, []))
        self.assertEqual(self.reads, [(MODEL_URL, True)])
        self.assertEqual((plan["name"], plan["mode"], plan["deploy"]), ("tiny-chat-q4", "split", "tiny-chat-q4-stack"))
        self.assertTrue(plan["parts"][0]["head"])
        self.assertEqual(sum(p["layers"] for p in plan["parts"]), 32)
        self.assertTrue(all(p["need_mb"] <= p["free_mb"] for p in plan["parts"]))
        self.assertIn("does not make it faster", " ".join(plan["explanation"]))
        done = self.model(mode="deploy", plan_id=plan["plan_id"])
        self.assertEqual({s["name"]: s["node_id"] for s in done["services"]}, {p["app"]: p["node_id"] for p in plan["parts"]})
        self.assertEqual(len(self.reads), 1, "the header is not read again")

    def test_a_little_less_memory_is_fine_and_a_lot_less_is_not(self) -> None:
        plan = self.model(url=MODEL_URL, name="chat")
        self.free = {n: v - 20 for n, v in self.free.items()}
        last = plan["parts"][-1]["node_id"]
        self.assertTrue(self.model(mode="save", plan_id=plan["plan_id"])["ok"])
        plan = self.model(url=MODEL_URL, name="other")
        self.free[last] = 300
        before = self.files()
        changed = self.model(409, mode="deploy", plan_id=plan["plan_id"])
        self.assertEqual((changed["code"], self.sent, self.files()), ("plan_changed", [], before))
        self.assertFalse(changed["plan"]["fits"])
        self.assertNotIn("plan_id", changed["plan"])
        self.assertGreater(changed["plan"]["missing_mb"], 0)

    def test_a_model_for_one_phone_goes_to_that_phone(self) -> None:
        self.info = {**test_model_split.model(layers=8, layer_mb=20, shared_mb=50), **MODEL}
        plan = self.model(url=MODEL_URL, name="small")
        self.assertEqual((plan["mode"], plan["deploy"]), ("single", "small"))
        self.temp[plan["parts"][0]["node_id"]] = 38.0
        self.model(mode="deploy", plan_id=plan["plan_id"])
        self.assertEqual([s[:2] for s in self.sent], [(plan["parts"][0]["node_id"], "small")])

    def test_a_site_without_checksums(self) -> None:
        self.info["sha256"] = None
        plan = self.model(url="https://example.org/a.gguf")
        self.assertTrue(plan["needs_sha256"])
        self.assertNotIn("plan_id", plan)
        self.assertIn("plan_id", self.model(url="https://example.org/a.gguf", sha256="B" * 64))

    def test_only_https_addresses_of_model_files(self) -> None:
        for url in ("/etc/passwd", "/tmp/m.gguf", "file:///tmp/m.gguf", "http://example.org/m.gguf", "https://example.org/m.bin"):
            with self.subTest(url):
                self.model(400, url=url)
        self.assertEqual(self.reads, [])


class TestPublicAddressesOnly(unittest.TestCase):
    """What a browser session can make the Master fetch."""

    def resolve(self, *answers: str):
        found = iter(answers)
        return mock.patch.object(auth.socket, "getaddrinfo", side_effect=lambda host, port, **_: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (next(found), port))])

    def test_private_addresses_are_refused_before_a_connection(self) -> None:
        with mock.patch.object(auth.socket, "socket", side_effect=AssertionError("connected")):
            for address in ("127.0.0.1", "10.0.0.5", "192.168.1.20", "172.16.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0"):
                with self.subTest(address), self.resolve(address), self.assertRaisesRegex(ValueError, "private address") as caught:
                    model_split.read_gguf_info("https://models.example/m.gguf", public_only=True)
                self.assertNotIn(address, str(caught.exception))
            http_client = HttpClient(opener=auth.build_public_https_opener(_NoRedirect(), limit_sec=5))
            with self.resolve("192.168.1.20"), self.assertRaisesRegex(SourceError, "private address"):
                http_client.get("https://registry.example/v2/")

    def test_a_name_is_looked_up_once_and_a_redirect_is_checked_again(self) -> None:
        """The second lookup would give a private address. It must not decide where the connection goes."""
        connected: list[tuple] = []

        class Sock:
            def __init__(self, *_a) -> None: ...
            def settimeout(self, _t) -> None: ...
            def close(self) -> None: ...
            def shutdown(self, _how) -> None: ...

            def dup(self):
                return Sock()

            def connect(self, address) -> None:
                connected.append(address)

        class Tls:
            def __init__(self, answer: bytes) -> None:
                self.answer = answer

            def sendall(self, _data) -> None: ...
            def close(self) -> None: ...

            def makefile(self, *_a, **_k):
                return io.BytesIO(self.answer)

        redirect = b"HTTP/1.1 302 Found\r\nLocation: https://inside.example/m.gguf\r\nContent-Length: 0\r\n\r\n"
        with self.resolve("93.184.216.34", "10.0.0.5") as lookup, mock.patch.object(auth.socket, "socket", Sock), \
                mock.patch.object(ssl.SSLContext, "wrap_socket", side_effect=lambda *_a, **_k: Tls(redirect)), \
                self.assertRaisesRegex(ValueError, "private address"):
            model_split.read_gguf_info("https://models.example/m.gguf", public_only=True)
        self.assertEqual(connected, [("93.184.216.34", 443)])
        self.assertEqual([c.args[0] for c in lookup.call_args_list], ["models.example", "inside.example"])

    def test_an_unknown_name_is_told_in_plain_words(self) -> None:
        with mock.patch.object(auth.socket, "getaddrinfo", side_effect=socket.gaierror(-2, "Name or service not known")), \
                self.assertRaisesRegex(ValueError, "no address was found for nowhere.example"):
            model_split.read_gguf_info("https://nowhere.example/m.gguf", public_only=True)

    def test_plain_http_and_proxies_are_not_used(self) -> None:
        with mock.patch.dict("os.environ", {"https_proxy": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9"}), self.resolve("10.1.1.1"):
            opener = auth.build_public_https_opener(limit_sec=5)
            with self.assertRaisesRegex(urllib.error.URLError, "only https"):
                opener.open("http://example.org/", timeout=2)
            with self.assertRaisesRegex(urllib.error.URLError, "private address"):
                opener.open("https://example.org/", timeout=2)

    def test_a_server_that_drips_is_cut_off(self) -> None:
        """Each byte comes before the timeout of one read, so only the overall limit ends this."""
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        stop = threading.Event()
        self.addCleanup(stop.set)

        def drip() -> None:
            conn, _ = listener.accept()
            with conn:
                try:
                    while not stop.wait(0.05):
                        conn.sendall(b"H")
                except OSError:
                    pass

        threading.Thread(target=drip, daemon=True).start()

        def connect(_host, _port, timeout, *_a, **_k):
            return socket.create_connection(listener.getsockname(), timeout)

        with mock.patch.object(auth, "_connect_validated_webhook_socket", side_effect=connect), \
                mock.patch.object(ssl.SSLContext, "wrap_socket", side_effect=lambda sock, **_k: sock), \
                mock.patch.object(model_split, "_PUBLIC_LIMIT_SEC", 0.6):
            started = time.monotonic()
            with self.assertRaises(ValueError) as caught:
                model_split.read_gguf_info("https://slow.example/m.gguf", public_only=True)
            self.assertLess(time.monotonic() - started, 5)
        self.assertIn("did not answer properly", str(caught.exception))

    def test_the_command_line_may_still_name_a_server_at_home(self) -> None:
        opened: list[str] = []

        def open_(req, timeout):
            opened.append(req.full_url)
            raise urllib.error.HTTPError(req.full_url, 404, "no", Message(), io.BytesIO())

        with mock.patch.object(urllib.request, "build_opener", lambda *_: SimpleNamespace(open=open_)), self.assertRaisesRegex(ValueError, "404"):
            model_split.read_gguf_info("https://nas.lan/m.gguf")
        self.assertEqual(opened, ["https://nas.lan/m.gguf"])


class EnvFileTests(unittest.TestCase):
    def test_next_to_a_file_a_missing_env_file_stays_an_error(self) -> None:
        text = "services:\n  a: {image: 'x/a:1', env_file: a.env}\n"
        with self.assertRaisesRegex(ComposeError, "was not found"):
            split_compose(parse_compose(text), name="one", base=ROOT / "tests" / "no-such-folder")
        self.assertIn("a: a.env was not read", split_compose(parse_compose(text), name="one")["warnings"][0])


def node(node_id: str, *apps: str, online: bool = True, **over) -> dict:
    return {"id": node_id, "online": online, "ready_for_jobs": online, "role": "worker", "transport": {"control_plane": "usb"},
            "health": {"temp_c": 31.5, "battery_pct": 60, "mem_available_mb": 900, "mem_total_mb": 4000, "managed_services_count": len(apps),
                       "managed_services": [{"name": a.partition("!")[0], "status": a.partition("!")[2] or "running"} for a in apps]} if online else {}, **over}


class TopologyTests(unittest.TestCase):
    def build(self, nodes, records=None):
        got = topology.build_topology({"cluster_name": "home", "nodes": nodes},
                                      {k: {"node_id": v[0], "env": v[1]} for k, v in (records or {}).items()})
        self.states = {a["name"]: a["state"] for a in got["apps"]}
        self.links = {(e["from"], e["to"]): (e["kind"], e["ok"]) for e in got["links"]}
        return got

    def test_links_of_every_kind(self) -> None:
        self.build([node("p1", "web", "chat", "part-1"), node("p2", "db", "cache!stopped")], {
            "web": ("p1", {"DB": "x://{{service:db:5432}}", "PHONECLUSTER_HOSTS": "db={{service:db:host}} cache={{service:cache:host}}"}),
            "db": ("p2", {}), "cache": ("p2", {}), "part-1": ("p1", {}),
            "chat": ("p1", {"RPC_SERVERS": "{{service:part-1:50152}}"})})
        self.assertEqual(self.links, {("web", "db"): ("link", True), ("web", "cache"): ("hosts", False), ("chat", "part-1"): ("model", True)})

    def test_what_is_broken(self) -> None:
        refs = {f"A{i}": "{{service:%s}}" % n for i, n in enumerate(("sleeping", "vanished", "never", "removed", "old"))}
        got = self.build([node("p1", "web"), node("p2", online=False), node("p3", online=False, health_unhealthy=True)], {
            "web": ("p1", refs), "sleeping": ("p2", {}), "vanished": ("p1", {}), "removed": ("p9", {}), "old": ("p3", {})})
        self.assertEqual(self.states, {"web": "running", "sleeping": "off", "vanished": "gone", "removed": "gone", "old": "unknown", "never": "missing"})
        self.assertEqual({t: ok for (_, t), (_, ok) in self.links.items()},
                         {"sleeping": False, "vanished": False, "removed": False, "never": False, "old": True})
        self.assertEqual({p["id"]: p["status"] for p in got["phones"]}, {"p1": "ready", "p2": "off", "p3": "unknown"})
        self.assertEqual(next(a["node_id"] for a in got["apps"] if a["name"] == "removed"), "")

    def test_cycles_odd_records_and_moved_apps(self) -> None:
        self.build([node("p1", "a", "b"), node("p2", "c")], {
            "a": ("p1", {"X": "{{service:b}}", "Y": "{{service:a}}"}), "b": ("p1", {"X": "{{service:a}} {{service:oops"}), "c": ("p1", None)})
        self.assertEqual(set(self.links), {("a", "b"), ("b", "a")})
        self.assertEqual(self.states["c"], "running")
        self.assertEqual(topology.build_topology({}, {}), {"name": "", "phones": [], "apps": [], "links": []})

    def test_a_phone_that_lists_only_some_apps_does_not_make_others_gone(self) -> None:
        full = node("p1", "a")
        full["health"]["managed_services_count"] = 40
        self.build([full], {"z": ("p1", {})})
        self.assertEqual(self.states["z"], "unknown")

    def test_phones(self) -> None:
        got = self.build([node("p1"), node("p2", cordoned=True, transport={"control_plane": "wifi"}), node("p3", quarantined=True, no_battery=True)])
        self.assertEqual(got["phones"][0], {"id": "p1", "status": "ready", "master": False, "link": "usb", "temp_c": 31.5, "battery_pct": 60,
                                            "no_battery": False, "mem_free_mb": 900, "mem_total_mb": 4000})
        self.assertEqual([(p["status"], p["link"], p["battery_pct"]) for p in got["phones"][1:]], [("paused", "wifi", 60), ("blocked", "usb", None)])


class TopologyEndpointTests(Server):
    def test_no_values_and_no_extra_questions(self) -> None:
        self.split(mode="deploy", plan_id=self.split(compose=SHOP, name="shop")["plan_id"])
        asked = []
        with mock.patch.object(self.apps, "_worker_request", side_effect=lambda *a, **k: asked.append(a) or (200, {"services": []})):
            status, data, text = self.ask("GET", "/api/topology")
        self.assertEqual((status, asked), (200, []))
        self.assertEqual({a["name"]: a["state"] for a in data["apps"]}, dict.fromkeys(("shop-cache", "shop-db", "shop-web", "shop-worker"), "running"))
        self.assertIn({"from": "shop-web", "to": "shop-db", "kind": "hosts", "ok": True}, data["links"])
        for word in ("POSTGRES", "s3cret", "secret", "env", "192.168.7.", "PHONECLUSTER_HOSTS", self.cfg.auth_token):
            self.assertNotIn(word, text)
        save_config(self.cfg, self.path)
        self.off = {"p1", "p2", "p3"}
        data = self.ask("GET", "/api/topology")[1]
        self.assertEqual({a["state"] for a in data["apps"]}, {"off"})
        self.assertFalse(any(e["ok"] for e in data["links"]))


class SourceTests(unittest.TestCase):
    def test_the_new_modules_parse_on_python_3_9(self) -> None:
        for name in ("split_plans", "topology", "app_split", "model_split", "auth", "dashboard", "apps", "cli"):
            ast.parse((ROOT / f"phonecluster/{name}.py").read_text(encoding="utf-8"), feature_version=(3, 9))

    def test_the_page_builds_the_new_screens_without_html_strings_and_clears_them(self) -> None:
        page = dashboard.DASHBOARD_HTML
        new = page[page.index("// ---- Split a big app or an AI model over several phones ----"):page.index("// ---- Search (Ctrl+K) ----")]
        self.assertIn("function renderTopology()", new)
        for word in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "setInterval", "localStorage", "sessionStorage", "console."):
            self.assertNotIn(word, new)
        scrub = page[page.index("function scrubSensitiveDom"):]
        scrub = scrub[:scrub.index("\n}\n")]
        self.assertIn("closeSplitDialog();", scrub)
        self.assertIn("clearTopology();", scrub)


if __name__ == "__main__":
    unittest.main()
