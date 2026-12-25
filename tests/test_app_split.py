"""`pc apps split`: a compose file with several services becomes one app per phone, still wired together."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from phonecluster import image_info
from phonecluster.app_split import read_env_file, split_compose, write_split
from phonecluster.appsecrets import is_generated_ref, is_unresolved_secret_ref, resolve_secret_refs
from phonecluster.compose_import import ComposeError, parse_compose
from phonecluster.supervisor import HOSTS_ENV, container_host_args
from tests import test_shared_stacks

SHOP = """
x-common: &common
  restart: unless-stopped
  environment: &env
    DATABASE_URL: postgres://shop:s3cret@db:5432/shop
    REDIS_HOST: cache
services:
  web:
    <<: *common
    image: example/shop:1.0
    ports: ["8000:8000"]
    depends_on: [db, cache]
  worker:
    <<: *common
    image: example/shop:1.0
    command: ["work"]
    environment:
      <<: *env
      API: http://web:8000/api
  db:
    image: postgres:16
    environment: {POSTGRES_USER: shop, POSTGRES_PASSWORD: s3cret, POSTGRES_DB: shop}
    volumes: ["dbdata:/var/lib/postgresql/data"]
  cache:
    image: redis:7
volumes:
  dbdata:
"""


def split(text: str = SHOP, **kwargs):
    return split_compose(parse_compose(text), **{"name": "shop", **kwargs})


def part(plan, name):
    profile = next(p for p in plan["profiles"] if p["name"] == name)
    return profile, next(s for s in plan["stack"]["services"] if s["app"] == name)


class TestOnPhones(test_shared_stacks.Cluster):
    def test_the_parts_get_a_phone_each_and_each_others_address(self) -> None:
        plan = split(memory={"web": 1500})
        self.profiles.update({p["name"]: p for p in [*plan["profiles"], plan["stack"]]})
        self.free = {"p1": 900, "p2": 3000, "p3": 1200}
        self.patch(self.ctrl, "probe_tcp_endpoint", return_value={"reachable": True})  # nothing is contacted
        result = self.deploy("shop-stack")
        self.assertTrue(result["ok"], result)
        sent = {app: (node, payload) for node, app, payload in self.sent}
        self.assertEqual(sent["shop-web"][0], "p2")
        self.assertEqual({node for node, _ in sent.values()}, {"p1", "p2", "p3"})
        env = sent["shop-worker"][1]["env"]
        names = dict(item.split("=") for item in env[HOSTS_ENV].split())
        self.assertEqual(set(names), {"db", "cache", "web"})
        self.assertNotIn("{{", json.dumps(env))
        password = sent["shop-db"][1]["env"]["POSTGRES_PASSWORD"]
        self.assertEqual(env["DATABASE_URL"], f"postgres://shop:{password}@db:5432/shop")
        self.assertTrue(container_host_args(env[HOSTS_ENV]))


class TestYamlReferences(unittest.TestCase):
    def test_merge_keys_and_aliases(self) -> None:
        data = parse_compose("a: &a {x: 1, y: 2}\nb: &b\n  y: 3\nservices:\n  s:\n    <<: [*a, *b]\n    image: i:1\n    y: 9\n    l: [1]\n    m: *b\n")
        self.assertEqual(data["services"]["s"], {"x": 1, "y": 9, "image": "i:1", "l": [1], "m": {"y": 3}})

    def test_aliases_cannot_unfold_without_end(self) -> None:
        lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
        for i in range(1, 9):
            lines += [f"a{i}: &a{i}"] + [f"  - *a{i - 1}"] * 10
        with self.assertRaisesRegex(ComposeError, "unfold"):
            parse_compose("\n".join([*lines, "services:", "  s:", "    image: i:1"]))


class TestSplit(unittest.TestCase):
    def test_every_service_becomes_a_part_that_finds_the_others(self) -> None:
        plan = split()
        order = [s["app"] for s in plan["stack"]["services"]]
        self.assertEqual(set(order), {"shop-db", "shop-cache", "shop-web", "shop-worker"})
        self.assertLess(order.index("shop-db"), order.index("shop-web"))
        self.assertTrue(plan["stack"]["spread"])
        db, _ = part(plan, "shop-db")
        self.assertEqual(db["ports"], [{"proto": "tcp", "internal": 5432, "expose": 5432}])
        self.assertTrue(db["adapters"]["tier3_docker"]["run_as_worker_user"])
        _, web = part(plan, "shop-web")
        self.assertIn("db={{service:shop-db:host}}", web["env"][HOSTS_ENV])
        self.assertEqual(set(web["depends_on_health"]), {"shop-db", "shop-cache"})

    def test_one_password_is_generated_and_used_everywhere(self) -> None:
        plan = split()
        self.assertNotIn("s3cret", json.dumps(plan["profiles"]) + json.dumps(plan["stack"]))
        db, web = part(plan, "shop-db")[0]["env_defaults"], part(plan, "shop-web")[0]["env_defaults"]
        self.assertEqual(web["DATABASE_URL"], f"postgres://shop:{db['POSTGRES_PASSWORD']}@db:5432/shop")
        self.assertEqual(db["POSTGRES_USER"], "shop")
        key = "k" * 32
        password = resolve_secret_refs("shop-db", db, lambda: key)[0]["POSTGRES_PASSWORD"]
        self.assertIn(f":{password}@", resolve_secret_refs("shop-web", web, lambda: key)[0]["DATABASE_URL"])

    def test_a_port_that_cannot_be_kept_is_rewritten(self) -> None:
        plan = split("services:\n  api:\n    image: a/api:1\n    environment: {PAGE: 'http://front/', OTHER: 'http://front:80/x'}\n"
                     "  front:\n    image: a/front:1\n    expose: ['80']\n")
        profile, _ = part(plan, "shop-front")
        self.assertGreaterEqual(profile["ports"][0]["expose"], 1024)
        env = part(plan, "shop-api")[1]["env"]
        self.assertEqual((env["PAGE"], env["OTHER"]), ("http://{{service:shop-front:80}}/", "http://{{service:shop-front:80}}/x"))

    def test_a_database_name_is_not_an_address(self) -> None:
        plan = split("services:\n  app:\n    image: a/app:1\n    ports: ['8000:8000']\n    environment: {DB_HOST: db}\n"
                     "  db:\n    image: postgres:16\n    environment: {POSTGRES_DB: app, POSTGRES_PASSWORD: x1y2}\n")
        self.assertEqual([s["app"] for s in plan["stack"]["services"]], ["shop-db", "shop-app"])
        self.assertEqual(plan["warnings"], [])

    def test_shared_folders_and_loose_files_are_refused_first(self) -> None:
        text = ("services:\n  a:\n    image: a/a:1\n    volumes: ['data:/data']\n  b:\n    image: a/b:1\n"
                "    volumes: ['data:/data', './setup.sh:/setup.sh:ro']\nvolumes:\n  data:\n")
        with self.assertRaises(ComposeError) as caught:
            split(text)
        self.assertIn("--own-folders", str(caught.exception))
        self.assertIn("--skip-files", str(caught.exception))
        plan = split(text, own_folders=True, skip_files=True)
        self.assertTrue(any("own copy of data" in w for w in plan["warnings"]))
        self.assertTrue(any("./setup.sh" in w for w in plan["warnings"]))

    def test_copies_of_a_worker(self) -> None:
        plan = split(scale={"worker": 3, "web": 2})
        names = [p["name"] for p in plan["profiles"]]
        self.assertEqual([n for n in names if "worker" in n], ["shop-worker", "shop-worker-2", "shop-worker-3"])
        self.assertEqual(names.count("shop-web"), 1)
        self.assertTrue(any("only one copy" in w for w in plan["warnings"]))

    def test_images_for_pcs_only_are_refused(self) -> None:
        with self.assertRaisesRegex(ComposeError, r"ARM64.*web \(example/shop"):
            split(inspect=lambda image: {"arm64": not image.startswith("example"), "ports": [], "user": ""})

    def test_an_unreachable_registry_only_warns(self) -> None:
        def offline(image: str):
            raise OSError("no network")

        self.assertTrue(any("could not check" in w for w in split(inspect=offline)["warnings"]))

    def test_each_image_is_looked_up_once_and_side_by_side(self) -> None:
        both, asked = threading.Barrier(2), []

        def inspect(image: str) -> dict:
            asked.append(image)
            both.wait(10)  # fails when the second question only comes after the first answer
            return {"arm64": True, "ports": [], "user": "1000"}

        plan = split("services:\n  a:\n    image: x/a:1\n  b:\n    image: x/b:1\n  c:\n    image: x/a:1\n", inspect=inspect)
        self.assertEqual(sorted(asked), ["x/a:1", "x/b:1"])
        self.assertFalse(any("could not check" in w for w in plan["warnings"]))

    def test_ports_the_image_names(self) -> None:
        info = {"arm64": True, "ports": [7000], "user": "1000"}
        plan = split("services:\n  app:\n    image: a/app:1\n    environment: {SEARCH_URL: 'http://search'}\n  search:\n    image: a/find:1\n",
                     inspect=lambda image: info)
        self.assertEqual(part(plan, "shop-search")[0]["ports"][0]["expose"], 7000)
        self.assertEqual(part(plan, "shop-app")[0]["ports"], [])

    def test_a_setting_can_be_changed(self) -> None:
        plan = split(settings={"web": {"SECURE": "false", "REDIS_HOST": "cache:6379"}})
        env = part(plan, "shop-web")[0]["env_defaults"]
        self.assertEqual((env["SECURE"], env["REDIS_HOST"]), ("false", "cache:6379"))
        self.assertNotIn("SECURE", part(plan, "shop-worker")[0]["env_defaults"])

    def test_a_part_knows_its_home_folder(self) -> None:
        plan = split("services:\n  a:\n    image: a/a:1\n    volumes: ['d:/home/node/.app']\n  b:\n    image: a/b:1\nvolumes:\n  d:\n",
                     inspect=lambda image: {"arm64": True, "ports": [], "user": "1000", "home": "/home/b"})
        self.assertEqual([part(plan, n)[0]["env_defaults"].get("HOME") for n in ("shop-a", "shop-b")], ["/home/node", "/home/b"])
        self.assertIn("/home/b/.cache:rw,nosuid,nodev,size=128m", part(plan, "shop-b")[0]["adapters"]["tier3_docker"]["tmpfs"])

    def test_unknown_names_are_reported(self) -> None:
        for kwargs in ({"skip": ("nope",)}, {"scale": {"nope": 2}}, {"memory": {"nope": 2}}, {"ports": {"nope": 2}}, {"settings": {"nope": {}}}):
            with self.assertRaisesRegex(ComposeError, "nope"):
                split(**kwargs)


class TestWhoMayConnect(unittest.TestCase):
    def test_only_the_published_part_is_open_to_everyone(self) -> None:
        plan = split(members=["192.0.2.1", "192.0.2.2"])
        limits = {p["name"]: [port.get("allow_from") for port in p["ports"]] for p in plan["profiles"]}
        inner = ["127.0.0.1", "::1", "192.0.2.1", "192.0.2.2"]
        self.assertEqual(limits["shop-web"], [None])
        self.assertEqual((limits["shop-db"], limits["shop-cache"]), ([inner], [inner]))
        self.assertTrue(any("shop-cache" in n and "--overwrite" in n for n in plan["notes"]))

    def test_the_master_lists_every_address_of_the_cluster(self) -> None:
        from phonecluster.config import ClusterConfig, NodeConfig
        from phonecluster.master import MasterController
        nodes = [NodeConfig(id="node0", host="127.0.0.1", role="master"), NodeConfig(id="node1", host="192.0.2.11", usb_host="192.0.2.99")]
        ctrl = MasterController(ClusterConfig(cluster_name="t", auth_token="t" * 32, nodes=nodes))
        with mock.patch.object(ctrl, "_resolve_master_lan_host_unlocked", lambda: "192.0.2.10"):
            hosts = ctrl.cluster_hosts()
            self.assertEqual(ctrl.build_llama_rpc_allowlist(), ",".join(hosts))
        self.assertLessEqual({"192.0.2.10", "192.0.2.11", "192.0.2.99"}, set(hosts))
        self.assertNotIn("127.0.0.1", hosts)


class TestSettingsFiles(unittest.TestCase):
    def test_env_file_stays_inside_the_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "app"
            base.mkdir()
            (Path(tmp) / "outside.env").write_text("A=1\n")
            (base / ".env").write_text("# note\nVERSION=2 # latest\nNAME='x y'\n")
            self.assertEqual(read_env_file(base / ".env"), {"VERSION": "2", "NAME": "x y"})
            plan = split("services:\n  a:\n    image: a/a:${VERSION:-1}\n    env_file: .env\n", base=base)
            self.assertEqual(plan["profiles"][0]["adapters"]["tier3_docker"]["image"], "a/a:2")
            self.assertEqual(plan["profiles"][0]["env_defaults"]["NAME"], "x y")
            with self.assertRaisesRegex(ComposeError, "not found next to"):
                split("services:\n  a:\n    image: a/a:1\n    env_file: ../outside.env\n", base=base)

    def test_saving_is_all_or_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan = split()
            paths = write_split(plan, apps_dir=tmp)
            self.assertEqual(len(paths), 5)
            with self.assertRaises(FileExistsError):
                write_split(plan, apps_dir=tmp)
            unpinned = split("services:\n  a:\n    image: a/a\n  b:\n    image: b/b:1\n", name="loose")
            with self.assertRaisesRegex(ComposeError, "loose-a"):
                write_split(unpinned, apps_dir=tmp)
            self.assertFalse((Path(tmp) / "custom" / "loose-b.json").exists())


class TestSecretsInText(unittest.TestCase):
    def test_what_may_be_stored(self) -> None:
        self.assertTrue(is_generated_ref("{{secret:db}}"))
        self.assertTrue(is_generated_ref("postgres://app:{{secret:db}}@db/app"))
        self.assertFalse(is_generated_ref("postgres://app:open@db/{{secret:db}}"))
        self.assertFalse(is_generated_ref("plain"))
        self.assertTrue(is_unresolved_secret_ref("postgres://app:{{secret:db}}@db/app"))


class TestNamesInContainers(unittest.TestCase):
    def test_options(self) -> None:
        self.assertEqual(container_host_args("db=192.168.1.5 up=host.containers.internal"),
                         ["--add-host", "db:192.168.1.5", "--add-host", "up:host-gateway"])
        self.assertEqual(container_host_args(""), [])
        for bad in ("db", "=1.2.3.4", "-x=1.2.3.4", "localhost=1.2.3.4", "a b=1.2.3.4", "db="):
            with self.assertRaises(ValueError):
                container_host_args(bad)

    def test_ipv4_is_preferred(self) -> None:
        found = [(0, 0, 0, "", ("fe80::1", 0)), (0, 0, 0, "", ("10.0.0.4", 0))]
        with mock.patch("phonecluster.supervisor.socket.getaddrinfo", return_value=found):
            self.assertEqual(container_host_args("db=phone.lan"), ["--add-host", "db:10.0.0.4"])


class _Registry:
    """Answers like a registry: one token request, an index, a manifest and a config."""

    def __init__(self, arch: str) -> None:
        self.arch, self.auths = arch, []

    def get(self, url, headers=None, auth=None):
        digest = "sha256:" + "a" * 64
        body: dict = {}
        if "/token" in url or "auth" in url.split("/")[2]:
            body = {"token": "t"}
        elif auth is None:
            return _Answer(401, {}, 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io"')
        elif url.endswith("/manifests/1.0"):
            body = {"manifests": [{"digest": digest, "platform": {"architecture": self.arch, "os": "linux"}}]}
        elif "/manifests/" in url:
            body = {"config": {"digest": digest}}
        else:
            body = {"architecture": self.arch, "config": {"User": "node", "ExposedPorts": {"3000/tcp": {}, "53/udp": {}}}}
        return _Answer(200, body)


class _Answer:
    def __init__(self, status, body, challenge="") -> None:
        self.status, self.body, self.challenge = status, json.dumps(body).encode(), challenge

    def header(self, name):
        return self.challenge if name.lower() == "www-authenticate" else ""


class TestImageInfo(unittest.TestCase):
    def test_reads_ports_and_processor(self) -> None:
        with mock.patch.object(image_info, "_registry_token", return_value="t"):
            info = image_info.inspect_image("a/b:1.0", http=_Registry("arm64"))
            self.assertEqual((info["arm64"], info["ports"], info["user"], info["home"]), (True, [3000], "node", "/home/node"))
            self.assertFalse(image_info.inspect_image("a/b:1.0", http=_Registry("amd64"))["arm64"])



class TestModelCommand(unittest.TestCase):
    """`pc apps split model.gguf`; the planning itself is tested in test_model_split.py."""

    URL = "https://example.org/files/Tiny.Model-Q4.gguf?download=true"
    INFO = {"name": "Tiny", "architecture": "llama", "size_bytes": 900 << 20, "layer_count": 8, "layer_bytes": [100 << 20] * 8,
            "shared_bytes": 100 << 20, "vocab_size": 32000, "embedding_length": 1024, "context_length": 4096,
            "context_bytes_per_token": 100_000, "pinned_url": URL, "sha256": None}

    def split(self, *options: str, rooms: tuple[int, ...] = (1100, 1100), url: str = URL) -> tuple[int, str, list, list]:
        from phonecluster import cli
        phones = [{"node_id": f"phone{i}", "ram_free_mb": mb, "ram_total_mb": 2000, "cpu_score": 8, "tier": 3, "arch": "arm64",
                   "podman": False, "addresses": [f"192.0.2.{i}"], "disk_free_mb": 9000} for i, mb in enumerate(rooms, 1)]
        out, saved, deployed, real = io.StringIO(), [], [], cli.main
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("phonecluster.model_split.read_gguf_info", lambda _s: dict(self.INFO)), \
                mock.patch("phonecluster.model_split.phones_from_snapshots", lambda *_a, **_k: phones), \
                mock.patch("phonecluster.app_split.write_split", lambda plan, **_k: saved.append(plan) or ["saved"]), \
                mock.patch.object(cli, "main", lambda argv: deployed.append(argv) or 0), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            config = Path(tmp) / "cluster.json"
            real(["init-config", "--output", str(config)])
            with mock.patch("phonecluster.master.MasterController.poll_health", lambda _s: []):
                code = real(["--config", str(config), "apps", "split", url, *options])
        return code, out.getvalue(), saved, deployed

    def test_preview_saves_nothing(self) -> None:
        code, text, saved, deployed = self.split()
        self.assertEqual((code, saved, deployed), (0, [], []))
        self.assertIn("split over 2 phones", text)

    def test_deploy_saves_the_parts_and_starts_the_template(self) -> None:
        code, text, saved, deployed = self.split("--deploy", "--sha256", "a" * 64)
        self.assertEqual(code, 0, text)
        self.assertEqual([p["name"] for p in saved[0]["profiles"]], ["tiny-model-q4-part-1", "tiny-model-q4"])
        self.assertEqual(saved[0]["stack"]["name"], "tiny-model-q4-stack")
        self.assertEqual(deployed[0][-3:], ["apps", "deploy", "tiny-model-q4-stack"])

    def test_a_model_that_fits_goes_to_one_phone(self) -> None:
        code, text, saved, deployed = self.split("--deploy", "--sha256", "a" * 64, rooms=(900, 1900))
        self.assertEqual(code, 0, text)
        self.assertEqual((len(saved[0]["profiles"]), saved[0]["stack"]), (1, None))
        self.assertEqual(deployed[0][-4:], ["deploy", "tiny-model-q4", "--node", "phone2"])

    def test_says_what_is_missing(self) -> None:
        self.assertIn("--sha256", self.split("--write")[1])
        self.assertIn("only for compose files", self.split("--scale", "a=2")[1])
        code, text, saved, _ = self.split("--deploy", "--sha256", "a" * 64, rooms=(400, 400))
        self.assertEqual((code, saved), (1, []))
        self.assertIn("does not fit", text)


if __name__ == "__main__":
    unittest.main()
