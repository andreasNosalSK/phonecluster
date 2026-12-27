"""Tests for phonecluster/model_split.py: reading GGUF headers, planning a split, and the apps made from it."""

from __future__ import annotations

import io
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from phonecluster import model_split as ms  # noqa: E402
from phonecluster.apps import AppCatalog, analyze_profile_security, validate_profile  # noqa: E402

MIB = 1024 * 1024
SHA = "ab" * 32
URL = "https://huggingface.co/some/model/resolve/main/m.gguf"


def _s(text: str) -> bytes:
    raw = text.encode()
    return struct.pack("<Q", len(raw)) + raw


def _kv(key: str, kind: int, payload: bytes) -> bytes:
    return _s(key) + struct.pack("<I", kind) + payload


def u32(key: str, value: int) -> bytes:
    return _kv(key, 4, struct.pack("<I", value))


def text(key: str, value: str) -> bytes:
    return _kv(key, 8, _s(value))


def gguf(*, arch: str = "llama", layers: int = 4, layer_size: int = 4096, shared: int = 8192, vocab: int = 100,
         extra: list[bytes] | None = None, version: int = 3, cut: int = 0) -> bytes:
    """A small but complete GGUF file with empty data."""
    kvs = [
        text("general.architecture", arch), text("general.name", "Test Model"),
        u32(f"{arch}.block_count", layers), u32(f"{arch}.embedding_length", 64), u32(f"{arch}.context_length", 4096),
        u32(f"{arch}.attention.head_count", 8), u32(f"{arch}.attention.head_count_kv", 2),
        _kv("tokenizer.ggml.tokens", 9, struct.pack("<IQ", 8, vocab) + b"".join(_s(f"t{i}") for i in range(vocab))),
        *(extra or []),
    ]
    tensors, offset = [], 0
    for name, size in [("token_embd.weight", shared), *((f"blk.{i}.w", layer_size) for i in range(layers))]:
        tensors.append(_s(name) + struct.pack("<IQIQ", 1, size, 0, offset))
        offset += size
    head = b"GGUF" + struct.pack("<IQQ", version, len(tensors), len(kvs)) + b"".join(kvs) + b"".join(tensors)
    data = head + b"\0" * (-len(head) % 32) + b"\0" * offset
    return data[:len(data) - cut]


def parse(data: bytes) -> dict[str, Any]:
    return ms.parse_gguf_header(lambda off, n: data[off:off + n], len(data))


def model(layers: int = 32, layer_mb: int = 130, shared_mb: int = 600, **over: Any) -> dict[str, Any]:
    """Roughly an 8B chat model at Q4."""
    return {
        "name": "Big Chat", "architecture": "llama", "size_bytes": (layers * layer_mb + shared_mb) * MIB, "layer_count": layers,
        "layer_bytes": [layer_mb * MIB] * layers, "shared_bytes": shared_mb * MIB, "embedding_length": 4096,
        "context_length": 131072, "vocab_size": 128256, "context_bytes_per_token": 131072, **over,
    }


def phone(node_id: str, free: int, total: int = 4000, cpu: float = 8, **over: Any) -> dict[str, Any]:
    return {"node_id": node_id, "ram_free_mb": free, "ram_total_mb": total, "cpu_score": cpu, "tier": 3, "arch": "arm64",
            "addresses": [f"192.168.1.{10 + int(re.sub(r'[^0-9]', '', node_id) or 0)}"], **over}


class GgufHeaderTests(unittest.TestCase):
    def test_reads_the_facts(self) -> None:
        info = parse(gguf())
        self.assertEqual((info["architecture"], info["name"], info["layer_count"], info["vocab_size"]), ("llama", "Test Model", 4, 100))
        self.assertEqual(info["layer_bytes"], [4096] * 4)
        self.assertEqual(info["shared_bytes"], 8192)
        # 2 kv heads x (8 + 8) values x 2 bytes x 4 layers
        self.assertEqual(info["context_bytes_per_token"], 256)
        self.assertEqual(ms.context_memory_mb(info, 8192), 2)

    def test_one_number_per_layer_uses_the_largest(self) -> None:
        extra = [_kv("llama.attention.head_count_kv", 9, struct.pack("<IQ4I", 4, 4, 2, 4, 2, 2))]
        self.assertEqual(parse(gguf(extra=extra))["context_bytes_per_token"], 512)

    def test_refuses_damaged_and_hostile_files(self) -> None:
        cases = {
            "not a GGUF": b"PK\x03\x04" + b"\0" * 100,
            "only 2 and 3": gguf(version=1),
            "cut off": gguf(cut=20000),
            "impossible counts": b"GGUF" + struct.pack("<IQQ", 3, 1 << 60, 1) + b"\0" * 64,
            "past the end": b"GGUF" + struct.pack("<IQQ", 3, 1, 1) + _s("k") + struct.pack("<IQ", 8, 1 << 62),
            "far too long": b"GGUF" + struct.pack("<IQQ", 3, 1, 1) + struct.pack("<Q", 5000) + b"\0" * 6000,
            "unknown value type": b"GGUF" + struct.pack("<IQQ", 3, 1, 1) + _kv("k", 99, b"\0" * 64),
            "impossibly long list": b"GGUF" + struct.pack("<IQQ", 3, 1, 1) + _kv("k", 9, struct.pack("<IQ", 4, 1 << 40)),
            "nested list": b"GGUF" + struct.pack("<IQQ", 3, 1, 1) + _kv("k", 9, struct.pack("<IQ", 9, 1) + b"\0" * 64),
            "block_count": gguf(extra=[u32("llama.block_count", 0)]),
            "stored in 3 files": gguf(extra=[_kv("split.count", 2, struct.pack("<H", 3))]),
        }
        for message, data in cases.items():
            with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                parse(data)

    def test_a_word_list_reads_the_same_wherever_a_piece_ends(self) -> None:
        data = gguf(vocab=40, extra=[_kv("tokenizer.ggml.merges", 9, struct.pack("<IQ", 8, 3) + _s("") + _s("x" * 300) + _s("y"))])
        whole = parse(data)
        for first in range(24, 900):
            with mock.patch.multiple(ms, _FIRST_READ=first, _NEXT_READ=1):
                self.assertEqual(parse(data), whole, first)

    def test_never_reads_more_than_the_limit(self) -> None:
        asked: list[int] = []

        def fetch(offset: int, length: int) -> bytes:
            asked.append(offset + length)
            return b"\0" * length

        start = b"GGUF" + struct.pack("<IQQ", 3, 1, 1) + _kv("k", 8, struct.pack("<Q", 1 << 33))
        with self.assertRaisesRegex(ValueError, "refusing to read on"):
            ms.parse_gguf_header(lambda o, n: (start + fetch(o, n))[:n] if o == 0 else fetch(o, n), 1 << 40)
        self.assertLessEqual(max(asked), ms.MAX_HEADER_BYTES)

    def test_every_cut_gives_a_readable_error(self) -> None:
        whole = gguf(vocab=5)
        # A cut inside the very last tensor does not show in the header; the checksum finds that one.
        for end in range(0, len(whole) - 4096, 7):
            with self.assertRaises(ValueError):
                parse(whole[:end])

    def test_local_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.gguf"
            path.write_bytes(gguf())
            info = ms.read_gguf_info(path)
            self.assertEqual((info["layer_count"], info["pinned_url"], info["sha256"]), (4, None, None))
            with self.assertRaisesRegex(ValueError, "Could not read"):
                ms.read_gguf_info(Path(tmp) / "missing.gguf")


class _Response(io.BytesIO):
    def __init__(self, data: bytes, headers: dict[str, str], status: int = 206) -> None:
        super().__init__(data)
        self.headers, self.status = headers, status


class WebAddressTests(unittest.TestCase):
    def _read(self, data: bytes, url: str = URL, *, status: int = 206, facts: dict[str, str] | None = None) -> tuple[dict[str, Any], list[str]]:
        seen: list[str] = []

        def opener(*handlers: Any) -> Any:
            handlers[0].facts.update(facts or {})

            def open_(req: Any, timeout: float) -> _Response:
                want = req.get_header("Range")
                seen.append(f"{req.full_url} {want}")
                first, last = (int(x) for x in want.removeprefix("bytes=").split("-"))
                return _Response(data[first:last + 1], {"Content-Range": f"bytes {first}-{last}/{len(data)}"}, status)

            return SimpleNamespace(open=open_)

        with mock.patch.object(ms.urllib.request, "build_opener", opener):
            return ms.read_gguf_info(url), seen

    def test_hugging_face_gives_checksum_and_fixed_address(self) -> None:
        facts = {"X-Linked-ETag": SHA, "X-Repo-Commit": "c" * 40}
        info, seen = self._read(gguf(), URL.replace("/resolve/", "/blob/"), facts=facts)
        self.assertEqual(info["sha256"], SHA)
        self.assertEqual(info["pinned_url"], f"https://huggingface.co/some/model/resolve/{'c' * 40}/m.gguf")
        self.assertTrue(seen[0].startswith(URL))

    def test_big_header_is_read_in_pieces(self) -> None:
        with mock.patch.multiple(ms, _FIRST_READ=1000, _NEXT_READ=1000):
            info, seen = self._read(gguf(vocab=3000), "https://example.org/m.gguf")
        self.assertEqual(info["vocab_size"], 3000)
        self.assertGreater(len(seen), 2)
        self.assertIsNone(info["sha256"])

    def test_the_header_of_a_big_model_takes_two_reads(self) -> None:
        words = [_kv("tokenizer.ggml.merges", 9, struct.pack("<IQ", 8, 150_000) + _s("a word pair of a tokenizer, 40 letters..") * 150_000)]
        info, seen = self._read(gguf(extra=words), "https://example.org/m.gguf")
        self.assertEqual(info["layer_bytes"], [4096] * 4)
        self.assertEqual(len(seen), 2)

    def test_refuses_servers_without_ranges_and_bad_addresses(self) -> None:
        with self.assertRaisesRegex(ValueError, "cannot send parts"):
            self._read(gguf(), status=200)
        for url in ("http://example.org/m.gguf", "ftp://example.org/m", "https://user:pw@example.org/m", "https://example.org/a b"):
            with self.subTest(url), self.assertRaises(ValueError):
                ms.read_gguf_info(url)

    def test_redirects_stay_on_https_and_keep_the_facts(self) -> None:
        handler = ms._HttpsOnly()
        headers = Message()
        headers["X-Linked-ETag"] = f'"{SHA}"'
        req = ms.urllib.request.Request(URL)
        self.assertIsNotNone(handler.redirect_request(req, None, 302, "", headers, "https://cdn.example.org/x"))
        self.assertEqual(handler.facts, {"X-Linked-ETag": SHA})
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, "", headers, "http://cdn.example.org/x")
        # Another server cannot claim a checksum
        other = ms._HttpsOnly()
        other.redirect_request(ms.urllib.request.Request("https://example.org/m"), None, 302, "", headers, "https://example.org/x")
        self.assertEqual(other.facts, {})

    def test_login_needed_is_explained(self) -> None:
        def open_(req: Any, timeout: float) -> Any:
            raise urllib.error.HTTPError(URL, 401, "no", Message(), io.BytesIO())

        with mock.patch.object(ms.urllib.request, "build_opener", lambda *_: SimpleNamespace(open=open_)):
            with self.assertRaisesRegex(ValueError, "HTTP 401.*licence"):
                ms.read_gguf_info(URL)


class PlanTests(unittest.TestCase):
    def _check(self, plan: dict[str, Any], phones: list[dict[str, Any]], layers: int = 32) -> None:
        """What must hold for every accepted plan."""
        members = [plan["head"], *plan["parts"]]
        rooms = {p["node_id"]: ms._usable_mb(p) for p in phones}
        self.assertEqual(sum(m["layers"] for m in members), layers)
        self.assertEqual(len({m["node_id"] for m in members}), len(members))
        for m in members:
            self.assertLessEqual(m["need_mb"], rooms[m["node_id"]] + 1)
            self.assertLessEqual(m["need_mb"], m["limit_mb"])
            self.assertLessEqual(m["limit_mb"], rooms[m["node_id"]] + 1)
        if plan["parts"]:
            self.assertTrue(all(p["layers"] >= 1 for p in plan["parts"]))
            self.assertEqual(plan["split_layers"], layers - plan["head"]["layers"] + 1)
            self.assertEqual(sum(plan["tensor_split"]), plan["split_layers"])

    def test_fits_on_one_phone(self) -> None:
        phones = [phone("node1", 7000, 8000), phone("node2", 3000)]
        plan = ms.plan_model_split(model(), phones)
        self.assertEqual((plan["mode"], plan["head"]["node_id"], plan["parts"]), ("single", "node1", []))
        self.assertIn("faster", plan["summary"])
        self._check(plan, phones)

    def test_uses_the_fewest_phones(self) -> None:
        phones = [phone(f"node{i}", 3400) for i in range(1, 7)]
        plan = ms.plan_model_split(model(), phones)
        self.assertEqual((plan["mode"], len(plan["parts"])), ("split", 1))
        self._check(plan, phones)
        phones = [phone(f"node{i}", 1900) for i in range(1, 9)]
        plan = ms.plan_model_split(model(), phones)
        self.assertEqual(plan["mode"], "split")
        self._check(plan, phones)
        used = len(plan["parts"]) + 1
        self.assertFalse(ms.plan_model_split(model(), phones[:used - 1])["ok"])

    def test_prefers_faster_phones_when_the_number_stays_the_same(self) -> None:
        phones = [phone("node1", 3500, cpu=2), phone("node2", 3400, cpu=8), phone("node3", 3300, cpu=8)]
        plan = ms.plan_model_split(model(), phones)
        self.assertEqual({plan["head"]["node_id"], plan["parts"][0]["node_id"]}, {"node2", "node3"})
        self._check(plan, phones)

    def test_uneven_phones_get_uneven_shares(self) -> None:
        phones = [phone("node1", 5200, 6000), phone("node2", 1700, 3000)]
        plan = ms.plan_model_split(model(), phones)
        self.assertEqual(plan["head"]["node_id"], "node1")
        self.assertGreater(plan["head"]["layers"], plan["parts"][0]["layers"])
        self._check(plan, phones)

    def test_uneven_layers(self) -> None:
        info = model(layers=10)
        info["layer_bytes"] = [(100 + 90 * (i % 3)) * MIB for i in range(10)]
        phones = [phone(f"node{i}", 1700) for i in range(1, 5)]
        plan = ms.plan_model_split(info, phones)
        self.assertTrue(plan["ok"], plan["summary"])
        self._check(plan, phones, 10)

    def test_refusal_names_the_missing_memory(self) -> None:
        phones = [phone("node1", 2600), phone("node2", 2500)]
        plan = ms.plan_model_split(model(), phones)
        self.assertEqual((plan["ok"], plan["mode"]), (False, "refused"))
        self.assertGreater(plan["missing_mb"], 500)
        self.assertIn(str(plan["missing_mb"]), plan["summary"])
        # One more phone with that much room (plus margin and its own working space) is enough
        extra = phone("node3", plan["missing_mb"] + 400 + 400)
        self.assertTrue(ms.plan_model_split(model(), [*phones, extra])["ok"])

    def test_bigger_context_needs_more(self) -> None:
        phones = [phone(f"node{i}", 3400) for i in range(1, 9)]
        small, big = (ms.plan_model_split(model(), phones, ctx) for ctx in (2048, 32768))
        self.assertGreater(big["needed_mb"], small["needed_mb"] + 3000)
        self.assertGreater(len(big["parts"]), len(small["parts"]))
        self._check(big, phones)

    def test_context_limits(self) -> None:
        plan = ms.plan_model_split(model(context_length=1024), [phone("node1", 7000, 8000)], 4096)
        self.assertEqual(plan["ctx"], 1024)
        self.assertTrue(any("1024 tokens" in line for line in plan["explanation"]))
        for bad in (0, 100, 10 ** 9, True, "2048"):
            with self.subTest(bad), self.assertRaises(ValueError):
                ms.plan_model_split(model(), [], bad)  # type: ignore[arg-type]

    def test_leaves_out_phones_that_cannot_run_it(self) -> None:
        phones = [phone("node1", 7000, 8000, tier=1), phone("node2", 7000, 8000, arch="armv7l"), phone("node3", 7000, 8000, tier=2)]
        plan = ms.plan_model_split(model(), phones)
        self.assertFalse(plan["ok"])
        self.assertEqual(sum("is left out" in line for line in plan["explanation"]), 3)
        self.assertTrue(ms.plan_model_split(model(), [{**phones[2], "podman": True}])["ok"])

    def test_head_needs_storage_for_the_file(self) -> None:
        full, roomy = phone("node1", 3600, disk_free_mb=1000), phone("node2", 3400, disk_free_mb=20000)
        self.assertEqual(ms.plan_model_split(model(), [full, roomy])["head"]["node_id"], "node2")
        third = phone("node3", 3300, disk_free_mb=100)
        self.assertEqual(ms.plan_model_split(model(), [full, third, roomy])["head"]["node_id"], "node2")
        self.assertIn("storage", ms.plan_model_split(model(), [full, third])["summary"])

    def test_families_that_do_not_work(self) -> None:
        for arch, word in (("bert", "not a chat model"), ("clip", "not a chat model"), ("mamba", "not supported")):
            with self.subTest(arch):
                plan = ms.plan_model_split(model(architecture=arch), [phone("node1", 9000, 9000)])
                self.assertFalse(plan["ok"])
                self.assertIn(word, plan["summary"])

    def test_same_input_same_plan_and_no_doubles(self) -> None:
        phones = [phone(f"node{i}", 2400) for i in range(1, 7)]
        self.assertEqual(ms.plan_model_split(model(), phones), ms.plan_model_split(model(), phones[::-1]))
        with self.assertRaisesRegex(ValueError, "twice"):
            ms.plan_model_split(model(), [phones[0], phones[0]])

    def test_many_sizes(self) -> None:
        for free in range(700, 5000, 230):
            for count in (1, 2, 3, 5, 9, 20):
                phones = [phone(f"node{i}", free + 37 * i, 4000 + 100 * i, cpu=i % 4) for i in range(count)]
                plan = ms.plan_model_split(model(), phones)
                with self.subTest(free=free, count=count):
                    if plan["ok"]:
                        self._check(plan, phones)
                    else:
                        self.assertGreater(plan["missing_mb"], 0)


class ProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.plan = ms.plan_model_split(model(), [phone(f"node{i}", 2400) for i in range(1, 7)])
        self.assertGreaterEqual(len(self.plan["parts"]), 2)
        self.profiles = ms.build_model_profiles(self.plan, "big-chat", URL, SHA)

    def test_names_order_and_validity(self) -> None:
        count = len(self.plan["parts"])
        names = [p["name"] for p in self.profiles]
        self.assertEqual(names, [f"big-chat-part-{i}" for i in range(1, count + 1)] + ["big-chat", "big-chat-stack"])
        for profile in self.profiles:
            self.assertEqual(validate_profile(profile), profile)
            review = analyze_profile_security(profile)
            self.assertTrue(review["valid"], review["errors"])
            self.assertNotEqual(review["risk_level"], "blocked")

    def test_only_the_heads_phone_reaches_the_parts(self) -> None:
        for part in self.profiles[:-2]:
            self.assertEqual(part["ports"], [{
                "proto": "tcp", "internal": ms.RPC_PORT, "expose": None, "allow_from": self.plan["head"]["addresses"],
            }])
        for bad in ([], ["192.168.1.0/24"], ["0.0.0.0/0"], ["phone.local"]):
            plan = {**self.plan, "head": {**self.plan["head"], "addresses": bad}}
            with self.subTest(bad), self.assertRaises(ValueError):
                ms.build_model_profiles(plan, "big-chat", URL, SHA)

    def test_hardening(self) -> None:
        for profile in self.profiles[:-1]:
            box = profile["adapters"]["tier3_docker"]
            self.assertEqual((box["cap_drop"], box["cap_add"], box["network_mode"]), (["ALL"], [], "bridge"))
            self.assertTrue(box["no_new_privileges"] and box["run_as_worker_user"] and box["read_only"])
            self.assertEqual(box["pids_limit"], 256)
            self.assertRegex(box["image"], r":server-b\d+$")
            self.assertGreaterEqual(profile["max_ram_mb"], profile["min_ram_mb"])

    def test_head_settings(self) -> None:
        env = self.profiles[-2]["env_defaults"]
        self.assertEqual(env["LLAMA_API_KEY"], "{{secret:big-chat:sk-key}}")
        self.assertEqual((env["MODEL_URL"], env["MODEL_SHA256"]), (URL, SHA))
        self.assertEqual(env["RPC_SERVERS"].count("{{service:big-chat-part-"), len(self.plan["parts"]))
        self.assertEqual(sum(int(n) for n in env["TENSOR_SPLIT"].split(",")), int(env["SPLIT_LAYERS"]))

    def test_stack_pins_every_app_to_its_phone_and_starts_the_head_last(self) -> None:
        stack = self.profiles[-1]
        self.assertTrue(stack["spread"])
        planned = [m["node_id"] for m in [*self.plan["parts"], self.plan["head"]]]
        self.assertEqual([s["node"] for s in stack["services"]], planned)
        self.assertEqual(stack["services"][-1]["app"], "big-chat")

    def test_one_phone_gives_one_app(self) -> None:
        plan = ms.plan_model_split(model(), [phone("node1", 7000, 8000)])
        profiles = ms.build_model_profiles(plan, "big-chat", URL, SHA)
        self.assertEqual([p["name"] for p in profiles], ["big-chat"])
        self.assertNotIn("RPC_SERVERS", profiles[0]["env_defaults"])

    def test_refuses_bad_input(self) -> None:
        refused = ms.plan_model_split(model(), [phone("node1", 1000)])
        for plan, name, url, sha in (
            (refused, "big-chat", URL, SHA), (self.plan, "Big Chat", URL, SHA), (self.plan, "a" * 40, URL, SHA),
            (self.plan, "big-chat", "http://example.org/m.gguf", SHA), (self.plan, "big-chat", URL + "'$(id)", SHA),
            (self.plan, "big-chat", "https://example.org/{{secret:mqtt}}/m.gguf", SHA),  # sent to that server, filled in
            (self.plan, "big-chat", URL, ""), (self.plan, "big-chat", URL, "Z" * 64),
        ):
            with self.subTest(name=name, url=url, sha=sha), self.assertRaises(ValueError):
                ms.build_model_profiles(plan, name, url, sha)

    def test_catalog_takes_them(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            catalog = AppCatalog(apps_dir=REPO / "apps", custom_dir=Path(tmp))
            for profile in self.profiles:
                catalog.import_profile(profile)
            self.assertEqual(catalog.get_profile("big-chat-stack")["services"][-1]["app"], "big-chat")

    def test_no_port_clash_with_the_catalog(self) -> None:
        ports = {p.get("expose") for profile in AppCatalog(apps_dir=REPO / "apps").list_profiles() for p in profile.get("ports") or []}
        self.assertNotIn(ms.API_PORT, ports)


class ClusterTests(unittest.TestCase):
    def _snap(self, node_id: str, host: str, **health: Any) -> Any:
        node = SimpleNamespace(id=node_id, cordoned=False, tags=[], role="worker", tier=3, pool="docker", all_hosts=lambda: [host, "127.0.0.1"])
        base = {"service_features": ["port_allow_from"], "mem_available_mb": 3000, "ram_reserved_mb": 500, "mem_total_mb": 4000,
                "cpu_cores": 8, "arch": "aarch64", "tier": 3, "disk_free_gb": 10.5, "tools": {"docker": True}}
        return SimpleNamespace(node=node, online=True, health={**base, **health})

    def test_phone_list(self) -> None:
        snaps = [self._snap("node1", "192.168.1.11"), self._snap("node2", "192.168.1.12", service_features=[]),
                 self._snap("node3", "192.168.1.13", overheated=True), self._snap("node4", "192.168.1.14", tools={"docker": False}),
                 self._snap("node5", "192.168.1.15")]
        with mock.patch("phonecluster.routing.resolve_node_tier_and_pool", lambda node, health: (3, "docker")):
            phones = ms.phones_from_snapshots(snaps, quarantined=["node5"])
        self.assertEqual(len(phones), 1)
        self.assertEqual(phones[0], {
            "node_id": "node1", "ram_free_mb": 2500, "ram_total_mb": 4000, "cpu_score": 8.0, "tier": 3, "arch": "arm64",
            "podman": False, "addresses": ["192.168.1.11"], "disk_free_mb": 10752,
        })


class StartScriptTests(unittest.TestCase):
    SCRIPT = REPO / ms.START_SCRIPT

    def _run(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "bin"
            fake.mkdir()
            (fake / "sleep").write_text("#!/bin/sh\nexit 0\n")
            (fake / "sleep").chmod(0o755)
            done = Path(tmp) / f"llama-{self._build()}"  # counts as installed, so nothing is downloaded
            done.mkdir()
            (done / ".complete").touch()
            return subprocess.run(["sh", str(self.SCRIPT), *args], capture_output=True, text=True, timeout=180,
                                  env={"PATH": f"{fake}{os.pathsep}{os.environ['PATH']}", "SPLIT_DATA_DIR": tmp, **env})

    def _build(self) -> str:
        found = re.search(r"^BUILD=(b\d+)$", self.SCRIPT.read_text(encoding="utf-8"), re.M)
        assert found
        return found.group(1)

    def test_same_build_as_the_image_and_real_checksums(self) -> None:
        self.assertTrue(ms.LLAMA_IMAGE.endswith(f":server-{self._build()}"))
        sums = re.findall(r"^SHA_\w+=(.*)$", self.SCRIPT.read_text(encoding="utf-8"), re.M)
        self.assertEqual(len(sums), 2)
        for value in sums:
            self.assertRegex(value, r"^[0-9a-f]{64}$")
            self.assertGreater(len(set(value)), 8)

    def test_refuses_to_start_without_a_key_or_with_odd_values(self) -> None:
        good = {"MODEL_URL": URL, "MODEL_SHA256": SHA, "LLAMA_API_KEY": "sk-abc"}
        cases = [
            ({**good, "LLAMA_API_KEY": ""}, "without a login"), ({**good, "LLAMA_API_KEY": "{{secret:x}}"}, "not a usable key"),
            ({**good, "RPC_SERVERS": "a:1;id"}, "RPC_SERVERS"), ({**good, "TENSOR_SPLIT": "1,x"}, "TENSOR_SPLIT"),
            ({**good, "SPLIT_LAYERS": "-1"}, "SPLIT_LAYERS"), ({**good, "MODEL_SHA256": "ABC"}, "MODEL_SHA256"),
            ({**good, "MODEL_URL": "http://example.org/x"}, "https"),
        ]
        for env, message in cases:
            with self.subTest(message):
                res = self._run("head", **env)
                self.assertEqual(res.returncode, 1)
                self.assertIn(message, res.stderr)
        self.assertIn("usage", self._run().stderr)

    def test_a_part_that_stays_away_is_asked_less_often(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            build = Path(tmp) / f"llama-{self._build()}"
            build.mkdir()
            (build / ".complete").touch()
            for name in (f"model-{SHA}.gguf", "pauses"):
                (Path(tmp) / name).touch()
            (Path(tmp) / "sleep").write_text(f'#!/bin/sh\necho "$1" >> "{tmp}/pauses"\n')
            (build / "llama-server").write_text(
                f'#!/bin/sh\ncase "$*" in *--list-devices*) [ "$(grep -c . "{tmp}/pauses")" -lt 9 ] || echo "RPC0: (9 MiB)" ;;\n'
                f'*) kill "$PPID" ;; esac\n')
            for tool in (Path(tmp) / "sleep", build / "llama-server"):
                tool.chmod(0o755)
            res = subprocess.run(["sh", str(self.SCRIPT), "head"], capture_output=True, text=True, timeout=30, env={
                "PATH": f"{tmp}{os.pathsep}{os.environ['PATH']}", "SPLIT_DATA_DIR": tmp, "MODEL_URL": URL, "MODEL_SHA256": SHA,
                "LLAMA_API_KEY": "sk-abc", "RPC_SERVERS": "127.0.0.1:1"})
            self.assertEqual(res.returncode, 0, res.stderr)
            pauses = (Path(tmp) / "pauses").read_text(encoding="utf-8").split()
        self.assertEqual(pauses[:9], ["5", "10", "15", "20", "25", "30", "30", "30", "30"])

    def test_brackets_in_the_address_of_a_model(self) -> None:
        res = self._run("head", MODEL_URL="https://127.0.0.1:1/model[Q4].gguf", MODEL_SHA256=SHA, LLAMA_API_KEY="sk-abc")
        self.assertIn("download stopped", res.stderr)
        self.assertNotIn("bad range", res.stderr)


if __name__ == "__main__":
    unittest.main()
