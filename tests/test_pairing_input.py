"""Pairing: answers that are not what the protocol asks for are refused like a wrong PIN, not with a crash."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from phonecluster import pairing
from phonecluster.config import ConfigConflictError, NodeConfig, create_default_config, load_config, save_config


class PairingInputTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def test_a_proof_that_is_not_hex_counts_as_a_failed_request(self) -> None:
        cfg = create_default_config(master_host="127.0.0.1", worker_hosts=[])
        manager = pairing.PairingManager(cfg, self.dir / "cluster.json", enable_beacon=False, fail_delay_sec=0)
        manager.open_session(ttl_sec=60)
        self.addCleanup(manager.close_session)
        _, hello = manager.public_hello()
        answers = []
        for _ in range(40):
            _, pub = pairing.generate_dh_keypair()
            answers.append(manager.complete_pairing("127.0.0.1", {
                "session_id": hello["session_id"], "dh_pub": format(pub, "x"), "client_proof": "\u017e" * 64, "metadata": {}})[0])
        self.assertEqual(answers[0], 400)
        self.assertEqual(answers[-1], 429, "nobody may ask for the slow key computation without end")

    def test_join_explains_a_master_that_answers_nonsense(self) -> None:
        _, pub = pairing.generate_dh_keypair()
        hello = {"session_id": "s", "dh_pub": format(pub, "x"), "salt": "00" * 16}

        class Master(BaseHTTPRequestHandler):
            def _answer(self, data: dict) -> None:
                body = json.dumps(data).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                self._answer(hello)

            def do_POST(self) -> None:  # noqa: N802
                self.rfile.read(int(self.headers["Content-Length"]))
                self._answer({"server_proof": "\u017e" * 64})

            def log_message(self, *_args: object) -> None:
                pass

        server = HTTPServer(("127.0.0.1", 0), Master)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def join(expected: str = "") -> str:
            with self.assertRaises(RuntimeError) as caught:
                pairing.join_cluster_via_pairing("127.0.0.1", server.server_address[1], "123456", self.dir / "worker.json",
                                                 expected_fingerprint=expected, enable_tls=False)
            return str(caught.exception)

        self.assertIn("proof failed", join())
        self.assertIn("fingerprint mismatch", join("12\u201334"))  # a dash as some web pages print it
        hello["fingerprint"] = "\u017e"
        self.assertIn("fingerprint mismatch", join())
        self.assertFalse((self.dir / "worker.json").exists())



class SettingsChangeWhilePairingTests(unittest.TestCase):
    """`pc pair` waits for minutes with the settings it read. The dashboard may save others meanwhile."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "cluster.json"
        save_config(create_default_config(master_host="192.0.2.1", worker_hosts=[]), self.path)
        self.manager = pairing.PairingManager(load_config(self.path), self.path, enable_beacon=False, fail_delay_sec=0)
        self.pin = self.manager.open_session(ttl_sec=60, max_devices=3)["pin"].replace("-", "")
        self.addCleanup(self.manager.close_session)

    def change(self, **values: object) -> None:
        cfg = load_config(self.path)
        for key, value in values.items():
            setattr(cfg, key, value)
        save_config(cfg, self.path)

    def pair(self, ip: str, **metadata: object) -> tuple:
        _, hello = self.manager.public_hello()
        priv, pub = pairing.generate_dh_keypair()
        key = pairing.derive_pairing_keys(self.pin, pairing.compute_shared_secret(priv, int(hello["dh_pub"], 16)),
                                          hello["salt"], hello["session_id"])[0]
        metadata = {"tier": 3, "pool": "docker", "ssh_user": "pi", **metadata}
        proof = pairing.compute_proof(key, "client", hello["session_id"], hello["dh_pub"], format(pub, "x"),
                                      json.dumps(metadata, sort_keys=True, separators=(",", ":")))
        return self.manager.complete_pairing(ip, {"session_id": hello["session_id"], "dh_pub": format(pub, "x"),
                                                  "client_proof": proof, "metadata": metadata})

    def test_the_phone_is_added_to_what_was_saved_meanwhile(self) -> None:
        nodes = load_config(self.path).nodes
        self.change(app_secret_key="k" * 43, nodes=[*nodes, NodeConfig(id="node1", host="192.0.2.7")])
        status, answer = self.pair("192.0.2.8")
        self.assertEqual(status, 200, answer)
        saved = load_config(self.path)
        self.assertEqual(saved.app_secret_key, "k" * 43)
        self.assertEqual([(n.id, n.host) for n in saved.nodes[1:]], [("node1", "192.0.2.7"), ("node2", "192.0.2.8")])

    def test_a_phone_that_pairs_again_keeps_its_entry(self) -> None:
        self.assertEqual(self.pair("192.0.2.8")[0], 200)
        first = load_config(self.path).nodes[1]
        self.change(cluster_name="renamed")
        self.assertEqual(self.pair("192.0.2.8", ssh_user="", ssh_port=2222)[0], 200)
        saved = load_config(self.path)
        self.assertEqual((saved.cluster_name, len(saved.nodes)), ("renamed", 2))
        again = saved.nodes[1]
        self.assertEqual((again.id, again.ssh_user, again.ssh_port), (first.id, "pi", 2222))
        self.assertNotEqual(again.auth_token, first.auth_token)

    def test_settings_that_cannot_be_read_or_keep_changing_are_left_alone(self) -> None:
        with mock.patch.object(pairing, "save_config", side_effect=ConfigConflictError("changed")) as save:
            status, answer = self.pair("192.0.2.8")
        self.assertEqual((status, save.call_count), (409, 4))
        self.assertIn("Restart pairing", answer["error"])
        self.assertEqual(len(self.manager.config.nodes), 1)
        self.path.write_text("{ half", encoding="utf-8")
        self.assertEqual(self.pair("192.0.2.8")[0], 409)
        self.assertEqual(self.path.read_text(encoding="utf-8"), "{ half")
        self.assertEqual(len(self.manager.config.nodes), 1)

    def test_a_full_disk_leaves_the_known_phone_as_it_was(self) -> None:
        self.assertEqual(self.pair("192.0.2.8")[0], 200)
        before = self.manager.config.to_dict()
        with mock.patch.object(pairing, "save_config", side_effect=OSError("No space left on device")):
            self.assertEqual(self.pair("192.0.2.8")[0], 500)
            self.assertEqual(self.pair("192.0.2.9")[0], 500)
        self.assertEqual(self.manager.config.to_dict(), before)


if __name__ == "__main__":
    unittest.main()
