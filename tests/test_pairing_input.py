"""Pairing: answers that are not what the protocol asks for are refused like a wrong PIN, not with a crash."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from phonecluster import pairing
from phonecluster.config import create_default_config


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


if __name__ == "__main__":
    unittest.main()
