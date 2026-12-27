"""The Master's SD card died: phones accept the replacement and refuse the old Master, and nothing else changes."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from phonecluster.auth import build_signed_auth_headers  # noqa: E402
from phonecluster.config import SafetyConfig  # noqa: E402
from phonecluster.worker import WorkerHTTPServer, WorkerState  # noqa: E402

TOKEN = "tok-12345678"
PROOF = "p" * 64
KNOWN = hashlib.sha256(PROOF.encode()).hexdigest()


class PhoneFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def phone(self, node_id: str = "n1", token: str = TOKEN, **kw) -> WorkerHTTPServer:
        """A worker on loopback. Called again with the same ID it is the same phone after a restart."""
        folder = Path(self.dir.name) / node_id
        folder.mkdir(exist_ok=True)
        state = WorkerState(node_id, "worker", token, SafetyConfig(), health_provider=lambda: {},
                            supervisor_dir=folder, workdir=folder, home_dir=folder, **kw)
        srv = WorkerHTTPServer(("127.0.0.1", 0), state)
        thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 10)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv

    def ask(self, srv: WorkerHTTPServer, path: str, payload: dict | None = None, *, term: int = 0,
            token: str = TOKEN) -> tuple[int, dict]:
        body = b"" if payload is None else json.dumps(payload).encode()
        method = "GET" if payload is None else "POST"
        req = urllib.request.Request(
            f"http://127.0.0.1:{srv.server_address[1]}{path}", data=body or None, method=method,
            headers=build_signed_auth_headers(token, method=method, path=path, body=body, term=term))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=20) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read())

    def claim(self, srv: WorkerHTTPServer, term: int, **more) -> tuple[int, dict]:
        return self.ask(srv, "/master/claim", {"node_id": srv.state.node_id, "term": term, "recovery_hash": KNOWN, **more})


class ClaimTests(PhoneFixture):
    JOB = {"command": "true", "job_id": "j1", "timeout_sec": 10}

    def test_only_the_newest_master_may_give_orders(self) -> None:
        srv = self.phone()
        self.assertEqual(self.ask(srv, "/exec", self.JOB)[0], 200)
        self.assertEqual(self.claim(srv, 5)[0], 200)
        code, body = self.ask(srv, "/exec", self.JOB)  # the old Master, or one that does not know of terms at all
        self.assertEqual((code, body["superseded_by_term"]), (409, 5))
        self.assertIn("pc master takeover", body["error"])
        self.assertEqual(self.ask(srv, "/exec", self.JOB, term=4)[0], 409)
        self.assertEqual(self.ask(srv, "/exec", self.JOB, term=5)[0], 200)
        self.assertEqual(self.claim(srv, 4)[0], 409)
        self.assertEqual(self.ask(srv, "/exec", self.JOB, term=5)[0], 200)

    def test_a_restart_does_not_let_the_old_master_back_in(self) -> None:
        self.assertEqual(self.claim(self.phone(), 5)[0], 200)
        srv = self.phone()
        self.assertEqual(self.ask(srv, "/exec", self.JOB)[0], 409)
        self.assertEqual(self.ask(srv, "/exec", self.JOB, term=5)[0], 200)

    def test_a_phone_that_joined_another_cluster_forgets_the_old_one(self) -> None:
        self.assertEqual(self.claim(self.phone(), 5)[0], 200)
        srv = self.phone(token="another-token-1")
        self.assertEqual(self.ask(srv, "/exec", self.JOB, token="another-token-1")[0], 200)

    def test_a_claim_needs_the_token_and_names_this_phone(self) -> None:
        srv = self.phone()
        good = {"node_id": "n1", "term": 5, "recovery_hash": KNOWN}
        self.assertEqual(self.ask(srv, "/master/claim", good, token="wrong-token-123")[0], 401)
        for change, code in (({"node_id": "n2"}, 409), ({"term": True}, 400), ({"term": -1}, 400), ({"term": 2**60}, 400),
                             ({"term": "5"}, 400), ({"recovery_hash": "x"}, 400), ({"recovery_hash": None}, 400)):
            with self.subTest(change):
                self.assertEqual(self.ask(srv, "/master/claim", {**good, **change})[0], code)
        self.assertEqual(srv.state.master_term, 0)

    def test_a_term_that_cannot_be_saved_is_not_accepted(self) -> None:
        srv = self.phone()
        with mock.patch.object(srv.state.supervisor, "_atomic_write_json", side_effect=OSError("disk full")):
            self.assertEqual(self.claim(srv, 5)[0], 507)
        self.assertEqual(self.ask(srv, "/exec", self.JOB)[0], 200)

    def test_a_master_with_a_new_address_needs_the_proof(self) -> None:
        srv = self.phone(allowed_client_ips={"192.0.2.1"})  # the old Master's address; the new one comes from 127.0.0.1
        self.assertEqual(self.ask(srv, "/exec", self.JOB)[0], 403)
        self.assertEqual(self.claim(srv, 5, proof=PROOF)[0], 403)  # nobody has told this phone what the proof is
        srv.state.claim_master({"node_id": "n1", "term": 0, "recovery_hash": KNOWN}, "192.0.2.1")
        for wrong in ({}, {"proof": KNOWN}, {"proof": None}, {"proof": "\ud800"}):
            self.assertEqual(self.claim(srv, 5, **wrong)[0], 403)
        self.assertEqual(self.claim(srv, 5, proof=PROOF)[0], 200)
        self.assertEqual(self.ask(srv, "/exec", self.JOB, term=5)[0], 200)
        self.assertIn("192.0.2.1", srv.state.allowed_client_ips)

    def test_the_masters_ssh_key_is_accepted_once(self) -> None:
        home = Path(self.dir.name) / "home"
        srv = self.phone()
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl pi@new"
        with mock.patch("pathlib.Path.home", return_value=home):
            for _ in range(2):
                self.assertEqual(self.claim(srv, 5, ssh_pubkey=key)[1]["ssh_key"], True)
            self.assertEqual(self.claim(srv, 5, ssh_pubkey="command=\"x\" ssh-ed25519 AAAA")[1]["ssh_key"], False)
        self.assertEqual((home / ".ssh" / "authorized_keys").read_text().count("ssh-ed25519"), 1)


if __name__ == "__main__":
    unittest.main()
