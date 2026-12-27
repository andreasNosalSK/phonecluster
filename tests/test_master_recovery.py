"""The Master's SD card died: phones accept the replacement and refuse the old Master, and nothing else changes."""

from __future__ import annotations

import contextlib
import hashlib
import io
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
from phonecluster import attention, cli, doctor  # noqa: E402
from phonecluster.config import ClusterConfig, NodeConfig, SafetyConfig, load_config, save_config  # noqa: E402
from phonecluster.master import MasterController  # noqa: E402
from phonecluster.worker import WorkerHTTPServer, WorkerState  # noqa: E402

TOKEN = "tok-12345678"
PROOF = "p" * 64
KNOWN = hashlib.sha256(PROOF.encode()).hexdigest()
SEAL = "5" * 32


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
        return self.ask(srv, "/master/claim", {"node_id": srv.state.node_id, "term": term, "recovery_hash": KNOWN,
                                                "seal": SEAL, **more})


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
        good = {"node_id": "n1", "term": 5, "recovery_hash": KNOWN, "seal": SEAL}
        self.assertEqual(self.ask(srv, "/master/claim", good, token="wrong-token-123")[0], 401)
        for change, code in (({"node_id": "n2"}, 409), ({"term": True}, 400), ({"term": -1}, 400), ({"term": 2**60}, 400),
                             ({"term": "5"}, 400), ({"recovery_hash": "x"}, 400), ({"recovery_hash": None}, 400),
                             ({"seal": None}, 400)):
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
        srv.state.claim_master({"node_id": "n1", "term": 0, "recovery_hash": KNOWN, "seal": SEAL}, "192.0.2.1")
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


class TwoMasterTests(PhoneFixture):
    """The real Master against real workers on loopback."""

    def setUp(self) -> None:
        super().setUp()
        home = mock.patch("pathlib.Path.home", return_value=Path(self.dir.name) / "home")
        home.start()
        self.addCleanup(home.stop)

    def master(self, name: str, *phones: WorkerHTTPServer, **fields) -> MasterController:
        path = Path(self.dir.name) / name / "cluster.json"
        path.parent.mkdir(exist_ok=True)
        cfg = ClusterConfig(cluster_name="c", auth_token=TOKEN, app_secret_key="k" * 40, nodes=[
            NodeConfig(id=p.state.node_id, host="127.0.0.1", worker_port=p.server_address[1], legacy_http=True)
            for p in phones], **fields)
        save_config(cfg, path)
        return self.open(path)

    def open(self, path: Path) -> MasterController:
        ctrl = MasterController(load_config(path))
        ctrl.reliability_daemon = True
        self.ran: list[str] = []
        for part in ("failover", "app_backups", "offsite", "cron"):
            mock.patch.object(getattr(ctrl, part), "tick", side_effect=lambda *_a, part=part: self.ran.append(part)).start()
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(ctrl.alerts, "dispatch", side_effect=lambda key, *_a, **_k: self.ran.append(key)).start()
        return ctrl

    def test_the_old_master_stops_when_the_new_one_is_in_charge(self) -> None:
        a, b = self.phone("a"), self.phone("b")
        old, new = self.master("old", a, b), self.master("new", a, b)
        self.assertTrue(old.cluster_summary()["nodes"][0]["online"])
        self.assertTrue(b.state._recovery_hash, "the running Master did not prepare the phone")
        self.assertEqual({r["state"] for r in new.mastership.take_over()}, {"ok"})
        self.ran.clear()
        nodes = old.cluster_summary()["nodes"]
        self.assertFalse(nodes[0]["online"])
        self.assertFalse(old.check_node_health(old.config.nodes[0]).unreachable)  # that would move its apps
        self.assertIn("another Master has taken over", nodes[0]["error"])
        self.assertEqual(self.ran, [])
        self.assertTrue(new.cluster_summary()["nodes"][1]["online"])
        # It stays quiet after a restart too, even while no phone can be asked.
        again = self.open(Path(self.dir.name) / "old" / "cluster.json")
        self.assertTrue(again.mastership.superseded())
        self.assertEqual(doctor._master_copy_checks(again.config)[0].name, "This Master")
        items = attention.gather(again, radios_view=lambda _c: {}, remote_view=lambda _c: {})
        self.assertEqual(items[0]["id"], "replaced", items)

    def test_the_owner_can_put_the_old_master_back_in_charge(self) -> None:
        a = self.phone("a")
        old, new = self.master("old", a), self.master("new", a)
        new.mastership.take_over()
        old.cluster_summary()
        path = Path(self.dir.name) / "old" / "cluster.json"
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["--config", str(path), "master", "takeover"]), 1)  # nobody said yes
            self.assertEqual(cli.main(["--config", str(path), "master", "takeover", "--yes"]), 0)
        self.assertIn("a: OK", out.getvalue())
        old = self.open(path)
        self.assertTrue(old.cluster_summary()["nodes"][0]["online"])
        self.assertIn("failover", self.ran)
        self.assertFalse(new.cluster_summary()["nodes"][0]["online"])
        self.assertTrue(new.mastership.superseded())

    def test_a_wrong_clock_does_not_keep_a_new_master_out(self) -> None:
        a = self.phone("a")
        old, new = self.master("old", a), self.master("new", a)
        old.mastership.take_over()
        self.assertEqual(new.mastership.take_over(now_fn=lambda: 0.0)[0]["state"], "ok")
        self.assertEqual(new.config.master_term, old.config.master_term + 1)

    def test_a_phone_that_was_off_is_told_when_it_returns(self) -> None:
        a = self.phone("a", allowed_client_ips={"192.0.2.1"})  # knows only the address of the old Master
        old, new = self.master("old", a), self.master("new", a)
        a.state.claim_master({"node_id": "a", "term": 0, "seal": SEAL,
                              "recovery_hash": old.mastership._known(old.config.nodes[0])}, "192.0.2.1")
        with mock.patch.object(new.mastership, "_post", return_value=(0, {"error": "no route"})):
            self.assertEqual(new.mastership.take_over()[0]["state"], "off")
        new.cluster_summary()
        self.assertEqual(a.state.master_term, new.config.master_term)
        self.assertTrue(new.cluster_summary()["nodes"][0]["online"])

    def test_one_phone_cannot_stop_the_master_with_a_lie(self) -> None:
        a = self.phone("a")
        ctrl = self.master("m", a)
        a.state.master_term, a.state._term_seal = 2**52, "0" * 32
        self.assertIn("another Master", ctrl.cluster_summary()["nodes"][0]["error"])
        self.assertFalse(ctrl.mastership.superseded())
        self.assertIn("app_backups", self.ran)

    def test_a_phone_with_an_older_program_goes_on_working(self) -> None:
        a = self.phone("a")
        ctrl = self.master("m", a)
        with mock.patch.object(ctrl.mastership, "_post", return_value=(404, {"error": "not found"})):
            self.assertEqual(ctrl.mastership.take_over()[0]["state"], "old")
        self.assertTrue(ctrl.cluster_summary()["nodes"][0]["online"])

    def test_a_replaced_master_does_not_report_that_all_is_well(self) -> None:
        ctrl = self.master("m", self.phone("a"))
        ctrl.config.alerts.enabled, ctrl.config.alerts.deadman_ping_url = True, "https://example.invalid/ping"
        for replaced, pings in ((False, 1), (True, 0)):
            stop = mock.Mock(is_set=mock.Mock(side_effect=[False, True]))
            with mock.patch.object(ctrl.mastership, "superseded", return_value=replaced), \
                    mock.patch.object(ctrl.alerts, "ping_deadman_once") as ping, \
                    mock.patch.object(ctrl.alerts, "_deadman_due", return_value=True), \
                    mock.patch.object(ctrl.alerts, "_stop_event", stop):
                ctrl.alerts._deadman_loop()
            self.assertEqual(ping.call_count, pings)


if __name__ == "__main__":
    unittest.main()
