"""The Master's SD card died: phones accept the replacement and refuse the old Master, and nothing else changes."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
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
from phonecluster.backup_offsite import OffsiteManager, key_to_text  # noqa: E402
from phonecluster.config import ClusterConfig, NodeConfig, SafetyConfig, load_config, save_config  # noqa: E402
from phonecluster.master import MasterController  # noqa: E402
from phonecluster.state_vault import create_master_state_snapshot  # noqa: E402
from phonecluster.worker import WorkerHTTPServer, WorkerState  # noqa: E402
from test_backup_offsite import ACCESS, SECRET, FakeS3  # noqa: E402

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


class RestoreTests(PhoneFixture):
    """`pc master restore` on an empty machine, with nothing but the folder of copies and the key."""

    KEY = bytes(range(32))
    PRIVATE = {
        "old/cron.json": '{"enabled": true, "jobs": []}',
        "old/ssh_known_hosts": "[192.0.2.21]:8022 ssh-ed25519 AAAA\n",
        "home/.phonecluster/secrets.vault": "vault",
        "home/.phonecluster/secrets.key": "s" * 32,
        "home/.phonecluster/tls/worker-key.pem": "old identity",
        "home/.local/share/phonecluster/tls/ingress-ca/ca-key.pem": "ca key",
        "home/.local/share/phonecluster/tls/ingress-ca/ca-cert.pem": "ca cert",
        "home/.ssh/known_hosts": "192.0.2.21 ssh-ed25519 AAAA\n",
    }

    def setUp(self) -> None:
        super().setUp()
        self.root = Path(self.dir.name)
        self.usb = self.root / "home" / "drive" / "phonecluster"
        self.usb.mkdir(parents=True)
        self.key_text = self.root / "key.txt"
        self.key_text.write_text(key_to_text(self.KEY) + "\n")
        env = mock.patch.dict(os.environ, {"HOME": str(self.root / "home"), "PHONECLUSTER_INGRESS_CA_DIR": ""})
        env.start()
        self.addCleanup(mock.patch.stopall)
        for target, value in {
            "phonecluster.cli._dashboard_service": mock.Mock(return_value=True),
            "phonecluster.onboard.ensure_master_ssh_key": lambda: {"public_key": "ssh-ed25519 AAAAnew pi@new"},
            "phonecluster.state_vault._default_repo_root": lambda: self.root / "repo",
            "phonecluster.master_recovery.Mastership._post": self.post,
            "phonecluster.offsite_targets.mount_problem": lambda *_a: "",
        }.items():
            mock.patch(target, value).start()
        mock.patch.dict(OffsiteManager.__init__.__kwdefaults__, {"mount_check": lambda *_a: ""}).start()
        self.service = cli._dashboard_service
        self.a, self.b = self.phone("a"), self.phone("b")
        self.off: set[str] = set()
        self.claims: list[tuple[str, dict]] = []
        for rel, text in self.PRIVATE.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.old = self.config("old", ClusterConfig(
            cluster_name="home", auth_token=TOKEN, app_secret_key="k" * 40,
            nodes=[NodeConfig(id="node0", host="192.0.2.10", role="master"), *(
                NodeConfig(id=p.state.node_id, host="127.0.0.1", worker_port=p.server_address[1], legacy_http=True)
                for p in (self.a, self.b))]))
        self.old.parent.joinpath("apps_state.json").write_text(json.dumps(
            {"apps": {"notes": {"node_id": "a", "installation_id": "i" * 32}}}))

    def config(self, name: str, cfg: ClusterConfig) -> Path:
        path = self.root / name / "cluster.json"
        path.parent.mkdir(exist_ok=True)
        cfg.auto_update.backup_key_file = str(self.root / "backup.key") if name == "old" else ""
        cfg.backups = {"offsite": {"type": "local_dir", "path": str(self.usb)}} if name == "old" else {}
        cfg.auto_update.extra_backup_roots = [str(self.usb.parent)] if name == "old" else []
        save_config(cfg, path)
        return path

    def post(self, node: NodeConfig, payload: dict, timeout: float) -> tuple[int, dict]:
        srv = {"a": self.a, "b": self.b}.get(node.id)
        if srv is None or node.id in self.off:
            return 0, {"error": "no route"}
        self.claims.append((node.id, payload))
        return self.ask(srv, "/master/claim", payload, term=payload["term"])

    def store(self, *, whole: bool = True) -> Path:
        """What the running old Master stores by itself."""
        (self.root / "backup.key").write_bytes(self.KEY)
        (self.root / "backup.key").chmod(0o600)
        ctrl = MasterController(load_config(self.old))
        ctrl.app_backups._config_path = self.old
        before = set(self.usb.iterdir())
        real = create_master_state_snapshot
        with mock.patch("phonecluster.backup_offsite.create_master_state_snapshot",
                        side_effect=lambda **k: real(**{**k, "private_home": k["private_home"] if whole else None})):
            res = OffsiteManager(ctrl, run_async=False).push()
        self.assertTrue(res["ok"], res)
        return (set(self.usb.iterdir()) - before).pop()

    def restore(self, *more: str, home: str = "home2", stdin: str = "") -> tuple[int, str]:
        if not (self.root / "new").exists():
            self.config("new", ClusterConfig(cluster_name="fresh", auth_token="another-token-1", nodes=[
                NodeConfig(id="node0", host="192.0.2.50", role="master")]))
        (self.root / home).mkdir(exist_ok=True)
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": str(self.root / home)}), mock.patch("sys.stdin", io.StringIO(stdin)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["--config", str(self.root / "new" / "cluster.json"), "master", "restore", "--address", "192.0.2.50",
                             *(more or ("--from", str(self.usb.parent), "--key-file", str(self.key_text)))])
        return code, out.getvalue()

    def test_a_new_machine_becomes_the_master(self) -> None:
        self.store()
        self.off = {"b"}
        code, out = self.restore()
        self.assertEqual(code, 0, out)
        self.assertIn("2 phones, 1 apps", out)
        self.assertIn("a: OK", out)
        self.assertIn("b: OFF", out)
        self.assertIn("192.0.2.10, this one has 192.0.2.50", out)
        cfg = load_config(self.root / "new" / "cluster.json")
        self.assertEqual((cfg.auth_token, cfg.app_secret_key, cfg.nodes[0].host), (TOKEN, "k" * 40, "192.0.2.50"))
        self.assertGreater(cfg.master_term, 0)
        self.assertEqual(self.a.state.master_term, cfg.master_term)
        self.assertEqual(self.claims[-1][1]["ssh_pubkey"], "ssh-ed25519 AAAAnew pi@new")
        for rel, text in self.PRIVATE.items():
            path = self.root / rel.replace("old/", "new/").replace("home/", "home2/")
            self.assertEqual(path.read_text(), text, rel)
            if "key" in path.name or "vault" in path.name:
                self.assertEqual(path.stat().st_mode & 0o777, 0o600, rel)
        self.assertIn("notes", json.loads((self.root / "new" / "apps_state.json").read_text())["apps"])
        self.assertEqual(Path(cfg.auto_update.backup_key_file).read_bytes(), self.KEY)
        self.assertEqual([c.args[0] for c in self.service.call_args_list], ["stop", "start"])

    def test_the_key_is_checked_before_anything_changes(self) -> None:
        self.store()
        for text, says in ((key_to_text(b"x" * 32), "another backup key"), ("ABCD EFGH", "typing mistake")):
            code, out = self.restore("--from", str(self.usb), stdin=text + "\n")
            self.assertEqual(code, 1)
            self.assertIn(says, out)
        self.assertEqual(load_config(self.root / "new" / "cluster.json").cluster_name, "fresh")
        self.service.assert_not_called()
        self.assertEqual(self.claims, [])

    def test_a_cluster_that_is_there_is_not_replaced_by_accident(self) -> None:
        self.store()
        self.assertEqual(self.restore()[0], 0)
        path = self.root / "new" / "cluster.json"
        before = path.read_bytes()
        code, out = self.restore()
        self.assertEqual((code, path.read_bytes()), (1, before))
        self.assertIn("already the Master of this cluster: 2 phones (a, b), 1 apps", out)
        code, out = self.restore("--from", str(self.usb), "--key-file", str(self.key_text), "--replace-cluster")
        self.assertEqual(code, 0, out)
        kept = [p for p in path.parent.glob("before-settings-*") if (p / "cluster.json").exists()
                and (p / "cluster.json").read_bytes() == before]
        self.assertTrue(kept, "the settings that were replaced are gone")

    def test_an_interrupted_restore_is_simply_repeated(self) -> None:
        self.store()
        with mock.patch("phonecluster.backup_offsite.save_config", side_effect=OSError("power cut")):
            self.assertEqual(self.restore()[0], 1)
        self.assertEqual(load_config(self.root / "new" / "cluster.json").cluster_name, "fresh")
        self.assertEqual(self.claims, [])
        code, out = self.restore("--from", str(self.usb), "--key-file", str(self.key_text), "--replace-cluster")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.a.state.master_term, load_config(self.root / "new" / "cluster.json").master_term)

    def test_a_copy_from_an_older_version_says_what_is_not_in_it(self) -> None:
        self.store(whole=False)
        code, out = self.restore()
        self.assertEqual(code, 0, out)
        self.assertIn("made by an older PhoneCluster", out)
        self.assertIn("the phones refuse it", out)
        self.assertEqual(load_config(self.root / "new" / "cluster.json").auth_token, TOKEN)
        self.assertFalse((self.root / "home2" / ".phonecluster" / "secrets.vault").exists())

    def test_from_s3_storage_and_it_stays_the_place_for_new_copies(self) -> None:
        for name in ("secrets.vault", "secrets.key"):
            (self.root / "home" / ".phonecluster" / name).unlink()  # let the program make real ones
        copy = self.store()
        srv = FakeS3()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        srv.objects[f"phonecluster/{copy.name}"] = copy.read_bytes()
        code, out = self.restore("--type", "s3", "--endpoint", srv.url, "--allow-http", "on", "--region", srv.region,
                                 "--bucket", srv.bucket, "--access-key-id", ACCESS, "--key-file", str(self.key_text),
                                 stdin=SECRET + "\n")
        self.assertEqual(code, 0, out)
        self.assertNotIn(SECRET, out + (self.root / "new" / "cluster.json").read_text())
        with mock.patch.dict(os.environ, {"HOME": str(self.root / "home2")}):
            ctrl = MasterController(load_config(self.root / "new" / "cluster.json"))
            ctrl.app_backups._config_path = self.root / "new" / "cluster.json"
            self.assertEqual(len(ctrl.offsite.list_remote()["settings"]), 1)

    def test_apps_that_the_old_master_had_paused_are_named(self) -> None:
        self.store()
        rows = {"services": [{"name": "notes", "status": "stopped"}, {"name": "web", "status": "running"}]}
        with mock.patch("phonecluster.apps.AppManager._worker_request", return_value=(200, rows)):
            code, out = self.restore()
        self.assertEqual(code, 0, out)
        self.assertIn("notes is stopped. Start it, unless that is on purpose: pc apps start notes --node a", out)
        self.assertNotIn("web is stopped", out)

    def test_phones_with_an_older_program_are_named(self) -> None:
        self.store()
        with mock.patch("phonecluster.master_recovery.Mastership._post", return_value=(404, {"error": "not found"})):
            code, out = self.restore()
        self.assertEqual(code, 0, out)
        self.assertIn("Update a, b, so that they refuse the old Master", out)
        self.assertNotIn("the phones refuse it", out)

    def test_a_phone_that_was_off_accepts_the_new_master_when_it_returns(self) -> None:
        self.store()
        self.off = {"b"}
        self.assertEqual(self.restore()[0], 0)
        self.assertEqual(self.b.state.master_term, 0)
        self.off = set()
        with mock.patch.dict(os.environ, {"HOME": str(self.root / "home2")}):
            ctrl = MasterController(load_config(self.root / "new" / "cluster.json"))
            ctrl.reliability_daemon = True
            with mock.patch.object(ctrl, "_run_automation"):
                ctrl.cluster_summary()
        self.assertEqual(self.b.state.master_term, ctrl.config.master_term)


if __name__ == "__main__":
    unittest.main()
