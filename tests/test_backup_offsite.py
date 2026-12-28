"""Encrypted offsite copies of app backups: targets, order of work, recovery on a new Master.

Only loopback servers, temporary folders and a stand-in for the `sftp` program. No test sleeps.
"""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import logging
import os
import re
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from xml.sax.saxutils import escape

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_failover_backups import ClusterFixture  # noqa: E402

from phonecluster import attention, cli, doctor, offsite_targets  # noqa: E402
from phonecluster.app_backups import AppBackupManager  # noqa: E402
from phonecluster.backup_offsite import (  # noqa: E402
    SETTINGS_EVERY_SEC,
    OffsiteManager,
    OffsitePolicy,
    _wanted_ids,
    key_from_text,
    key_to_text,
)
from phonecluster.config import load_config, save_config  # noqa: E402
from phonecluster.failover import FailoverManager  # noqa: E402
from phonecluster.offsite_targets import (  # noqa: E402
    LocalDirTarget,
    S3Target,
    SftpTarget,
    TargetError,
    mount_problem,
    sign_v4,
    validate_s3_endpoint,
)
from phonecluster.secrets_store import EncryptedSecretsStore  # noqa: E402
from phonecluster.state_vault import (  # noqa: E402
    VAULT_ENC_MAGIC,
    create_master_state_snapshot,
    decrypt_vault_bytes,
    encrypt_vault_bytes,
)

ACCESS = "TESTACCESSKEY"
SECRET = "test/secret+DO-NOT-LEAK"
KEY = bytes(range(32))


# ---------------------------------------------------------------------------
# A small S3 server that checks every signature with its own code
# ---------------------------------------------------------------------------

class FakeS3(ThreadingHTTPServer):
    daemon_threads = True
    page_size = 2

    def __init__(self, bucket: str = "bkt", region: str = "eu-test-1") -> None:
        super().__init__(("127.0.0.1", 0), _S3Handler)
        self.bucket, self.region = bucket, region
        self.objects: dict[str, bytes] = {}
        self.requests: list[tuple[str, str]] = []
        self.answer = None  # (status, headers, body) for every request
        self.on_put = None
        self.fail_delete = False
        threading.Thread(target=self.serve_forever, args=(0.05,), daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"


class _S3Handler(BaseHTTPRequestHandler):
    def log_message(self, *_a) -> None:
        pass

    def _reply(self, status: int, body: bytes = b"", headers: dict | None = None) -> None:
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status: int, code: str) -> None:
        # Like the real one, the answer repeats parts of the request.
        self._reply(status, f"<Error><Code>{code}</Code><AWSAccessKeyId>{ACCESS}</AWSAccessKeyId>"
                            f"<StringToSign>{SECRET}</StringToSign></Error>".encode())

    def _signature_ok(self, body: bytes) -> bool:
        m = re.fullmatch(r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/s3/aws4_request,\s*"
                         r"SignedHeaders=([a-z0-9;-]+),\s*Signature=([0-9a-f]{64})", self.headers.get("Authorization", ""))
        if not m or m[1] != ACCESS or m[3] != self.server.region:
            return False
        date = self.headers["x-amz-date"]
        path, _, query = self.path.partition("?")
        if date[:8] != m[2] or not {"host", "x-amz-date", "x-amz-content-sha256"} <= set(m[4].split(";")):
            return False
        if hashlib.sha256(body).hexdigest() != self.headers["x-amz-content-sha256"]:
            return False
        lines = [self.command, path, "&".join(sorted(query.split("&"))) if query else ""]
        lines += [f"{h}:{self.headers[h]}" for h in m[4].split(";")] + ["", m[4], self.headers["x-amz-content-sha256"]]
        scope = f"{m[2]}/{m[3]}/s3/aws4_request"
        text = f"AWS4-HMAC-SHA256\n{date}\n{scope}\n" + hashlib.sha256("\n".join(lines).encode()).hexdigest()

        def h(key: bytes, msg: str) -> bytes:
            return hmac.new(key, msg.encode(), hashlib.sha256).digest()

        k = h(h(h(h(b"AWS4" + SECRET.encode(), m[2]), m[3]), "s3"), "aws4_request")
        return hmac.compare_digest(h(k, text).hex(), m[5])

    def _serve(self) -> None:
        srv: FakeS3 = self.server
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urllib.parse.urlsplit(self.path)
        srv.requests.append((self.command, self.path))
        if srv.answer is not None:
            return self._reply(srv.answer[0], srv.answer[2], srv.answer[1])
        if not self._signature_ok(body):
            return self._error(403, "SignatureDoesNotMatch")
        path = urllib.parse.unquote(url.path)
        root = f"/{srv.bucket}"
        if path != root and not path.startswith(root + "/"):
            return self._error(404, "NoSuchBucket")
        key = path[len(root) + 1:]
        if self.command == "GET" and not key:
            q = dict(urllib.parse.parse_qsl(url.query))
            names = sorted(k for k in srv.objects if k.startswith(q.get("prefix", "")))
            start = int(q.get("continuation-token") or 0)
            page = names[start:start + srv.page_size]
            more = start + srv.page_size < len(names)
            xml = '<?xml version="1.0"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">' + "".join(
                f"<Contents><Key>{escape(k)}</Key><Size>{len(srv.objects[k])}</Size></Contents>" for k in page)
            xml += f"<IsTruncated>{'true' if more else 'false'}</IsTruncated>"
            xml += f"<NextContinuationToken>{start + srv.page_size}</NextContinuationToken>" if more else ""
            return self._reply(200, (xml + "</ListBucketResult>").encode())
        if self.command == "PUT":
            srv.objects[key] = srv.on_put(body) if srv.on_put else body
            return self._reply(200, headers={"ETag": '"not-to-be-trusted"'})
        if self.command == "DELETE":
            if srv.fail_delete:
                return self._error(403, "AccessDenied")
            srv.objects.pop(key, None)
            return self._reply(204)
        if key not in srv.objects:
            return self._error(404, "NoSuchKey")
        return self._reply(200, srv.objects[key])

    do_GET = do_PUT = do_DELETE = _serve


# ---------------------------------------------------------------------------
# A stand-in for `sftp -b -`: no shell behind it, and rename never replaces a file
# ---------------------------------------------------------------------------

FAKE_SFTP = '''#!%s
import json, os, shlex, shutil, sys
env = os.environ
open(env["FAKE_SFTP_LOG"], "a").write(json.dumps(sys.argv[1:]) + "\\n")
if env.get("FAKE_SFTP_STDERR"):
    sys.exit(sys.stderr.write(env["FAKE_SFTP_STDERR"]) and 255)
root, cwd = env["FAKE_SFTP_ROOT"], "."
def at(p):
    return os.path.normpath(os.path.join(root, p.lstrip("/") if p.startswith("/") else os.path.join(cwd, p)))
for line in sys.stdin:
    print("sftp> " + line.strip())
    soft = line.startswith("-")
    cmd, *a = shlex.split(line.lstrip("-"))
    try:
        if cmd == "cd":
            os.listdir(at(a[0])); cwd = a[0]
        elif cmd == "mkdir": os.mkdir(at(a[0]))
        elif cmd == "put": shutil.copyfile(a[-2], at(a[-1]))
        elif cmd == "get": shutil.copyfile(at(a[0]), a[1])
        elif cmd == "rm": os.unlink(at(a[0]))
        elif cmd == "rename":
            if os.path.exists(at(a[1])): raise OSError("Failure")
            os.rename(at(a[0]), at(a[1]))
        elif cmd == "ls":
            for n in sorted(os.listdir(at("."))):
                if not n.startswith("."):
                    print("-rw-------    ? 1000     1000     %%8d Dec 16 12:00 %%s" %% (os.path.getsize(at(n)), n))
        elif cmd != "pwd": raise OSError("Invalid command")
    except OSError as exc:
        print("%%s: %%s" %% (cmd, exc.strerror or exc), file=sys.stderr)
        if not soft: sys.exit(1)
''' % sys.executable


class SigningTests(unittest.TestCase):
    """AWS publishes these: "Signature Calculations ... Transferring Payload in a Single Chunk"."""

    WHEN = datetime(2013, 5, 24, tzinfo=timezone.utc)
    EMPTY = hashlib.sha256(b"").hexdigest()

    def sign(self, method="GET", path="/", query=None, headers=None, payload=EMPTY, when=WHEN) -> str:
        head = {"Host": "examplebucket.s3.amazonaws.com", "x-amz-content-sha256": payload,
                "x-amz-date": when.strftime("%Y%m%dT%H%M%SZ"), **(headers or {})}
        return sign_v4(method=method, path=path, query=query or {}, headers=head, payload_sha256=payload,
                       access_key_id="AKIAIOSFODNN7EXAMPLE", secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                       region="us-east-1", when=when)

    def test_published_examples(self):
        got = self.sign(path="/test.txt", headers={"Range": "bytes=0-9"})
        self.assertTrue(got.endswith("f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"), got)
        self.assertIn("Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,"
                      "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,", got)
        # A '$' in the key must be encoded.
        got = self.sign("PUT", "/test$file.text", payload=hashlib.sha256(b"Welcome to Amazon S3.").hexdigest(),
                        headers={"Date": "Fri, 24 May 2013 00:00:00 GMT", "x-amz-storage-class": "REDUCED_REDUNDANCY"})
        self.assertTrue(got.endswith("98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"), got)
        # A query name without a value.
        got = self.sign(query={"lifecycle": ""})
        self.assertTrue(got.endswith("fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"), got)
        # Query names are sorted.
        got = self.sign(query={"prefix": "J", "max-keys": "2"})
        self.assertTrue(got.endswith("34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"), got)

    def test_day_changes_with_the_date_header(self):
        before = self.sign(when=datetime(2026, 12, 31, 23, 59, 59, tzinfo=timezone.utc))
        after = self.sign(when=datetime(2027, 1, 1, 0, 0, 0, tzinfo=timezone.utc))
        self.assertIn("/20261231/", before)
        self.assertIn("/20270101/", after)

    def test_server_accepts_unusual_names_and_both_sides_of_midnight(self):
        srv = FakeS3()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        for t in (datetime(2026, 12, 31, 23, 59, 59, tzinfo=timezone.utc), datetime(2027, 1, 1, tzinfo=timezone.utc)):
            target = S3Target(endpoint=srv.url, bucket="bkt", access_key_id=ACCESS, secret_access_key=SECRET,
                              region="eu-test-1", prefix="my folder+ü/a=b&c%", allow_http=True, now_fn=t.timestamp)
            target.put("pcbackup1.x.pcenc", b"data")
            self.assertEqual(target.list(), {"pcbackup1.x.pcenc": 4})
            target.delete("pcbackup1.x.pcenc")
        self.assertEqual(srv.objects, {})


class EndpointTests(unittest.TestCase):
    def test_refused_addresses(self):
        for url in ("https://user:pw@s3.example.com", "https://169.254.169.254", "https://[fe80::1]", "ftp://s3.example.com",
                    "https://s3.example.com/bucket", "https://s3.example.com?x=1", "http://s3.example.com", "https://",
                    "https://224.0.0.1", "https://s3.example.com:99999", "https://[::ffff:169.254.169.254]"):
            with self.subTest(url), self.assertRaises(ValueError) as cm:
                validate_s3_endpoint(url)
            self.assertNotIn("pw", str(cm.exception))
        with self.assertRaisesRegex(ValueError, "Only https"):
            validate_s3_endpoint("http://8.8.8.8", allow_http=True)
        self.assertEqual(validate_s3_endpoint("http://127.0.0.1:9000/", allow_http=True), ("http", "127.0.0.1", 9000))
        self.assertEqual(validate_s3_endpoint("https://s3.example.com"), ("https", "s3.example.com", 443))

    def _target(self, url: str, **kw) -> S3Target:
        return S3Target(endpoint=url, bucket="bkt", access_key_id=ACCESS, secret_access_key=SECRET, **kw)

    def test_a_name_that_resolves_to_a_blocked_or_public_address_gets_no_request(self):
        for ip, want in (("169.254.169.254", "Blocked"), ("8.8.8.8", "only https|Only https")):
            info = [(2, 1, 6, "", (ip, 80))]
            with mock.patch("phonecluster.auth.socket.getaddrinfo", return_value=info), \
                    mock.patch("phonecluster.auth.socket.socket") as sock:
                with self.assertRaisesRegex(TargetError, want):
                    self._target("http://storage.example", allow_http=True).list()
                sock.return_value.sendall.assert_not_called()

    def test_redirects_are_not_followed_and_host_style_names_the_bucket(self):
        srv = FakeS3()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        srv.answer = (307, {"Location": srv.url + "/elsewhere"}, b"")
        with self.assertRaisesRegex(TargetError, "another address"):
            self._target(srv.url, allow_http=True).list()
        self.assertEqual(len(srv.requests), 1)
        self.assertEqual(self._target("https://s3.example.com", path_style=False).host, "bkt.s3.example.com")

    def test_unreadable_listings_are_errors_not_empty(self):
        srv = FakeS3()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        for body in (b"", b"<html/>", b'<!DOCTYPE x [<!ENTITY a "b">]><ListBucketResult/>', b"<ListBucketResult>",
                     b"<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>"):
            srv.answer = (200, {}, body)
            with self.subTest(body), self.assertRaises(TargetError):
                self._target(srv.url, allow_http=True).list()

    def test_certificate_must_be_valid(self):
        with tempfile.TemporaryDirectory() as td:
            made = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj",
                                   "/CN=localhost", "-keyout", f"{td}/k", "-out", f"{td}/c"], capture_output=True)
            self.assertEqual(made.returncode, 0, made.stderr)
            srv = FakeS3()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(f"{td}/c", f"{td}/k")
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            srv.handle_error = lambda *_a: None
            with self.assertRaisesRegex(TargetError, "certificate"):
                self._target(srv.url.replace("http:", "https:")).list()
        self.assertEqual(srv.requests, [])


class MountTests(unittest.TestCase):
    def test_a_plain_folder_is_not_a_drive(self):
        with tempfile.TemporaryDirectory() as td:
            here = Path(td)
            self.assertTrue(mount_problem(here / "usb", here))  # same disk, or no mount at all
            with mock.patch("os.path.ismount", side_effect=lambda p: str(p) == "/"):
                self.assertIn("No drive is mounted", mount_problem(here / "usb", here))
            with mock.patch("os.path.ismount", side_effect=lambda p: str(p) in ("/", str(here.resolve()))):
                self.assertIn("same disk", mount_problem(here / "usb", here))

    def test_unplugged_while_writing_leaves_nothing_behind(self):
        with tempfile.TemporaryDirectory() as td:
            answers = iter(["", "No drive is mounted"])
            target = LocalDirTarget(Path(td), own_dir=Path(td), mount_check=lambda *_a: next(answers))
            with self.assertRaisesRegex(TargetError, "No drive"):
                target.put("pcbackup1.a", b"x")
            self.assertEqual(os.listdir(td), [])

    def test_a_link_is_not_followed(self):
        with tempfile.TemporaryDirectory() as td:
            target = LocalDirTarget(Path(td), own_dir=Path(td), mount_check=lambda *_a: "")
            (Path(td) / "other").write_bytes(b"keep")
            (Path(td) / "pcbackup1.a").symlink_to(Path(td) / "other")
            self.assertEqual(target.list(), {})
            for call in (lambda: target.put("pcbackup1.a", b"x"), lambda: target.fetch("pcbackup1.a", io.BytesIO())):
                with self.assertRaises(TargetError):
                    call()
            self.assertEqual((Path(td) / "other").read_bytes(), b"keep")


class KeyTextTests(unittest.TestCase):
    def test_round_trip_and_typing_mistakes(self):
        for key in (KEY, os.urandom(32), os.urandom(33), os.urandom(128)):
            self.assertEqual(key_from_text(key_to_text(key)), key)
        text = key_to_text(KEY)
        self.assertEqual(len(text.split()), 14)
        self.assertEqual(key_from_text("\n" + text.lower().replace(" ", "-").replace("o", "0") + " "), KEY)
        swapped = text.split()
        swapped[2], swapped[3] = swapped[3], swapped[2]
        for bad in ("", "hello", text[:-1], text[:-5], " ".join(swapped), "A" + text[1:] if text[0] != "A" else "B" + text[1:]):
            with self.subTest(bad), self.assertRaisesRegex(ValueError, "typing mistake"):
                key_from_text(bad)
        with self.assertRaisesRegex(RuntimeError, "too long"):
            key_to_text(os.urandom(4096))


class PolicyTests(unittest.TestCase):
    S3 = {"type": "s3", "endpoint": "https://s3.example.com", "bucket": "bkt", "access_key_id": ACCESS,
          "secret_access_key": "secret://x"}

    def test_absent_and_valid(self):
        self.assertFalse(OffsitePolicy.from_dict(None).configured)
        self.assertFalse(OffsitePolicy.from_dict({}).configured)
        self.assertTrue(OffsitePolicy.from_dict(self.S3).enabled)

    def test_plain_errors_that_never_repeat_a_secret(self):
        bad = [
            ({"type": "webdav"}, "type must be"), ({"type": 5}, "type must be"), (["s3"], "must be an object"),
            ({**self.S3, "secret_access_key": SECRET}, "Never put the secret"),
            ({**self.S3, "secret_key": SECRET}, "do not belong"),
            ({**self.S3, "endpoint": "https://a:DO-NOT-LEAK@s3.example.com"}, "login"),
            ({**self.S3, "enabled": "yes"}, "true or false"), ({**self.S3, "retention": 0}, "between 1"),
            ({**self.S3, "prefix": "../x"}, "without '..'"),
            ({"type": "local_dir", "path": "relative"}, "full path"),
            ({"type": "sftp", "host": "-oProxyCommand=x"}, "Invalid SSH"),
            ({"type": "sftp", "host": "h", "path": 'a"b'}, "may only contain"),
        ]
        for raw, want in bad:
            with self.subTest(want), self.assertRaisesRegex(ValueError, want) as cm:
                OffsitePolicy.from_dict(raw)
            self.assertNotIn("DO-NOT-LEAK", str(cm.exception))

    def test_what_is_kept(self):
        def row(n, ok=None):
            return {"snapshot_id": f"s{n}", "created_at": n, "verified_ok": ok}

        self.assertEqual(_wanted_ids([row(1, True), row(2), row(3)], 1), {"s3", "s1"})  # the last tested one stays
        self.assertEqual(_wanted_ids([row(1, True), row(2, True), row(3, False)], 1), {"s2"})  # bad ones do not count
        self.assertEqual(_wanted_ids([], 3), set())

    def test_an_earlier_installation_keeps_one_copy(self):
        def row(n, installation, ok=None):
            return {"snapshot_id": f"s{n}", "created_at": n, "verified_ok": ok, "installation_id": installation}

        rows = [row(1, "old"), row(2, "old", True), row(3, "old"), row(4, "new"), row(5, "new"), row(6, "new")]
        self.assertEqual(_wanted_ids(rows, 2), {"s2", "s5", "s6"})


# ---------------------------------------------------------------------------
# The manager, with real archives from the fake cluster
# ---------------------------------------------------------------------------

class OffsiteFixture(ClusterFixture):
    DATA = {"docker-data/db.txt": b"value 1", "docker-data/more/x.bin": bytes(200)}

    def setUp(self) -> None:
        super().setUp()
        self.vaults()
        self.ctrl.app_backups = self.backups
        self.key_file = self.root / "keys" / "backup.key"
        self.key_file.parent.mkdir()
        self.key_file.write_bytes(KEY)
        self.key_file.chmod(0o600)
        self.ctrl.config.auto_update.backup_key_file = str(self.key_file)
        self.usb = self.root / "usb"
        self.mounted = True
        # The "drive" is a folder: on a computer without a separate /tmp it is on the same disk as the settings.
        other_disk = mock.patch("phonecluster.backup_offsite.same_disk", return_value=False)
        other_disk.start()
        self.addCleanup(other_disk.stop)
        self.off = self.manager(self.ctrl)
        self.ctrl.offsite = self.off
        self.use({"type": "local_dir", "path": str(self.usb), "retention": 2})

    def manager(self, ctrl) -> OffsiteManager:
        store = EncryptedSecretsStore(self.root / "secrets", auto_init_key=True)
        store.set_secret("s3", SECRET)
        return OffsiteManager(ctrl, now_fn=self.clock, secrets_store=store, run_async=False,
                              mount_check=lambda *_a: "" if self.mounted else "No drive is mounted")

    def use(self, offsite) -> None:
        """The copies of the settings are for the tests that are about them."""
        self.ctrl.config.backups["offsite"] = {"include_settings": False, **offsite} if offsite else offsite

    def vaults(self) -> None:
        """Keep `apps/custom` of this checkout, and the state and keys of this user, out of it."""
        from phonecluster.state_vault import StateVault

        real = StateVault.__init__

        def init(vault, *a, **k):
            real(vault, *a, **{**k, "repo_root": self.root / "repo", "state_dir": self.root / "state",
                               "home_dir": self.root})

        p = mock.patch.object(StateVault, "__init__", init)
        p.start()
        self.addCleanup(p.stop)

    def backup(self, app="db", value=None, *, node="w1", verify=False) -> str:
        if value is not None:
            self.cluster.data[node][app]["docker-data/db.txt"] = value
        res = self.backups.run_backup(app)
        self.assertTrue(res["ok"], res)
        self.clock.advance(3600)
        if verify:
            self.assertTrue(self.backups.run_verify(app)["ok"])
        return res["snapshot_id"]

    def entry(self, app="db") -> dict:
        return self.backups.store().load(strict=True)["apps"].get(app) or {}

    def stored_ids(self, app="db") -> set:
        return {n.split(".")[2] for n in os.listdir(self.usb) if n.startswith(f"pcbackup1.{app}.")}

    def s3(self) -> FakeS3:
        srv = FakeS3()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.use({"type": "s3", "endpoint": srv.url, "allow_http": True, "bucket": "bkt", "region": "eu-test-1",
                  "access_key_id": ACCESS, "secret_access_key": "secret://s3", "retention": 2})
        return srv

    def sftp(self, **env) -> Path:
        bin_dir, server = self.root / "bin", self.root / "sftp-server"
        bin_dir.mkdir(exist_ok=True)
        server.mkdir(exist_ok=True)
        (bin_dir / "sftp").write_text(FAKE_SFTP)
        (bin_dir / "sftp").chmod(0o755)
        p = mock.patch.dict(os.environ, {"PATH": f"{bin_dir}:{os.environ['PATH']}", "FAKE_SFTP_ROOT": str(server),
                                         "FAKE_SFTP_LOG": str(self.root / "sftp.log"), **env})
        p.start()
        self.addCleanup(p.stop)
        self.use({"type": "sftp", "host": "box.example", "user": "u1", "port": 23, "path": "backups/pc", "retention": 2})
        return server


class PushTests(OffsiteFixture):
    def test_round_trip_for_each_target(self):
        self.place("db", "w1", dict(self.DATA))
        snap = self.backup()
        for kind in ("local", "sftp", "s3"):
            with self.subTest(kind):
                server = {"local": lambda: self.usb, "sftp": self.sftp, "s3": self.s3}[kind]()
                self.assertEqual([s["ok"] for s in self.off.test()["steps"]], [True] * 5)
                res = self.off.push()
                self.assertEqual(res, {"ok": True, "error": "", "results": [
                    {"app": "db", "snapshot_id": snap, "ok": True, "skipped": False, "error": ""}]})
                self.assertTrue(self.off.push("db")["results"][0]["skipped"])  # nothing is sent twice
                arc = self.entry()["archives"][0]
                self.assertEqual(arc["offsite_synced_at"], int(self.clock()))
                if kind == "s3":
                    (stored,), (name,) = server.objects.values(), server.objects
                    self.assertEqual(sum(1 for m, _p in server.requests if m == "PUT"), 2)  # test file and copy
                else:
                    folder = server / "backups/pc" if kind == "sftp" else server
                    (name,) = os.listdir(folder)
                    stored = (folder / name).read_bytes()
                self.assertEqual(hashlib.sha256(stored).hexdigest(), arc["offsite_sha256"])
                # The archive on the Master is not encrypted. What was sent is.
                self.assertFalse(arc["encrypted"])
                self.assertTrue(stored.startswith(VAULT_ENC_MAGIC))
                self.assertEqual(decrypt_vault_bytes(stored, KEY), Path(arc["path"]).read_bytes())
                self.assertRegex(name.split("/")[-1], rf"^pcbackup1\.db\.{snap}\.[0-9a-f]{{32}}\.pcenc$")
                got = self.off.list_remote("db")
                self.assertEqual([(c["app"], c["snapshot_id"]) for c in got["copies"]], [("db", snap)])
                pulled = self.off.pull("db", snap)
                self.assertTrue(pulled["ok"] and pulled["restorable"], pulled)

    def test_encrypted_archives_go_up_as_they_are(self):
        self.ctrl.config.auto_update.encrypt_backups = True
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        self.assertTrue(self.off.push()["ok"])
        arc = self.entry()["archives"][0]
        self.assertEqual(arc["offsite_sha256"], arc["sha256"])

    def test_no_key_no_copy(self):
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        self.ctrl.config.auto_update.backup_key_file = ""
        for res in (self.off.push(), self.off.test()):
            self.assertFalse(res["ok"])
            self.assertIn("pc auto-update backups init-key", res["error"])
        self.assertIn("no backup key", self.off.status()["policy_error"])
        self.assertFalse(self.usb.exists())

    def test_an_archive_under_another_key_is_not_sent(self):
        self.ctrl.config.auto_update.encrypt_backups = True
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        self.key_file.write_bytes(bytes(32))
        res = self.off.push()
        self.assertIn("encrypted with another key", res["error"])
        self.assertEqual(os.listdir(self.usb), [])

    def test_a_new_key_sends_everything_again_and_removes_the_old_copy(self):
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        self.assertTrue(self.off.push()["ok"])
        self.off.mark_key_saved()
        old = os.listdir(self.usb)
        self.key_file.write_bytes(bytes(32))
        self.assertFalse(self.off.status()["key_saved"])
        self.assertTrue(self.off.push()["ok"])
        self.assertEqual(len(os.listdir(self.usb)), 1)
        self.assertNotEqual(os.listdir(self.usb), old)

    def test_bad_and_incomplete_archives_stay_home(self):
        self.place("db", "w1", dict(self.DATA))
        good, bad, partial = self.backup(value=b"1"), self.backup(value=b"2"), self.backup(value=b"3")

        def spoil(entry):
            entry["archives"][1]["verified_ok"] = False
            entry["archives"][2]["complete"] = False

        self.backups.store().update_app("db", spoil)
        res = self.off.push()
        self.assertEqual([r["snapshot_id"] for r in res["results"]], [good])
        self.assertEqual(self.stored_ids(), {good}, (bad, partial))
        self.assertIn("has no complete backup", self.off.push("web")["error"])

    def test_changed_file_on_the_master_is_not_sent(self):
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        path = Path(self.entry()["archives"][0]["path"])
        path.write_bytes(path.read_bytes()[:-1] + b"x")
        self.assertIn("changed since it was written", self.off.push()["error"])
        self.assertEqual(os.listdir(self.usb), [])

    def test_damaged_upload_is_not_recorded(self):
        srv = self.s3()
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        srv.on_put = lambda body: body[:-1] + bytes([body[-1] ^ 1])  # the ETag still looks fine
        res = self.off.push()
        self.assertFalse(res["ok"])
        self.assertIn("differs from what was sent", res["error"])
        self.assertNotIn("offsite_synced_at", self.entry()["archives"][0])
        self.assertEqual(srv.objects, {})
        self.assertIn("differs", self.off.status()["last_error"])
        srv.on_put = None
        self.assertTrue(self.off.push()["ok"])
        self.assertEqual(self.off.status()["last_error"], "")

    def test_archive_replaced_or_failed_during_the_upload(self):
        srv = self.s3()
        self.place("db", "w1", dict(self.DATA))
        self.backup()

        def fails_its_check_now(body):
            # This also proves that the upload holds no lock that a backup needs.
            self.backups.store().update_app("db", lambda e: e["archives"][0].update(verified_ok=False))
            with self.ctrl.apps._app_operation("db", self.cfg_path), self.backups._job_lock:
                return body

        srv.on_put = fails_its_check_now
        res = self.off.push()
        self.assertFalse(res["ok"])
        self.assertIn("failed its restore test", res["error"])

    def test_missing_remote_files_are_copied_again(self):
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        self.off.push()
        (name,) = os.listdir(self.usb)
        for spoil in (lambda p: p.unlink(), lambda p: p.write_bytes(b"short")):
            spoil(self.usb / name)
            res = self.off.push()
            self.assertFalse(res["results"][0]["skipped"])
            self.assertGreater((self.usb / name).stat().st_size, 100)

    def test_unplugged_drive(self):
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        self.mounted = False
        self.assertIn("No drive is mounted", self.off.push()["error"])
        self.assertFalse(self.usb.exists())

    def test_a_run_reads_the_index_once_and_writes_it_only_for_a_change(self):
        for app in ("web", "sensor", "db"):
            self.place(app, "w1", self.DATA)
            self.backup(app, app.encode(), verify=True)
        self.assertTrue(self.off.push()["ok"])
        store = self.backups.store()
        before = store.path.stat().st_ino
        with mock.patch.object(type(store), "load", autospec=True, side_effect=type(store).load) as load, \
                mock.patch.object(type(store), "update_app") as update:
            res = self.off.push()
        self.assertEqual([r["skipped"] for r in res["results"]], [True] * 3)
        self.assertEqual(load.call_count, 2)  # once to decide what to do, once for all apps
        update.assert_not_called()
        self.assertEqual(store.path.stat().st_ino, before)

    def test_a_change_made_during_the_run_counts_for_the_apps_still_to_come(self):
        for app in ("db", "web"):
            self.place(app, "w1", self.DATA)
            self.backup(app, app.encode())
        target = self.off.open_target(self.off.policy())
        put, sent = target.put, []

        def during(name, data):
            if not sent:  # another process finds the archive of the next app damaged
                self.backups.store().update_app("web", lambda e: e["archives"][0].update(verified_ok=False))
            sent.append(name.split(".")[1])
            put(name, data)

        with mock.patch.object(target, "put", during), mock.patch.object(self.off, "open_target", return_value=target):
            self.off.push()
        self.assertEqual(sent, ["db"])

    def test_only_one_run_at_a_time(self):
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        other = self.manager(self.ctrl)  # like the CLI beside the dashboard
        with self.off._only_run() as alone:
            self.assertTrue(alone)
            self.assertIn("already", other.push()["error"])
            self.assertTrue(other.status()["running"])
        self.assertFalse(other.status()["running"])
        self.assertTrue(other.push()["ok"])

    def test_a_run_cut_off_by_a_power_loss_blocks_nothing(self):
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        self.off._lock_path().write_text(f"{os.getpid()} an-earlier-boot")
        self.assertFalse(self.off.status()["running"])
        self.assertTrue(self.off.push_async()["started"])
        self.assertEqual(len(self.stored_ids()), 1)


class RetentionTests(OffsiteFixture):
    def test_old_copies_go_only_after_the_new_one_is_recorded(self):
        self.place("db", "w1", dict(self.DATA))
        ids = []
        for n in range(4):
            ids.append(self.backup(value=b"v%d" % n, verify=True))
            self.assertTrue(self.off.push()["ok"])
            self.assertEqual(self.stored_ids(), set(ids[-2:]))
        self.assertEqual(self.off.status()["apps"]["db"]["copies"], 2)

        ids.append(self.backup(value=b"v4", verify=True))
        store = self.backups.store()
        with mock.patch.object(type(store), "save", side_effect=OSError("disk full")):
            res = self.off.push()
        self.assertFalse(res["ok"])
        self.assertLessEqual(set(ids[2:4]), self.stored_ids())  # nothing was deleted
        self.assertTrue(self.off.push()["ok"])
        self.assertEqual(self.stored_ids(), set(ids[-2:]))

    def test_the_newest_tested_copy_always_stays(self):
        self.use({"type": "local_dir", "path": str(self.usb), "retention": 1})
        self.place("db", "w1", dict(self.DATA))
        tested = self.backup(value=b"good", verify=True)
        self.off.push()
        for n in range(3):
            newest = self.backup(value=b"untested %d" % n)
            self.off.push()
            self.assertEqual(self.stored_ids(), {tested, newest})
        self.assertTrue(self.backups.run_verify("db")["ok"])
        self.assertTrue(self.off.push()["ok"])
        self.assertEqual(self.stored_ids(), {newest})
        before = set(os.listdir(self.usb))
        self.assertTrue(self.off.push()["results"][0]["skipped"])  # settled: nothing goes back and forth
        self.assertEqual(set(os.listdir(self.usb)), before)

    def test_failed_delete_is_tried_again_and_does_not_fail_the_copy(self):
        srv = self.s3()
        self.place("db", "w1", dict(self.DATA))
        srv.fail_delete = True
        for n in range(3):
            newest = self.backup(value=b"v%d" % n, verify=True)
            with self.assertLogs("phonecluster.backup_offsite", "WARNING") if n == 2 else mock.MagicMock():
                self.assertTrue(self.off.push()["ok"])
        self.assertEqual(len(srv.objects), 3)
        self.assertEqual(self.off.status()["apps"]["db"]["copies"], 3)
        srv.fail_delete = False
        self.off.push()
        self.assertEqual(len(srv.objects), 2)
        self.assertTrue(any(newest in k for k in srv.objects))

    def test_foreign_files_and_a_lost_index_delete_nothing(self):
        self.place("db", "w1", dict(self.DATA))
        for n in range(2):
            self.backup(value=b"v%d" % n, verify=True)
            self.off.push()
        foreign = f"pcbackup1.db.snap-20200101T000000Z-manual-to-db-aa.{'0' * 32}.pcenc"
        for name in (foreign, "holiday.jpg", "pcbackup1.db.txt"):
            (self.usb / name).write_bytes(b"mine")
        before = set(os.listdir(self.usb))

        index = self.backups.store().path
        saved = index.read_bytes()
        index.write_bytes(b"{broken")
        res = self.off.push()
        self.assertFalse(res["ok"])
        self.assertIn("unreadable backup index", res["error"].lower())
        self.assertEqual(set(os.listdir(self.usb)), before)

        index.unlink()
        self.assertTrue(self.off.push()["ok"])
        self.assertEqual(set(os.listdir(self.usb)), before)

        index.write_bytes(saved)
        for n in range(3):
            self.backup(value=b"w%d" % n, verify=True)
            self.off.push()
        self.assertLessEqual({foreign, "holiday.jpg", "pcbackup1.db.txt"}, set(os.listdir(self.usb)))
        self.assertEqual(len(self.stored_ids()), 3 + 1)  # two copies, the foreign one, and "txt"

    def test_a_manipulated_index_cannot_name_other_files(self):
        self.place("db", "w1", dict(self.DATA))
        self.backup(verify=True)
        self.off.push()
        (self.usb / "holiday.jpg").write_bytes(b"mine")
        self.backups.store().update_app("db", lambda e: e["offsite_copies"].insert(0, {
            "name": "holiday.jpg", "target": self.off.policy().target_id, "snapshot_id": "x", "size_bytes": 4,
            "created_at": 1, "verified_ok": False}))
        self.off.push()
        self.assertTrue((self.usb / "holiday.jpg").exists())

    def test_another_place_starts_from_nothing(self):
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        self.off.push()
        self.usb = self.root / "usb2"
        self.use({"type": "local_dir", "path": str(self.usb), "retention": 2})
        self.assertEqual(self.off.status()["apps"]["db"]["copies"], 0)
        self.assertFalse(self.off.push()["results"][0]["skipped"])
        self.assertEqual(len(self.stored_ids()), 1)
        self.assertEqual(len(os.listdir(self.root / "usb")), 1)


class SftpTests(OffsiteFixture):
    def test_a_copy_is_sent_and_read_back_with_one_login_and_compared(self):
        server = self.sftp()
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        real, damage = subprocess.run, [True]

        def run(argv, **kw):
            batch = kw.get("input") or ""
            if "\nput " in batch and damage[0]:  # the server stores something else than it was sent
                put, get = batch.split("get ", 1)
                res = real(argv, **{**kw, "input": put})
                stored = next(server.glob("backups/pc/pcbackup1.db.*"))
                good = stored.read_bytes()
                stored.write_bytes(good[:-1] + bytes([good[-1] ^ 1]))  # always another byte than before
                return real(argv, **{**kw, "input": batch.splitlines()[0] + "\nget " + get}) if not res.returncode else res
            return real(argv, **kw)

        self.off._sftp_runner = run
        res = self.off.push()
        self.assertFalse(res["ok"])
        self.assertIn("differs from what was sent", res["error"])
        self.assertEqual(list(server.glob("backups/pc/*")), [])
        self.assertNotIn("offsite_copies", self.entry())
        damage[0] = False
        self.off._sftp_runner = None
        (self.root / "sftp.log").unlink()
        self.assertTrue(self.off.push()["ok"])
        self.assertEqual(len((self.root / "sftp.log").read_text().splitlines()), 3)  # folder, listing, copy
        self.assertEqual(len(self.entry()["offsite_copies"]), 1)

    def test_command_line_is_strict(self):
        self.sftp()
        key = self.root / "id_ed25519"
        key.write_text("not a real key")
        key.chmod(0o600)
        self.ctrl.config.backups["offsite"]["key_file"] = str(key)
        self.assertTrue(self.off.test()["ok"])
        argv = json.loads((self.root / "sftp.log").read_text().splitlines()[0])
        for want in ("BatchMode=yes", "StrictHostKeyChecking=yes", "PasswordAuthentication=no", "IdentitiesOnly=yes"):
            self.assertIn(want, argv)
        self.assertEqual(argv[-2:], ["--", "u1@box.example"])
        key.chmod(0o644)
        self.assertIn("SSH key cannot be used", self.off.test()["error"])

    def test_host_key_and_login_problems_say_what_to_do(self):
        changed = "@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @\nHost key verification failed.\n"
        unknown = ("No ED25519 host key is known for box.example and you have requested strict checking.\n"
                   "Host key verification failed.\nConnection closed\n")
        denied = "u1@box.example: Permission denied (publickey,password).\nConnection closed\n"
        for text, want in ((changed, "ssh-keygen -R '[box.example]:23'"), (unknown, "sftp -P 23 u1@box.example"),
                           (denied, "SSH key without a passphrase")):
            with self.subTest(want):
                self.sftp(FAKE_SFTP_STDERR=text)
                self.assertIn(want, self.off.test()["error"])

    def test_missing_program_and_timeout(self):
        for exc, want in ((FileNotFoundError(), "Install it"), (subprocess.TimeoutExpired("sftp", 1), "too long")):
            def run(*_a, _exc=exc, **_k):
                raise _exc
            with self.assertRaisesRegex(TargetError, want):
                SftpTarget(host="h", runner=run).list()


class SecretTests(OffsiteFixture):
    def test_wrong_credentials_never_leak(self):
        srv = self.s3()
        self.off._secrets.set_secret("s3", SECRET + "x")
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out), self.assertLogs(level="DEBUG") as logs:
            logging.getLogger("phonecluster").debug("so that there is something to look at")
            seen = [self.off.push(), self.off.test(), self.off.list_remote(), self.off.pull("db", "x"), self.off.status()]
        self.assertIn("secret access key is wrong", seen[0]["error"])
        blob = json.dumps(seen) + self.off.state_path().read_text() + self.backups.store().path.read_text()
        blob += out.getvalue() + "\n".join(logs.output)
        for hidden in (SECRET, ACCESS, key_to_text(KEY), KEY.hex()):
            self.assertNotIn(hidden, blob)
        self.assertEqual(srv.objects, {})

    def test_configure_keeps_the_secret_out_of_the_config(self):
        self.s3()
        raw = {k: v for k, v in self.ctrl.config.backups["offsite"].items() if k != "secret_access_key"}
        self.use({"type": "local_dir", "path": str(self.usb), "retention": 5})
        self.off.configure(raw, s3_secret=SECRET)
        text = self.cfg_path.read_text()
        self.assertNotIn(SECRET, text)
        self.assertIn("secret://backup-offsite-s3", text)
        self.assertNotIn(str(self.usb), text)  # settings of the former target are gone
        self.assertTrue(self.off.test()["ok"])
        with self.assertRaisesRegex(ValueError, "https"):
            self.off.configure({"endpoint": "http://s3.example.com", "allow_http": False})
        with self.assertRaises(ValueError):
            self.off.configure({"type": "local_dir", "path": "/etc/backups"})
        self.assertEqual(self.off.policy().type, "s3")

    def test_unknown_secret(self):
        self.s3()
        self.off._secrets.delete_secret("s3")
        self.assertIn("is not stored on this Master", self.off.push()["error"])


class RecoveryTests(OffsiteFixture):
    def new_master(self):
        """Another machine: no index, no app list. Only the key and the settings of the target."""
        folder = self.root / "new" / "config"
        folder.mkdir(parents=True)
        cfg = load_config(self.cfg_path) if self.cfg_path.exists() else None
        cfg.nodes = [n for n in cfg.nodes if n.role == "master"]
        cfg.auth_token = "another-token-0123456789"
        cfg.auto_update.master_backup_dir = str(self.root / "new" / "backups")
        cfg.auto_update.backup_key_file = str(self.key_file)
        cfg.backups = {"offsite": {"type": "local_dir", "path": str(self.usb)}}
        path = folder / "cluster.json"
        save_config(cfg, path, expected_revision="")
        return self.open_master(path)

    def open_master(self, path):
        from phonecluster.master import MasterController

        ctrl = MasterController(load_config(path))
        ctrl.alerts = self.alerts
        ctrl.apps.repo_root = self.root / "repo"
        ctrl.app_backups = AppBackupManager(ctrl, config_path=path, now_fn=self.clock, run_async=False)
        self._patch(ctrl.apps, "_worker_request", side_effect=self.cluster.request)
        self._patch(ctrl, "poll_health", side_effect=lambda *a, **k: self.cluster.snapshots(ctrl.config))
        self._patch(ctrl.apps.catalog, "get_profile", side_effect=self.ctrl.apps.catalog.get_profile)
        return ctrl, self.manager(ctrl)

    def test_everything_burned_down_except_the_copies_and_the_key(self):
        (self.root / "repo" / "apps" / "custom").mkdir(parents=True)
        (self.root / "repo" / "apps" / "custom" / "mine.json").write_text("{}")
        self.ctrl.config.app_secret_key = "k" * 40
        self.use({"type": "local_dir", "path": str(self.usb), "retention": 2, "include_settings": True})
        save_config(self.ctrl.config, self.cfg_path)
        self.place("db", "w1", dict(self.DATA))
        self.backup(value=b"old")
        snap = self.backup(value=b"precious")
        self.assertTrue(self.off.push()["ok"])
        self.assertEqual(len(self.off.list_remote()["settings"]), 1)
        self.off.push()
        self.assertEqual(len(self.off.list_remote()["settings"]), 1)  # unchanged settings are not sent again
        for f in self.usb.iterdir():
            self.assertNotIn(b"local-test-token", f.read_bytes())

        ctrl, off = self.new_master()
        (self.root / "repo" / "apps" / "custom" / "mine.json").unlink()
        copies = off.list_remote()["copies"]
        self.assertEqual([c["app"] for c in copies], ["db", "db"])
        self.assertIn(snap, [c["snapshot_id"] for c in copies])

        # Without the old app list the copy is good, but nothing claims that it belongs to an app here.
        lone = off.pull("db", snap)
        self.assertTrue(lone["ok"])
        self.assertFalse(lone["restorable"])
        self.assertEqual(ctrl.app_backups.store().load()["apps"], {})

        found = off.fetch_settings()
        self.assertEqual((found["ok"], found["phones"], found["apps"]), (True, 3, 1), found)
        done = off.apply_settings(found)
        self.assertIn("another-token", (Path(done["previous"]) / "cluster.json").read_text())
        ctrl, off = self.open_master(off.config_path())
        self.assertEqual(ctrl.config.app_secret_key, "k" * 40)
        self.assertTrue(off.policy().include_settings)  # it goes on as on the old Master
        self.assertEqual(ctrl.config.auto_update.backup_key_file, str(self.key_file))
        self.assertTrue((self.root / "repo" / "apps" / "custom" / "mine.json").exists())

        pulled = off.pull("db", snap)
        self.assertTrue(pulled["ok"] and pulled["restorable"], pulled)
        self.assertTrue(off.push()["results"][0]["skipped"])  # it is known to be stored already
        fo = FailoverManager(ctrl, config_path=off.config_path(), now_fn=self.clock, backups=ctrl.app_backups,
                             run_async=False)
        with self.assertRaisesRegex(ValueError, "w1 is online"):  # the usual checks still apply
            fo.restore("db", to_node="w2", confirmed=True)
        self.cluster.online["w1"] = False
        res = fo.restore("db", to_node="w2", confirmed=True)
        self.assertTrue(res["ok"], res)
        self.assertEqual(self.cluster.restored["w2"]["appdata/db/docker-data/db.txt"], b"precious")

    def settings(self) -> list[Path]:
        return sorted(self.usb.glob("pcbackup1_settings.*"))

    def change(self, name: str, *, after: float = 700) -> None:
        self.clock.advance(after)
        self.ctrl.config.cluster_name = name
        save_config(self.ctrl.config, self.cfg_path)
        with mock.patch("phonecluster.state_vault.time.time", self.clock):
            self.assertTrue(self.off.push()["ok"])

    def test_the_settings_go_along_unless_that_was_turned_off(self):
        self.assertTrue(OffsitePolicy.from_dict({"type": "local_dir", "path": "/x"}).include_settings)
        self.assertFalse(OffsitePolicy.from_dict({"type": "local_dir", "path": "/x", "include_settings": False}).include_settings)
        with self.assertRaisesRegex(ValueError, "only copied encrypted"):
            create_master_state_snapshot(snapshot_id="snap-x-1", backup_dir=self.root / "out", config_path=self.cfg_path,
                                         repo_root=self.root / "repo", state_dir=self.root / "state", private_home=self.root)

    def test_changes_are_copied_soon_and_old_copies_thin_out(self):
        self.use({"type": "local_dir", "path": str(self.usb), "retention": 2, "include_settings": True})
        save_config(self.ctrl.config, self.cfg_path)
        self.off.tick()
        self.assertEqual(len(self.settings()), 1)
        self.clock.advance(61)
        cron = self.cfg_path.parent / "cron.json"
        cron.write_text(json.dumps({"jobs": [{"id": "a", "last_run_ts": 1}]}))
        self.off.tick()
        self.assertEqual(len(self.settings()), 1)  # not for every click
        self.clock.advance(SETTINGS_EVERY_SEC)
        self.off.tick()
        self.assertEqual(len(self.settings()), 2)
        cron.write_text(json.dumps({"jobs": [{"id": "a", "last_run_ts": 2}]}))
        self.clock.advance(SETTINGS_EVERY_SEC + 61)
        self.off.tick()
        self.assertEqual(len(self.settings()), 2)  # a job that ran is no change
        for day in range(4):
            for name in "abc":
                self.change(f"{name}{day}")
            self.clock.advance(86400)
        self.assertEqual(len(self.settings()), 3)  # the last of two days, and one more in case the newest is damaged

    def test_a_damaged_copy_gives_way_to_the_one_before(self):
        self.use({"type": "local_dir", "path": str(self.usb), "include_settings": True})
        self.change("older")
        first = self.settings()
        self.change("newer")
        newest = next(p for p in self.settings() if p not in first)
        with mock.patch("phonecluster.backup_offsite._id_time", side_effect=lambda i: 2 if i in newest.name else 1):
            self.assertEqual(self.off.fetch_settings()["_config"].cluster_name, "newer")
            good = newest.read_bytes()
            for bad in (good[:-1], b"", good[:500] + bytes([good[500] ^ 1]) + good[501:]):
                newest.write_bytes(bad)
                found = self.off.fetch_settings()
                self.assertEqual((found["ok"], found["skipped"], found["_config"].cluster_name), (True, 1, "older"))
            first[0].write_bytes(b"")
            self.assertIn("damaged", self.off.fetch_settings()["error"])

    def test_a_new_master_clears_away_what_the_old_one_stored(self):
        self.use({"type": "local_dir", "path": str(self.usb), "retention": 2, "include_settings": True})
        self.place("db", "w1", dict(self.DATA))
        self.backup(value=b"1")
        self.backup(value=b"2")
        self.off.push()
        foreign = self.usb / f"pcbackup1.db.snap-20200101T000000Z-x.{'0' * 32}.pcenc"
        foreign.write_bytes(b"x")
        self.backups.store().path.unlink()
        self.off.state_path().unlink()
        self.assertEqual(self.off.adopt_copies(), 2)
        self.assertEqual(self.off.adopt_copies(), 2)  # again: nothing is recorded twice
        self.assertEqual(self.off.status()["apps"]["db"]["copies"], 2)
        self.clock.advance(20 * 86400)
        self.backup(value=b"3")
        self.backup(value=b"4")
        self.assertTrue(self.off.push()["ok"])
        self.assertEqual(len(list(self.usb.glob("pcbackup1.db.*"))), 3)  # two, and the one that is not ours
        self.assertTrue(foreign.exists())

    def test_unpacking_for_a_restore_by_hand(self):
        self.place("db", "w1", dict(self.DATA))
        snap = self.backup(value=b"precious")
        self.off.push()
        _ctrl, off = self.new_master()
        dest = self.root / "unpacked"
        res = off.pull("db", snap, extract_to=dest)
        self.assertTrue(res["ok"], res)
        self.assertEqual((dest / "docker-data/db.txt").read_bytes(), b"precious")
        self.assertIn("not an empty folder", off.pull("db", snap, extract_to=dest)["error"])

    def test_a_reinstalled_app_does_not_take_over_old_copies(self):
        self.place("db", "w1", dict(self.DATA))
        snap = self.backup()
        self.off.push()
        self.ctrl.apps._remove_app_state("db", node_id="w1", config_path=self.cfg_path)
        self.place("db", "w1", dict(self.DATA))
        res = self.off.pull("db", snap)
        self.assertTrue(res["ok"])
        self.assertFalse(res["restorable"])

    def test_older_copy_does_not_become_the_newest(self):
        self.place("db", "w1", dict(self.DATA))
        first = self.backup(value=b"1", verify=True)
        self.off.push()
        second = self.backup(value=b"2", verify=True)
        arc = self.entry()["archives"][0]
        Path(arc["path"]).unlink()
        with mock.patch("phonecluster.backup_offsite._id_time", return_value=arc["created_at"]):
            self.assertTrue(self.off.pull("db", first)["restorable"])
        entry = self.entry()
        self.assertEqual([a["snapshot_id"] for a in entry["archives"]], [first, second])
        self.assertEqual(entry["last_verified_ok_snapshot_id"], second)
        self.assertTrue(Path(entry["archives"][0]["path"]).is_file())

    def test_corrupt_swapped_and_foreign_copies_are_refused(self):
        self.place("db", "w1", dict(self.DATA))
        self.place("sensor", "w1", {"docker-data/x": b"y"})
        a, b = self.backup("db", value=b"1"), self.backup("db", value=b"2")
        other = self.backup("sensor")
        self.off.push()
        self.backups.store().path.unlink()

        def file(snap: str) -> Path:
            return next(p for p in self.usb.iterdir() if snap in p.name)

        good = file(a).read_bytes()
        middle = len(good) // 2
        for bad, want in (
            (good[:middle] + bytes([good[middle] ^ 1]) + good[middle + 1:], "damaged"), (good[:-1], "damaged"), (b"", "damaged"),
            (encrypt_vault_bytes(decrypt_vault_bytes(good, KEY), bytes(32)), "another backup key"),
            (file(b).read_bytes(), "another backup than its name"),
            (file(other).read_bytes(), "not a complete backup of 'db'"),
        ):
            with self.subTest(want):
                file(a).write_bytes(bad)
                res = self.off.pull("db", a)
                self.assertFalse(res["ok"])
                self.assertIn(want, res["error"])
        self.assertEqual(self.backups.store().load()["apps"], {})
        self.assertIn("no copy", self.off.pull("db", "snap-x")["error"])


class DaemonTests(OffsiteFixture):
    def test_scheduled_backup_is_copied_without_blocking_the_poll(self):
        self.place("db", "w1", dict(self.DATA))
        self.ctrl.reliability_daemon = True
        self.off._run_async = True
        entered, release = threading.Event(), threading.Event()
        real = LocalDirTarget.put

        def slow(target, name, data):
            entered.set()
            self.assertTrue(release.wait(20))
            real(target, name, data)

        with mock.patch.object(LocalDirTarget, "put", slow):
            self.backups.tick(self.cluster.snapshots(self.ctrl.config))
            self.assertTrue(self.off.tick())  # returns while the upload waits
            self.assertTrue(entered.wait(20))
            self.assertTrue(self.off.status()["running"])
            self.assertFalse(self.off.push_async()["started"])
            self.clock.advance(7200)
            self.assertFalse(self.off.tick())
            self.cluster.data["w1"]["db"]["docker-data/db.txt"] = b"changed"
            self.assertTrue(self.backups.run_backup("db")["ok"])  # the next backup does not wait either
            release.set()
            self.off._thread.join(20)
        self.assertEqual(self.off.status()["last_error"], "")
        self.off.push()
        self.assertEqual(len(self.stored_ids()), 2)

    def test_the_health_poll_calls_it_only_in_the_daemon(self):
        with mock.patch.object(self.off, "tick", side_effect=RuntimeError("boom")) as tick, \
                mock.patch.object(self.ctrl.ups_guard, "tick"), mock.patch.object(self.ctrl.failover, "tick"):
            self.ctrl._build_cluster_summary([])
            tick.assert_not_called()
            self.ctrl.reliability_daemon = True
            with self.assertLogs("phonecluster.master", "WARNING"):
                self.ctrl._build_cluster_summary([])
            tick.assert_called_once()

    def test_power_cut_holds_the_copies(self):
        self.place("db", "w1", dict(self.DATA))
        self.place("sensor", "w1", {"docker-data/x": b"y"})
        self.backup("db"), self.backup("sensor")
        with mock.patch.object(self.ctrl.ups_guard, "hold_reason", return_value="a power cut is in progress") as hold:
            self.assertFalse(self.off.tick())
            self.assertFalse(self.usb.exists())
            hold.side_effect = ["", "", "a power cut is in progress"]  # it starts during the run
            self.clock.advance(60)
            self.off.tick()
        self.assertEqual(len(os.listdir(self.usb)), 1)
        self.assertEqual(self.off.status()["last_error"], "")
        self.clock.advance(60)
        self.off.tick()
        self.assertEqual(len(os.listdir(self.usb)), 2)

    def test_retries_wait_longer_each_time_and_backups_go_on(self):
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        self.mounted = False
        tried = []
        for minute in range(60):
            if self.off.tick():
                tried.append(minute)
            self.clock.advance(60)
        self.assertEqual(tried, [0, 5, 15, 35])
        self.assertEqual(self.alerts.keys(), ["backup:offsite:failed"])  # once, not each time
        self.assertTrue(self.backups.run_backup("db")["ok"])
        self.mounted = True
        self.clock.advance(4 * 3600)
        self.off.tick()
        self.assertEqual(self.off.status()["last_error"], "")

    def test_idle_when_nothing_is_missing_or_configured(self):
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        self.off.tick()
        self.clock.advance(60)
        with mock.patch.object(self.off, "_push", side_effect=AssertionError("nothing to copy")):
            self.off.tick()
            self.clock.advance(60)
            self.assertFalse(self.off.tick())
            for raw in (None, {"type": "nonsense"}, {"type": "local_dir", "path": str(self.usb), "enabled": False}):
                self.use(raw)
                self.clock.advance(60)
                self.off._idle = None
                self.assertFalse(self.off.tick())

    def test_bad_offsite_settings_do_not_stop_the_backups(self):
        self.use({"type": "nonsense"})
        self.place("db", "w1", dict(self.DATA))
        self.assertEqual(self.backups.status()["policy_error"], "")
        self.assertTrue(self.backups.run_backup("db")["ok"])
        self.assertIn("type must be", self.off.status()["policy_error"])

    def test_unreadable_state_file_pauses(self):
        self.off.state_path().write_text("{")
        self.place("db", "w1", dict(self.DATA))
        self.backup()
        self.assertIn("Move that file away", self.off.push()["error"])
        self.assertIn("Move that file away", self.off.status()["policy_error"])
        self.assertEqual(self.off.state_path().read_text(), "{")


class NoticeTests(OffsiteFixture):
    def ids(self) -> list:
        got = attention.collect(login_required=True, offsite=self.off.status(), now=self.clock())
        return [i["id"] for i in got]

    def test_notices(self):
        self.place("db", "w1", dict(self.DATA))
        self.use(None)
        self.assertEqual(self.off.status(), {
            "configured": False, "enabled": False, "target": {"type": "", "label": ""}, "key_saved": False,
            "policy_error": "", "last_push_at": None, "last_error": "", "running": False, "apps": {},
            "settings": {"phones": 3, "included": False, "copies": 0, "last_copy_at": None, "stale": False,
                         "same_disk": False}})
        self.assertEqual(self.ids(), ["settings-copy"])
        self.use({"type": "local_dir", "path": str(self.usb), "include_settings": True})
        self.backup()
        self.off.push()
        self.assertEqual(self.ids(), ["offsite-key"])
        self.off.mark_key_saved()
        self.assertEqual(self.ids(), [])
        self.clock.advance(30 * 86400)  # nothing changed for a month: the copy is still current
        self.assertEqual(self.ids(), [])
        self.backup(value=b"new")
        self.assertEqual(self.ids(), [])
        self.clock.advance(25 * 3600)
        self.assertTrue(self.off.status()["apps"]["db"]["stale"])
        self.assertEqual(self.ids(), ["offsite"])
        self.off.push()
        self.assertEqual(self.ids(), [])
        self.mounted = False
        self.off.push()
        self.assertEqual(self.ids(), ["offsite"])

    def test_the_owner_hears_why_the_master_could_not_be_rebuilt(self):
        def said() -> str:
            save_config(self.ctrl.config, self.cfg_path)
            with mock.patch("phonecluster.backup_offsite.time.time", self.clock):
                checks = {c.name: c for c in doctor._master_copy_checks(load_config(self.cfg_path))}
            listed = attention.settings_copy_problem(self.off.status())
            self.assertEqual(checks["Copy of This Master"].status, "warn" if listed else "ok")
            return checks["Copy of This Master"].detail + checks["Copy of This Master"].fix_hint + str("Backup Key" in checks)

        place = {"type": "local_dir", "path": str(self.usb), "include_settings": True}
        self.use(None)
        self.assertIn("no copy of this Master. If its SD card dies", said())
        self.use({**place, "include_settings": False})
        self.assertIn("--include-settings on", said())
        with mock.patch("phonecluster.backup_offsite.same_disk", return_value=False) as same:
            self.use(place)
            self.assertIn("pc backup offsite push", said())
            self.assertTrue(self.off.push()["ok"])
            self.assertIn("Encrypted in", said())
            self.assertTrue(said().endswith("True"))  # the key is nowhere else yet
            self.off.mark_key_saved()
            self.assertTrue(said().endswith("False"))
            same.return_value = True
            self.assertIn("own disk", said())
            same.return_value = False
            self.clock.advance(60)
            self.ctrl.config.cluster_name = "renamed"
            said()
            for path in filter(Path.exists, self.off._settings_files().values()):
                os.utime(path, (self.clock(), self.clock()))
            self.assertIsNone(attention.settings_copy_problem(self.off.status()))  # changed just now
            self.clock.advance(25 * 3600)
            self.assertIn("out of date", attention.settings_copy_problem(self.off.status())[0])

    def test_two_partitions_of_one_card_are_one_disk(self):
        with mock.patch.object(offsite_targets, "_disk", side_effect=lambda p: {"/a": "mmcblk0", "/b": "mmcblk0"}.get(str(p), "sda")):
            self.assertTrue(offsite_targets.same_disk(Path("/a"), Path("/b")))
            self.assertFalse(offsite_targets.same_disk(Path("/a"), Path("/c")))
        with mock.patch.object(offsite_targets, "_disk", return_value=""):  # the system does not say
            self.assertFalse(offsite_targets.same_disk(Path("/a"), Path("/b")))

    def test_gather_uses_the_manager(self):
        with mock.patch.object(self.ctrl, "poll_health", side_effect=AssertionError):
            items = attention.gather(self.ctrl, login_required=True, radios_view=lambda c: {}, remote_view=lambda c: {})
        self.assertIn("offsite-key", [i["id"] for i in items])


class CliTests(OffsiteFixture):
    def run_cli(self, *argv, stdin="", tty=False):
        save_config(self.ctrl.config, self.cfg_path)
        out, err = io.StringIO(), io.StringIO()
        source = io.StringIO(stdin)
        source.isatty = out.isatty = lambda: tty
        with mock.patch.object(cli._SavedStateController, "offsite", create=True, new_callable=mock.PropertyMock) as prop, \
                mock.patch("sys.stdin", source), redirect_stdout(out), redirect_stderr(err):
            made = []

            def manager():
                ctrl = made[0]
                return made[1] if len(made) > 1 else made.append(self.manager(ctrl)) or made[1]

            prop.side_effect = manager
            real = cli._controller
            with mock.patch.object(cli, "_controller", side_effect=lambda c, s: made.append(real(c, s)) or made[0]):
                rc = cli.main(["--config", str(self.cfg_path), "backup", *argv])
        self.ctrl.config = load_config(self.cfg_path)
        return rc, out.getvalue(), err.getvalue()

    def test_key_only_leaves_on_request(self):
        text = key_to_text(KEY)
        rc, out, err = self.run_cli("offsite", "key")
        self.assertEqual(rc, 2)
        self.assertNotIn(text, out + err)
        rc, out, _ = self.run_cli("offsite", "key", "--show")
        self.assertEqual((rc, out.strip()), (0, text))
        self.assertFalse(self.off.status()["key_saved"])  # printing is not saving
        rc, out, _ = self.run_cli("offsite", "key", stdin="nope\n", tty=True)
        self.assertEqual(rc, 1)
        self.assertFalse(self.off.status()["key_saved"])
        rc, out, _ = self.run_cli("offsite", "key", stdin=" ".join(text.split()[-2:]).lower() + "\n", tty=True)
        self.assertEqual(rc, 0, out)
        self.assertTrue(self.off.status()["key_saved"])
        for args in (("offsite", "status"), ("offsite", "status", "--json"), ("status",)):
            _rc, out, err = self.run_cli(*args)
            self.assertNotIn(text.split()[0], out + err)

    def test_typing_the_key_in_on_a_new_master(self):
        dest = self.root / "fresh" / "typed.key"
        rc, _out, err = self.run_cli("offsite", "key", "--enter", str(dest), stdin="ABCD EFGH")
        self.assertEqual(rc, 1)
        self.assertIn("typing mistake", err)
        rc, out, err = self.run_cli("offsite", "key", "--enter", str(dest), stdin=key_to_text(KEY))
        self.assertEqual(rc, 0, err)
        self.assertEqual(dest.read_bytes(), KEY)
        self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.ctrl.config.auto_update.backup_key_file, str(dest))
        self.assertTrue(self.off.status()["key_saved"])
        dest.write_bytes(bytes(32))
        rc, _out, err = self.run_cli("offsite", "key", "--enter", str(dest), stdin=key_to_text(KEY))
        self.assertEqual(rc, 1)
        self.assertEqual(dest.read_bytes(), bytes(32))

    def test_config_push_list_pull_and_status(self):
        self.use(None)
        rc, out, _ = self.run_cli("status")
        self.assertIn("Offsite copies: none", out)
        rc, out, err = self.run_cli("offsite", "config", "--type", "local", "--path", str(self.usb), "--keep", "4")
        self.assertEqual(rc, 0, err)
        self.assertIn("4 per app", out)
        self.assertIn("WARNING: the backup key is only on this Master", out)
        self.place("db", "w1", dict(self.DATA))
        snap = self.backup()
        self.assertEqual(self.run_cli("offsite", "test")[0], 0)
        rc, out, _ = self.run_cli("offsite", "push", "db")
        self.assertIn("db: copied and read back", out)
        self.assertIn(snap, self.run_cli("offsite", "list")[1])
        self.assertEqual(self.run_cli("offsite", "pull", "db")[0], 2)
        rc, out, _ = self.run_cli("offsite", "pull", "db", snap)
        self.assertIn(f"pc failover restore db --to <phone> --snapshot {snap}", out)
        got = json.loads(self.run_cli("offsite", "status", "--json")[1])
        self.assertEqual(got["apps"]["db"]["copies"], 1)
        self.mounted = False
        rc, _out, err = self.run_cli("offsite", "push")
        self.assertEqual(rc, 1)
        self.assertIn("No drive is mounted", err)

    def test_s3_secret_comes_from_standard_input(self):
        srv = self.s3()
        self.use(None)
        rc, out, err = self.run_cli(
            "offsite", "config", "--type", "s3", "--endpoint", srv.url, "--allow-http", "on", "--bucket", "bkt",
            "--region", "eu-test-1", "--access-key-id", ACCESS, "--secret-stdin", stdin=SECRET + "\n")
        self.assertEqual(rc, 0, err)
        self.assertNotIn(SECRET, out + err + self.cfg_path.read_text())
        self.assertEqual(self.run_cli("offsite", "test")[0], 0)


if __name__ == "__main__":
    unittest.main()
