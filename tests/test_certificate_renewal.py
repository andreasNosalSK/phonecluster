"""Certificates of the local CA: renewed before their end, whole after a power cut, unmoved by a wrong clock."""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from phonecluster import ingress_hostname, tls_ca
from phonecluster.config import ClusterConfig, IngressRouteConfig
from phonecluster.ingress import IngressManager

DAY = 86400.0
HOST = "app.home.arpa"


class _CaCase(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.ca = Path(td.name) / "ca"
        self.first = tls_ca.init_local_cluster_ca(ca_dir=self.ca, extra_sans=["app.lan"])

    def _in(self, days: float):
        """The Master's clock shows a day this far from today (openssl itself keeps the real one)."""
        clock = SimpleNamespace(time=lambda: time.time() + days * DAY)
        return mock.patch.object(tls_ca, "time", clock)

    def _full_disk(self):
        return mock.patch("tempfile.mkdtemp", side_effect=OSError(28, "No space left on device"))


class ServerCertificateTests(_CaCase):
    def test_renewed_before_its_end_under_the_same_ca(self) -> None:
        with self._in(700):
            self.assertEqual(tls_ca.init_local_cluster_ca(ca_dir=self.ca)["server_fingerprint_sha256"],
                             self.first["server_fingerprint_sha256"])
        for days in (800, 2000, -10):  # near its end, long over, and made while the clock was ahead
            before = tls_ca.init_local_cluster_ca(ca_dir=self.ca)
            with self.subTest(days=days), self._in(days):
                renewed = tls_ca.init_local_cluster_ca(ca_dir=self.ca)
                self.assertNotEqual(renewed["server_fingerprint_sha256"], before["server_fingerprint_sha256"])
                self.assertEqual(renewed["ca_fingerprint_sha256"], self.first["ca_fingerprint_sha256"])
                self.assertIn("app.lan", renewed["sans"])

    def test_a_failed_renewal_keeps_the_certificate(self) -> None:
        with self._in(800), self._full_disk():
            kept = tls_ca.init_local_cluster_ca(ca_dir=self.ca)
        self.assertEqual(kept["server_fingerprint_sha256"], self.first["server_fingerprint_sha256"])
        tls_ca.build_ingress_server_ssl_context(ca_dir=self.ca)

    def test_a_power_cut_between_key_and_certificate_keeps_the_ca(self) -> None:
        real = tls_ca._atomic_replace

        def cut(src, dst, label):
            if label == "server certificate":
                raise KeyboardInterrupt
            real(src, dst, label)

        with mock.patch.object(tls_ca, "_atomic_replace", cut), self.assertRaises(KeyboardInterrupt):
            tls_ca.init_local_cluster_ca(ca_dir=self.ca, extra_sans=["new.lan"])
        manager = IngressManager(SimpleNamespace(config=ClusterConfig(cluster_name="t", auth_token="t" * 40, nodes=[])), ca_dir=self.ca)
        manager._ensure_tls_context(IngressRouteConfig(18443, "master", 1, tls=True))
        after = tls_ca.init_local_cluster_ca(ca_dir=self.ca)
        self.assertEqual(after["ca_fingerprint_sha256"], self.first["ca_fingerprint_sha256"])
        self.assertEqual(after["name_constraints"], self.first["name_constraints"])
        self.assertIn("app.lan", after["sans"])

    def test_a_damaged_ca_is_still_refused(self) -> None:
        (self.ca / tls_ca.CA_KEY_FILENAME).write_text("", encoding="ascii")
        (self.ca / tls_ca.SERVER_CERT_FILENAME).unlink()
        with self.assertRaises(tls_ca.LocalCAError):
            tls_ca.init_local_cluster_ca(ca_dir=self.ca)


class HostnameCertificateTests(_CaCase):
    def _mint(self) -> dict:
        return ingress_hostname.mint_hostname_leaf_cert(HOST, ca_dir=self.ca)

    def test_renewed_before_its_end(self) -> None:
        first = self._mint()
        self.assertTrue(self._mint()["reused"])
        with self._in(800):
            renewed = self._mint()
        self.assertTrue(renewed["created"])
        self.assertNotEqual(renewed["fingerprint_sha256"], first["fingerprint_sha256"])

    def test_a_wrong_clock_or_full_disk_does_not_throw_it_away(self) -> None:
        first = self._mint()
        real = ingress_hostname.subprocess.run

        def wrong_clock(argv, **kw):
            """openssl as on a computer whose clock is before the CA was made."""
            if argv[1] == "verify" and "-attime" not in argv:
                argv = [*argv[:2], "-attime", "1000000000", *argv[2:]]
            return real(argv, **kw)

        for problem in (mock.patch("subprocess.run", wrong_clock), self._full_disk()):
            with self._in(-8000), problem:
                self.assertEqual(self._mint()["fingerprint_sha256"], first["fingerprint_sha256"])


if __name__ == "__main__":
    unittest.main()
