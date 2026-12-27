"""Vault keys are derived once per vault, and a wrong key or a changed vault is still refused."""

from __future__ import annotations

import hashlib
import hmac
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from phonecluster import state_vault
from phonecluster.secrets_store import EncryptedSecretsStore
from phonecluster.state_vault import decrypt_vault_bytes, encrypt_vault_bytes


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class TestVaultKeys(unittest.TestCase):
    def setUp(self) -> None:
        state_vault._derive_vault_keys.cache_clear()
        self.addCleanup(state_vault._derive_vault_keys.cache_clear)
        self.derived = mock.patch.object(hashlib, "pbkdf2_hmac", wraps=hashlib.pbkdf2_hmac).start()
        self.addCleanup(mock.patch.stopall)

    def test_reading_the_secrets_again_does_not_derive_the_keys_again(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            store = EncryptedSecretsStore(root / "state", key_path=root / "secrets.key", auto_init_key=True,
                                          repo_root=root / "repo")
            store.set_secret("api", "one")
            for _ in range(3):
                self.assertEqual(store.get_secret("api"), "one")
            self.assertEqual(self.derived.call_count, 1)
            store.set_secret("api", "two")  # a new vault has a new salt
            self.assertEqual(store.get_secret("api"), "two")
            self.assertEqual(self.derived.call_count, 2)

    def test_the_nightly_check_of_many_archives_derives_each_key_once(self) -> None:
        # How often is counted here, so each derivation may be a cheap one.
        mock.patch.object(state_vault, "_VAULT_ENC_PBKDF2_ITERS", 2).start()
        sealed = [encrypt_vault_bytes(b"app %d" % i, b"k" * 32) for i in range(40)]
        for _night in range(2):
            for i, data in enumerate(sealed):
                self.assertEqual(decrypt_vault_bytes(data, b"k" * 32), b"app %d" % i)
        self.assertEqual(self.derived.call_count, 40)

    def test_wrong_key_and_changed_data_are_refused_after_a_good_read(self) -> None:
        sealed = encrypt_vault_bytes(b"secret", b"k" * 32)
        self.assertEqual(decrypt_vault_bytes(sealed, b"k" * 32), b"secret")
        for data, key in ((sealed, b"x" * 32), (sealed[:-1] + bytes([sealed[-1] ^ 1]), b"k" * 32)):
            with self.assertRaisesRegex(ValueError, "HMAC"):
                decrypt_vault_bytes(data, key)

    def test_the_format_on_disk_stays_the_same(self) -> None:
        """Written by PhoneCluster 0.2.0. Old archives must open for ever, and new ones on a Master with an old version."""
        key, plain = bytes(range(32)), b"PhoneCluster test vector"
        sealed = bytes.fromhex(
            "5043454e433100015353535353535353535353535353535349494949494949494949494949494949f1c13e57934ce78c2b680d0c7d03"
            "a7a08bd0364ff72956c09e1e581d8620c26474cc740b84921021ae64802962f622816f216e3cb8dbe99dc5b3358065157628")
        self.assertEqual(decrypt_vault_bytes(sealed, key), plain)
        with mock.patch.object(state_vault.secrets, "token_bytes", side_effect=[b"S" * 16, b"I" * 16]):
            self.assertEqual(encrypt_vault_bytes(plain, key), sealed)
        large = hashlib.shake_128(b"x").digest(5_000_001)  # far more than a pipe holds
        with mock.patch.object(state_vault.secrets, "token_bytes", side_effect=[b"S" * 16, b"I" * 16]):
            sealed = encrypt_vault_bytes(large, key)
        self.assertEqual(hashlib.sha256(sealed).hexdigest()[:24], "4f115c7c3c9356ed21254f47")
        self.assertEqual(decrypt_vault_bytes(sealed, key), large)

    def test_an_archive_made_with_openssl_1_1_opens_too(self) -> None:
        """That version writes the salt in front of the encrypted data, inside of what the MAC covers."""
        key, plain = b"k" * 32, b"a backup from Debian 11, longer than one block"
        sealed = encrypt_vault_bytes(plain, key)
        head, salt, data = sealed[:40], sealed[8:24], b"Salted__" + sealed[8:16] + sealed[72:]
        mac_key = state_vault._derive_vault_keys(key, salt)[1]
        old = head + hmac.new(mac_key, head + data, hashlib.sha256).digest() + data
        self.assertEqual(decrypt_vault_bytes(old, key), plain)

    def test_an_openssl_that_fails_or_hangs_gives_an_error_and_no_data(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "openssl"
            for script, error in (("echo broken >&2; exit 1", ValueError), ("exec sleep 60", subprocess.TimeoutExpired)):
                fake.write_text(f"#!/bin/sh\n{script}\n")
                fake.chmod(0o755)
                with self.subTest(script), mock.patch.object(shutil, "which", return_value=str(fake)), \
                        mock.patch.object(state_vault, "_OPENSSL_TIMEOUT_SEC", 0.2 if "sleep" in script else 60), \
                        self.assertRaises(error):
                    encrypt_vault_bytes(bytes(1_000_000), b"k" * 32)


if __name__ == "__main__":
    unittest.main()
