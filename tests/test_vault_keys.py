"""Vault keys are derived once per vault, and a wrong key or a changed vault is still refused."""

from __future__ import annotations

import hashlib
import shutil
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

    def test_wrong_key_and_changed_data_are_refused_after_a_good_read(self) -> None:
        sealed = encrypt_vault_bytes(b"secret", b"k" * 32)
        self.assertEqual(decrypt_vault_bytes(sealed, b"k" * 32), b"secret")
        for data, key in ((sealed, b"x" * 32), (sealed[:-1] + bytes([sealed[-1] ^ 1]), b"k" * 32)):
            with self.assertRaisesRegex(ValueError, "HMAC"):
                decrypt_vault_bytes(data, key)


if __name__ == "__main__":
    unittest.main()
