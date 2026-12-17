"""Tests for btcwallet.storage (encrypted keys and mnemonics)."""

import os
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from btcwallet.storage import (
    decrypt_mnemonic,
    decrypt_private_key,
    encrypt_mnemonic,
    encrypt_private_key,
    load_mnemonic,
    load_private_key,
    save_mnemonic,
    save_private_key,
)

ABANDON = "abandon " * 11 + "about"


class TestStorage(unittest.TestCase):

    def test_encrypt_decrypt_roundtrip(self):
        private_key = (1).to_bytes(32, "big")
        data = encrypt_private_key(private_key, "correct horse battery staple")
        self.assertEqual(
            decrypt_private_key(data, "correct horse battery staple"), private_key
        )
        # The plaintext key must not appear anywhere in the payload.
        self.assertNotIn(private_key.hex(), str(data))
        self.assertNotIn("00000000000000000000000000000001", str(data))

    def test_encrypt_wrong_password_fails(self):
        private_key = (1).to_bytes(32, "big")
        data = encrypt_private_key(private_key, "right-password")
        with self.assertRaises(ValueError):
            decrypt_private_key(data, "wrong-password")

    def test_encrypt_tampered_token_fails(self):
        private_key = (1).to_bytes(32, "big")
        data = encrypt_private_key(private_key, "password")
        tampered = dict(data)
        token = tampered["token"]
        tampered["token"] = ("A" if token[0] != "A" else "B") + token[1:]
        with self.assertRaises(ValueError):
            decrypt_private_key(tampered, "password")

    def test_encrypt_empty_password_rejected(self):
        with self.assertRaises(ValueError):
            encrypt_private_key((1).to_bytes(32, "big"), "")

    def test_save_load_encrypted_file_is_0600(self):
        private_key = (1).to_bytes(32, "big")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wallet.key")
            save_private_key(private_key, path, "password")
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(load_private_key(path, "password"), private_key)
            with self.assertRaises(ValueError):
                load_private_key(path, "wrong-password")

    def test_encrypt_mnemonic_roundtrip_and_file(self):
        data = encrypt_mnemonic(ABANDON, "password")
        self.assertEqual(decrypt_mnemonic(data, "password"), ABANDON)
        self.assertNotIn("abandon", str(data))
        with self.assertRaises(ValueError):
            decrypt_mnemonic(data, "wrong-password")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wallet.key")
            save_mnemonic(ABANDON, path, "password")
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(load_mnemonic(path, "password"), ABANDON)


if __name__ == "__main__":
    unittest.main()
