import os
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bitcoin_wallet import (
    decrypt_private_key,
    encrypt_private_key,
    load_private_key,
    public_key_from_private_key,
    public_key_to_address,
    public_key_to_segwit_address,
    save_private_key,
)


class TestBitcoinWallet(unittest.TestCase):
    def test_known_vector_private_key_1(self):
        # Private key 1 is a well-known test vector.
        # Uncompressed: 1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm
        # Compressed:   1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH
        private_key = (1).to_bytes(32, "big")
        public_key = public_key_from_private_key(private_key)
        address = public_key_to_address(public_key)
        self.assertEqual(address, "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm")
        compressed = public_key_to_address(
            public_key_from_private_key(private_key, compressed=True)
        )
        self.assertEqual(compressed, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH")

    def test_compressed_address_differs(self):
        private_key = (1).to_bytes(32, "big")
        uncompressed = public_key_to_address(
            public_key_from_private_key(private_key, compressed=False)
        )
        compressed = public_key_to_address(
            public_key_from_private_key(private_key, compressed=True)
        )
        self.assertNotEqual(uncompressed, compressed)
        self.assertTrue(compressed.startswith("1"))

    def test_testnet_address(self):
        private_key = (1).to_bytes(32, "big")
        public_key = public_key_from_private_key(private_key)
        address = public_key_to_address(public_key, testnet=True)
        self.assertTrue(address.startswith("m") or address.startswith("n"))

    def test_segwit_known_vector_private_key_1(self):
        # BIP 173 example: HASH160 of the compressed generator point is
        # 751e76e8199196d454941c45d1b3a323f1433bd6, giving bc1qw508...
        private_key = (1).to_bytes(32, "big")
        public_key = public_key_from_private_key(private_key, compressed=True)
        self.assertEqual(
            public_key_to_segwit_address(public_key),
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        )
        self.assertEqual(
            public_key_to_segwit_address(public_key, testnet=True),
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        )

    def test_segwit_requires_compressed_public_key(self):
        private_key = (1).to_bytes(32, "big")
        uncompressed = public_key_from_private_key(private_key, compressed=False)
        with self.assertRaises(ValueError):
            public_key_to_segwit_address(uncompressed)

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


if __name__ == "__main__":
    unittest.main()
