"""Tests for btcwallet.keys (and the bitcoin_wallet shim)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from btcwallet.keys import (
    public_key_from_private_key,
    public_key_to_address,
    public_key_to_segwit_address,
)


class TestKeys(unittest.TestCase):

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

    def test_bitcoin_wallet_shim_reexports_api(self):
        import bitcoin_wallet

        self.assertEqual(
            bitcoin_wallet.mnemonic_to_address("abandon " * 11 + "about"),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
        )
        self.assertTrue(callable(bitcoin_wallet.main))


if __name__ == "__main__":
    unittest.main()
