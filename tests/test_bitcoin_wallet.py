import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bitcoin_wallet import (
    public_key_from_private_key,
    public_key_to_address,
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


if __name__ == "__main__":
    unittest.main()
