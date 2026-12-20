"""Tests for btcwallet.signing (Bitcoin signed messages, BIP 137)."""

import base64
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from btcwallet.hd import mnemonic_to_address
from btcwallet.keys import (
    public_key_from_private_key,
    public_key_to_address,
    public_key_to_segwit_address,
)
from btcwallet.signing import sign_message, verify_message

PRIV1 = (1).to_bytes(32, "big")
SEGWIT1 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
LEGACY1 = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
LEGACY1_UNCOMPRESSED = "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm"


class TestSigning(unittest.TestCase):
    def test_sign_and_verify_segwit(self):
        sig = sign_message(PRIV1, "hello bitcoin")
        # Deterministic (RFC 6979) regression vector.
        self.assertEqual(
            sig,
            "J1rv5EvRYBX8oaRZGUk3uEHA8C4WBaMyvGu21x3bnkpKeChAsZKTjdbILXJn"
            "+QD7B72FrJrcHxqoIBZdw0frbJ4=",
        )
        self.assertTrue(39 <= base64.b64decode(sig)[0] <= 42)
        self.assertTrue(verify_message(SEGWIT1, "hello bitcoin", sig))

    def test_sign_and_verify_legacy(self):
        sig = sign_message(PRIV1, "hello bitcoin", address_type="legacy")
        self.assertTrue(31 <= base64.b64decode(sig)[0] <= 34)
        self.assertTrue(verify_message(LEGACY1, "hello bitcoin", sig))
        sig = sign_message(PRIV1, "hello bitcoin",
                           address_type="legacy-uncompressed")
        self.assertTrue(27 <= base64.b64decode(sig)[0] <= 30)
        self.assertTrue(
            verify_message(LEGACY1_UNCOMPRESSED, "hello bitcoin", sig))

    def test_verify_rejects_tampering(self):
        sig = sign_message(PRIV1, "pay Francisco 0.001 BTC")
        self.assertFalse(verify_message(SEGWIT1, "pay Eve 0.001 BTC", sig))
        self.assertFalse(verify_message(LEGACY1, "pay Francisco 0.001 BTC", sig))
        self.assertFalse(verify_message(SEGWIT1, "pay Francisco 0.001 BTC",
                                        "not base64!!"))
        self.assertFalse(verify_message(SEGWIT1, "pay Francisco 0.001 BTC",
                                        base64.b64encode(b"\x27" + b"\x00" * 64).decode()))
        with self.assertRaises(ValueError):
            sign_message(PRIV1, "x", address_type="taproot")

    def test_hd_key_signs_for_its_address(self):
        from btcwallet.hd import derive_hd_private_key, mnemonic_to_seed

        abandon = "abandon " * 11 + "about"
        seed = mnemonic_to_seed(abandon)
        private_key = derive_hd_private_key(seed, "m/84'/0'/0'/0/0")
        address = mnemonic_to_address(abandon)
        sig = sign_message(private_key, "I control this address")
        self.assertTrue(verify_message(address, "I control this address", sig))
        # Unicode and empty messages work too.
        for message in ("", "áéí — pan dulce 🥐"):
            sig = sign_message(private_key, message)
            self.assertTrue(verify_message(address, message, sig))


if __name__ == "__main__":
    unittest.main()
