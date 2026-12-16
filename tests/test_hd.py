"""Tests for btcwallet.hd (BIP 39 / BIP 32 / BIP 84)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from btcwallet.hd import (
    derive_hd_private_key,
    generate_mnemonic,
    hd_derivation_path,
    mnemonic_to_address,
    mnemonic_to_seed,
    validate_mnemonic,
)

ABANDON = "abandon " * 11 + "about"


class TestHd(unittest.TestCase):

    def test_bip39_seed_known_vector(self):
        # Official BIP 39 test vector, passphrase "TREZOR".
        seed = mnemonic_to_seed(ABANDON, passphrase="TREZOR")
        self.assertEqual(
            seed.hex(),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553"
            "1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
        )

    def test_hd_segwit_first_address_known_vector(self):
        # abandon...about, no passphrase, m/84'/0'/0'/0/0
        self.assertEqual(
            mnemonic_to_address(ABANDON),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
        )
        self.assertTrue(
            mnemonic_to_address(ABANDON, testnet=True).startswith("tb1q")
        )
        self.assertTrue(mnemonic_to_address(ABANDON, legacy=True).startswith("1"))

    def test_hd_indexes_and_passphrase_differ(self):
        first = mnemonic_to_address(ABANDON, index=0)
        second = mnemonic_to_address(ABANDON, index=1)
        with_passphrase = mnemonic_to_address(ABANDON, passphrase="secret")
        self.assertNotEqual(first, second)
        self.assertNotEqual(first, with_passphrase)
        # Restoring the same words gives the same address every time.
        self.assertEqual(first, mnemonic_to_address(ABANDON, index=0))

    def test_hd_derivation_paths(self):
        self.assertEqual(hd_derivation_path(0), "m/84'/0'/0'/0/0")
        self.assertEqual(
            hd_derivation_path(5, testnet=True, legacy=True), "m/44'/1'/0'/0/5"
        )
        seed = mnemonic_to_seed(ABANDON)
        self.assertEqual(len(derive_hd_private_key(seed, "m/84'/0'/0'/0/0")), 32)
        with self.assertRaises(ValueError):
            derive_hd_private_key(seed, "84'/0'")
        with self.assertRaises(ValueError):
            hd_derivation_path(-1)

    def test_invalid_mnemonic_rejected(self):
        with self.assertRaises(ValueError):
            validate_mnemonic("abandon " * 12)  # bad checksum
        with self.assertRaises(ValueError):
            validate_mnemonic("not real words at all")

    def test_generate_mnemonic_word_counts(self):
        self.assertEqual(len(generate_mnemonic().split()), 12)
        self.assertEqual(len(generate_mnemonic(strength=256).split()), 24)
        validate_mnemonic(generate_mnemonic())


if __name__ == "__main__":
    unittest.main()
