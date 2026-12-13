import os
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bitcoin_wallet import (
    decrypt_mnemonic,
    decrypt_private_key,
    derive_hd_private_key,
    encrypt_mnemonic,
    encrypt_private_key,
    generate_mnemonic,
    hd_derivation_path,
    load_mnemonic,
    load_private_key,
    mnemonic_to_address,
    mnemonic_to_seed,
    public_key_from_private_key,
    public_key_to_address,
    public_key_to_segwit_address,
    save_mnemonic,
    save_private_key,
    validate_mnemonic,
)

ABANDON = "abandon " * 11 + "about"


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
