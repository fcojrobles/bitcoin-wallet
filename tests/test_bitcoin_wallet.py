import os
import stat
import sys
import io
import json
import tempfile
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bitcoin_wallet import (
    bip21_uri,
    decrypt_mnemonic,
    fetch_address_balance,
    estimate_fee_sats,
    estimate_tx_vbytes,
    fetch_address_history,
    fetch_recommended_fees,
    format_sats,
    is_testnet_address,
    parse_address_balance,
    parse_address_txs,
    parse_recommended_fees,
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
    show_receive_qr,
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

    def test_parse_address_balance(self):
        data = {
            "address": "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
            "chain_stats": {"funded_txo_count": 2, "funded_txo_sum": 150000,
                            "spent_txo_count": 1, "spent_txo_sum": 50000,
                            "tx_count": 3},
            "mempool_stats": {"funded_txo_count": 1, "funded_txo_sum": 25000,
                              "spent_txo_count": 0, "spent_txo_sum": 0,
                              "tx_count": 1},
        }
        balance = parse_address_balance(data)
        self.assertEqual(balance["confirmed_sats"], 100000)
        self.assertEqual(balance["pending_sats"], 25000)
        self.assertEqual(balance["total_sats"], 125000)
        self.assertEqual(balance["tx_count"], 4)
        with self.assertRaises(ValueError):
            parse_address_balance({"nope": True})

    def test_format_sats(self):
        self.assertEqual(format_sats(0), "0.00000000 BTC (0 sats)")
        self.assertEqual(format_sats(100000), "0.00100000 BTC (100,000 sats)")
        self.assertEqual(format_sats(-50000), "-0.00050000 BTC (-50,000 sats)")

    def test_fetch_address_balance_uses_testnet_and_parses(self):
        payload = {
            "address": "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "chain_stats": {"funded_txo_sum": 1000, "spent_txo_sum": 0,
                            "tx_count": 1},
            "mempool_stats": {"funded_txo_sum": 0, "spent_txo_sum": 0,
                              "tx_count": 0},
        }
        captured = {}

        # BytesIO needs context-manager support for `with urlopen(...)`
        class FakeResponse(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *args): self.close()

        def fake_urlopen(request, timeout=None):
            captured["url"] = request.full_url
            return FakeResponse(json.dumps(payload).encode())

        with mock.patch("bitcoin_wallet.urllib.request.urlopen", fake_urlopen):
            balance = fetch_address_balance(
                "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
            )
        self.assertEqual(balance["total_sats"], 1000)
        self.assertIn("mempool.space/testnet/api/address/tb1q", captured["url"])
        self.assertTrue(is_testnet_address("tb1qw508"))
        self.assertFalse(is_testnet_address("bc1qw508"))

    def test_fetch_address_balance_rejects_garbage_and_http_errors(self):
        with self.assertRaises(ValueError):
            fetch_address_balance("not an address!!")
        with self.assertRaises(ValueError):
            fetch_address_balance("../../etc/passwd")
        def http_400(request, timeout=None):
            raise urllib.error.HTTPError(request.full_url, 400, "bad", None, None)
        with mock.patch("bitcoin_wallet.urllib.request.urlopen", http_400):
            with self.assertRaises(ValueError):
                fetch_address_balance("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")

    def test_parse_address_txs(self):
        address = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        other = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        data = [
            {  # received 100,000 sats
                "txid": "a" * 64, "fee": 500,
                "vin": [{"prevout": {"scriptpubkey_address": other, "value": 100500}}],
                "vout": [{"scriptpubkey_address": address, "value": 100000}],
                "status": {"confirmed": True, "block_height": 900000,
                           "block_time": 1765000000},
            },
            {  # spent 100,000, got 39,000 change back: net -61,000
                "txid": "b" * 64, "fee": 1000,
                "vin": [{"prevout": {"scriptpubkey_address": address, "value": 100000}}],
                "vout": [{"scriptpubkey_address": other, "value": 60000},
                         {"scriptpubkey_address": address, "value": 39000}],
                "status": {"confirmed": False},
            },
            {  # coinbase-style input has no prevout
                "txid": "c" * 64, "fee": 0,
                "vin": [{"is_coinbase": True, "prevout": None}],
                "vout": [{"scriptpubkey_address": address, "value": 312500000}],
                "status": {"confirmed": True, "block_height": 1,
                           "block_time": 1231006505},
            },
        ]
        rows = parse_address_txs(address, data)
        self.assertEqual([r["net_sats"] for r in rows],
                         [100000, -61000, 312500000])
        self.assertTrue(rows[0]["confirmed"])
        self.assertFalse(rows[1]["confirmed"])
        self.assertEqual(rows[1]["fee_sats"], 1000)
        self.assertEqual(len(parse_address_txs(address, data, limit=2)), 2)
        with self.assertRaises(ValueError):
            parse_address_txs(address, {"nope": True})

    def test_fetch_address_history_uses_txs_endpoint(self):
        captured = {}

        class FakeResponse(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *args): self.close()

        def fake_urlopen(request, timeout=None):
            captured["url"] = request.full_url
            return FakeResponse(b"[]")

        with mock.patch("bitcoin_wallet.urllib.request.urlopen", fake_urlopen):
            rows = fetch_address_history(
                "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", limit=5
            )
        self.assertEqual(rows, [])
        self.assertTrue(captured["url"].endswith(
            "/testnet/api/address/tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx/txs"))
        with self.assertRaises(ValueError):
            fetch_address_history("not an address!!")


    def test_fee_estimator(self):
        fees = parse_recommended_fees({
            "fastestFee": 12, "halfHourFee": 8, "hourFee": 5,
            "economyFee": 3, "minimumFee": 1,
        })
        self.assertEqual(fees["fastest"], 12)
        self.assertEqual(fees["minimum"], 1)
        with self.assertRaises(ValueError):
            parse_recommended_fees({"fastestFee": 12})
        # Typical SegWit send: 1 input, payment + change.
        self.assertEqual(estimate_tx_vbytes(1, 2), 141)
        self.assertEqual(estimate_tx_vbytes(1, 1), 110)
        self.assertEqual(estimate_tx_vbytes(3, 1), 246)
        with self.assertRaises(ValueError):
            estimate_tx_vbytes(0, 2)
        self.assertEqual(estimate_fee_sats(2, 141), 282)
        self.assertEqual(estimate_fee_sats(1.5, 141), 212)  # rounds up
        self.assertEqual(estimate_fee_sats(0, 141), 0)

    def test_fetch_recommended_fees_url(self):
        captured = {}

        class FakeResponse(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *args): self.close()

        def fake_urlopen(request, timeout=None):
            captured["url"] = request.full_url
            return FakeResponse(json.dumps({
                "fastestFee": 2, "halfHourFee": 1, "hourFee": 1,
                "economyFee": 1, "minimumFee": 1,
            }).encode())

        with mock.patch("bitcoin_wallet.urllib.request.urlopen", fake_urlopen):
            fees = fetch_recommended_fees(testnet=True)
        self.assertEqual(fees["fastest"], 2)
        self.assertEqual(
            captured["url"],
            "https://mempool.space/testnet/api/v1/fees/recommended")


    def test_bip21_uri(self):
        address = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        self.assertEqual(bip21_uri(address), f"bitcoin:{address}")
        self.assertEqual(
            bip21_uri(address, amount_btc="0.001"),
            f"bitcoin:{address}?amount=0.001",
        )
        self.assertEqual(
            bip21_uri(address, amount_btc="1.50000000", label="Coffee & cake"),
            f"bitcoin:{address}?amount=1.5&label=Coffee%20%26%20cake",
        )
        for bad in ("0", "-1", "21000001", "0.000000001", "abc"):
            with self.assertRaises(ValueError):
                bip21_uri(address, amount_btc=bad)
        with self.assertRaises(ValueError):
            bip21_uri("not an address")

    def test_show_receive_qr_saves_png_and_svg(self):
        address = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        with tempfile.TemporaryDirectory() as tmp:
            png = os.path.join(tmp, "qr.png")
            uri = show_receive_qr(address, amount_btc="0.001", qr_file=png)
            self.assertEqual(uri, f"bitcoin:{address}?amount=0.001")
            with open(png, "rb") as f:
                self.assertEqual(f.read(8), b"\x89PNG\r\n\x1a\n")
            svg = os.path.join(tmp, "qr.svg")
            show_receive_qr(address, qr_file=svg)
            with open(svg, encoding="utf-8") as f:
                self.assertIn("<svg", f.read())
            with self.assertRaises(ValueError):
                show_receive_qr(address, qr_file=os.path.join(tmp, "qr.gif"))


if __name__ == "__main__":
    unittest.main()
