"""Tests for btcwallet.mempool and btcwallet.display formatting.

HTTP is mocked -- no network in tests.
"""

import io
import json
import os
import sys
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from btcwallet.display import format_sats
from btcwallet.keys import is_testnet_address
from btcwallet.mempool import (
    estimate_fee_sats,
    estimate_tx_vbytes,
    fetch_address_balance,
    fetch_address_history,
    fetch_address_utxos,
    fetch_recommended_fees,
    parse_address_balance,
    parse_address_txs,
    parse_address_utxos,
    parse_recommended_fees,
)


class TestMempool(unittest.TestCase):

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

        with mock.patch("btcwallet.mempool.urllib.request.urlopen", fake_urlopen):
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
        with mock.patch("btcwallet.mempool.urllib.request.urlopen", http_400):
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

        with mock.patch("btcwallet.mempool.urllib.request.urlopen", fake_urlopen):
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

        with mock.patch("btcwallet.mempool.urllib.request.urlopen", fake_urlopen):
            fees = fetch_recommended_fees(testnet=True)
        self.assertEqual(fees["fastest"], 2)
        self.assertEqual(
            captured["url"],
            "https://mempool.space/testnet/api/v1/fees/recommended")

    def test_parse_address_utxos(self):
        data = [
            {"txid": "a" * 64, "vout": 1, "value": 1973787,
             "status": {"confirmed": True, "block_height": 2086944,
                        "block_time": 1765000000}},
            {"txid": "b" * 64, "vout": 0, "value": 294,
             "status": {"confirmed": False}},
        ]
        rows = parse_address_utxos(data)
        self.assertEqual(rows[0]["value_sats"], 1973787)
        self.assertEqual(rows[0]["vout"], 1)
        self.assertTrue(rows[0]["confirmed"])
        self.assertEqual(rows[0]["block_height"], 2086944)
        self.assertFalse(rows[1]["confirmed"])
        self.assertIsNone(rows[1]["block_height"])
        self.assertEqual(parse_address_utxos([]), [])
        with self.assertRaises(ValueError):
            parse_address_utxos({"nope": True})
        with self.assertRaises(ValueError):
            parse_address_utxos([{"txid": "a" * 64}])

    def test_fetch_address_utxos_url(self):
        captured = {}

        class FakeResponse(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *args): self.close()

        def fake_urlopen(request, timeout=None):
            captured["url"] = request.full_url
            return FakeResponse(b"[]")

        with mock.patch("btcwallet.mempool.urllib.request.urlopen", fake_urlopen):
            rows = fetch_address_utxos(
                "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")
        self.assertEqual(rows, [])
        self.assertTrue(captured["url"].endswith(
            "/testnet/api/address/tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx/utxo"))
        with self.assertRaises(ValueError):
            fetch_address_utxos("not an address!!")


if __name__ == "__main__":
    unittest.main()
