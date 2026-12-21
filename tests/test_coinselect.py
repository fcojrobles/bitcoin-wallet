"""Tests for btcwallet.coinselect (coin selection preview)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from btcwallet.coinselect import amount_btc_to_sats, select_coins


def utxo(value, confirmed=True, txid_char="a"):
    return {"txid": txid_char * 64, "vout": 0, "value_sats": value,
            "confirmed": confirmed, "block_height": 1, "block_time": 1}


class TestCoinSelect(unittest.TestCase):
    def test_amount_parsing(self):
        self.assertEqual(amount_btc_to_sats("0.001"), 100000)
        self.assertEqual(amount_btc_to_sats("1"), 100000000)
        self.assertEqual(amount_btc_to_sats("0.00000001"), 1)
        for bad in ("0", "-1", "21000001", "0.000000001", "abc"):
            with self.assertRaises(ValueError):
                amount_btc_to_sats(bad)

    def test_smallest_single_utxo_that_covers(self):
        utxos = [utxo(100000, txid_char="a"), utxo(70000, txid_char="b"),
                 utxo(10000, txid_char="c")]
        result = select_coins(utxos, 60000, fee_rate=2)
        self.assertEqual([u["value_sats"] for u in result["selected"]], [70000])
        self.assertEqual(result["fee_sats"], 282)  # 141 vB at 2 sat/vB
        self.assertEqual(result["change_sats"], 70000 - 60000 - 282)
        self.assertEqual(result["vbytes"], 141)

    def test_accumulates_largest_first(self):
        utxos = [utxo(100000, txid_char="a"), utxo(50000, txid_char="b"),
                 utxo(10000, txid_char="c")]
        result = select_coins(utxos, 120000, fee_rate=2)
        self.assertEqual([u["value_sats"] for u in result["selected"]],
                         [100000, 50000])
        self.assertEqual(result["vbytes"], 209)  # 2 inputs, 2 outputs
        self.assertEqual(result["change_sats"], 150000 - 120000 - 418)

    def test_dust_change_folded_into_fee(self):
        result = select_coins([utxo(100000)], 99600, fee_rate=1)
        self.assertEqual(result["change_sats"], 0)
        self.assertEqual(result["fee_sats"], 400)
        self.assertTrue(any("dust" in w for w in result["warnings"]))

    def test_insufficient_funds_reports_shortfall(self):
        with self.assertRaises(ValueError) as ctx:
            select_coins([utxo(10000)], 60000, fee_rate=2)
        self.assertIn("insufficient funds", str(ctx.exception))

    def test_pending_excluded_unless_asked(self):
        utxos = [utxo(10000), utxo(100000, confirmed=False, txid_char="b")]
        with self.assertRaises(ValueError):
            select_coins(utxos, 60000, fee_rate=2)
        result = select_coins(utxos, 60000, fee_rate=2, include_pending=True)
        self.assertEqual([u["value_sats"] for u in result["selected"]],
                         [100000])
        self.assertTrue(any("pending" in w for w in result["warnings"]))

    def test_uneconomic_utxo_skipped_at_high_fee_rate(self):
        # At 100 sat/vB, spending a 5,000-sat UTXO costs ~6,800 sats.
        utxos = [utxo(5000, txid_char="a"), utxo(1000000, txid_char="b")]
        result = select_coins(utxos, 60000, fee_rate=100)
        self.assertEqual([u["value_sats"] for u in result["selected"]],
                         [1000000])
        self.assertTrue(any("skipped" in w for w in result["warnings"]))


if __name__ == "__main__":
    unittest.main()
