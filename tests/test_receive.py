"""Tests for btcwallet.receive (BIP 21 URIs and QR files)."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from btcwallet.receive import bip21_uri, show_receive_qr


class TestReceive(unittest.TestCase):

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
