"""A simple Bitcoin wallet, written in Python.

Educational only. Do NOT use this for real funds.

This file is now just the entry point. The implementation lives
in the btcwallet package:

    btcwallet/keys.py     private/public keys, legacy + SegWit addresses
    btcwallet/hd.py       BIP 39 mnemonics, BIP 32 HD derivation
    btcwallet/storage.py  encrypted saving/loading of keys and mnemonics
    btcwallet/mempool.py  balance, history, and fees via mempool.space
    btcwallet/receive.py  BIP 21 payment URIs and QR codes
    btcwallet/display.py  terminal formatting
    btcwallet/cli.py      the command-line interface

Usage is unchanged: python bitcoin_wallet.py --help
(or equivalently: python -m btcwallet --help)
"""

import sys

from btcwallet import *  # noqa: F401,F403  (re-exported for compatibility)
from btcwallet import __all__ as __all__
from btcwallet.cli import main

if __name__ == "__main__":
    sys.exit(main())
