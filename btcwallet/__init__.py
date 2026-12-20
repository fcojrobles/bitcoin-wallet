"""btcwallet: a simple educational Bitcoin wallet.

Educational only. Do NOT use this for real funds.

Modules:
    keys     private/public keys, legacy and SegWit addresses
    hd       BIP 39 mnemonics, BIP 32 HD derivation
    storage  encrypted saving/loading of keys and mnemonics
    mempool  read-only balance, history, UTXOs, and fees via mempool.space
    receive  BIP 21 payment URIs and QR codes
    signing  signed messages (prove address ownership)
    display  terminal formatting for balances, history, and fees
    cli      the command-line interface (main)
"""

from .coinselect import amount_btc_to_sats, select_coins
from .display import (
    format_sats,
    format_signed_sats,
    print_balance,
    print_coin_selection,
    print_fees,
    print_history,
    print_utxos,
)
from .hd import (
    derive_hd_private_key,
    generate_mnemonic,
    hd_derivation_path,
    mnemonic_to_address,
    mnemonic_to_seed,
    validate_mnemonic,
)
from .keys import (
    generate_private_key,
    hash160,
    is_testnet_address,
    public_key_from_private_key,
    public_key_to_address,
    public_key_to_segwit_address,
    ripemd160,
)
from .mempool import (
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
from .receive import bip21_uri, show_receive_qr
from .signing import message_digest, sign_message, verify_message
from .storage import (
    decrypt_mnemonic,
    decrypt_private_key,
    encrypt_mnemonic,
    encrypt_private_key,
    load_mnemonic,
    load_private_key,
    save_mnemonic,
    save_private_key,
)

__all__ = [
    "amount_btc_to_sats",
    "bip21_uri",
    "decrypt_mnemonic",
    "decrypt_private_key",
    "derive_hd_private_key",
    "encrypt_mnemonic",
    "encrypt_private_key",
    "estimate_fee_sats",
    "estimate_tx_vbytes",
    "fetch_address_balance",
    "fetch_address_history",
    "fetch_address_utxos",
    "fetch_recommended_fees",
    "format_sats",
    "format_signed_sats",
    "generate_mnemonic",
    "generate_private_key",
    "hash160",
    "hd_derivation_path",
    "is_testnet_address",
    "load_mnemonic",
    "load_private_key",
    "message_digest",
    "mnemonic_to_address",
    "mnemonic_to_seed",
    "parse_address_balance",
    "parse_address_txs",
    "parse_address_utxos",
    "parse_recommended_fees",
    "print_balance",
    "print_coin_selection",
    "print_fees",
    "print_history",
    "print_utxos",
    "public_key_from_private_key",
    "public_key_to_address",
    "public_key_to_segwit_address",
    "ripemd160",
    "save_mnemonic",
    "select_coins",
    "save_private_key",
    "show_receive_qr",
    "sign_message",
    "validate_mnemonic",
    "verify_message",
]
