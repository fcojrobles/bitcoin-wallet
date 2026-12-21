"""A simple Bitcoin wallet, written in Python.

Educational only. Do NOT use this for real funds.

By default this script generates a modern SegWit bc1q... address
(use --legacy for an old 1... address) and does NOT print the
private key. Use --save-private-key to save it encrypted
(password-protected, 0600 permissions) to a file, or
--show-private-key if you explicitly want it on screen (it will end
up in your terminal history).
"""

import argparse
import getpass
import json
import sys

from .display import (
    format_sats,
    print_balance,
    print_coin_selection,
    print_fees,
    print_history,
    print_utxos,
)
from .coinselect import amount_btc_to_sats
from .hd import (
    derive_hd_private_key,
    generate_mnemonic,
    hd_derivation_path,
    mnemonic_to_seed,
    validate_mnemonic,
)
from .keys import (
    generate_private_key,
    public_key_from_private_key,
    public_key_to_address,
    public_key_to_segwit_address,
)
from .receive import bip21_uri, show_receive_qr
from .signing import sign_message, verify_message
from .storage import (
    load_mnemonic,
    load_private_key,
    save_mnemonic,
    save_private_key,
)


def _prompt_password(confirm: bool = False) -> str:
    """Prompt for a password without echoing it. Empty is rejected."""
    password = getpass.getpass("Wallet password: ")
    if not password:
        raise ValueError("password must not be empty")
    if confirm:
        again = getpass.getpass("Confirm wallet password: ")
        if password != again:
            raise ValueError("passwords do not match")
    return password


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compressed", action="store_true",
                        help="use a compressed public key (legacy single-key only; "
                             "SegWit and HD always use compressed)")
    address_type = parser.add_mutually_exclusive_group()
    address_type.add_argument("--segwit", action="store_true",
                              help="SegWit P2WPKH address, bc1q... / tb1q... (default)")
    address_type.add_argument("--legacy", action="store_true",
                              help="legacy P2PKH address, 1... / m... or n...")
    parser.add_argument("--testnet", action="store_true",
                        help="generate a testnet address (tb1q..., or m/n for legacy)")
    parser.add_argument("--show-private-key", action="store_true",
                        help="print the private key (it will be in terminal history)")
    parser.add_argument("--save-private-key", metavar="PATH",
                        help="save the private key ENCRYPTED to PATH (0600, password prompted)")
    parser.add_argument("--load-private-key", metavar="PATH",
                        help="load an encrypted private key from PATH (password prompted) "
                             "and show its address, instead of generating a new one")
    mnemonic_mode = parser.add_mutually_exclusive_group()
    mnemonic_mode.add_argument("--new-mnemonic", action="store_true",
                               help="create a new HD wallet: generate and show a "
                                    "12-word BIP 39 mnemonic (write it down offline)")
    mnemonic_mode.add_argument("--restore-mnemonic", action="store_true",
                               help="restore an HD wallet from a mnemonic (prompted, hidden)")
    mnemonic_mode.add_argument("--load-mnemonic", metavar="PATH",
                               help="load an encrypted mnemonic from PATH and show its addresses")
    parser.add_argument("--save-mnemonic", metavar="PATH",
                        help="save the mnemonic ENCRYPTED to PATH (0600, password prompted); "
                             "use with --new-mnemonic or --restore-mnemonic")
    parser.add_argument("--words", type=int, choices=(12, 24), default=12,
                        help="mnemonic length for --new-mnemonic (default 12)")
    parser.add_argument("--index", type=int, default=0,
                        help="first HD address index (default 0)")
    parser.add_argument("--count", type=int, default=1,
                        help="how many HD addresses to show (default 1, max 20)")
    parser.add_argument("--balance", metavar="ADDRESS",
                        help="check the balance of any address (read-only, "
                             "via mempool.space; no keys needed)")
    parser.add_argument("--check-balance", action="store_true",
                        help="also check the balance of the address(es) shown "
                             "(via mempool.space; reveals the address to it)")
    parser.add_argument("--history", metavar="ADDRESS",
                        help="show recent transactions for any address "
                             "(read-only, via mempool.space; no keys needed)")
    parser.add_argument("--show-history", action="store_true",
                        help="also show recent transactions for the "
                             "address(es) shown (via mempool.space; "
                             "reveals the address to it)")
    parser.add_argument("--history-limit", type=int, default=10,
                        help="how many transactions to show (default 10, max 50)")
    parser.add_argument("--utxos", metavar="ADDRESS",
                        help="list the unspent outputs (UTXOs) of any "
                             "address (read-only, via mempool.space; "
                             "no keys needed)")
    parser.add_argument("--show-utxos", action="store_true",
                        help="also list the UTXOs of the address(es) "
                             "shown (via mempool.space; reveals the "
                             "address to it)")
    parser.add_argument("--coin-select", metavar="ADDRESS",
                        help="preview which UTXOs a send from ADDRESS "
                             "would spend (read-only; needs --amount, "
                             "optional --fee-rate)")
    parser.add_argument("--show-coin-select", action="store_true",
                        help="also preview coin selection for the "
                             "address(es) shown (needs --amount)")
    parser.add_argument("--fee-rate", type=float, metavar="SAT_VB",
                        help="fee rate in sat/vB for coin selection "
                             "(default: half-hour recommended rate)")
    parser.add_argument("--include-pending", action="store_true",
                        help="count pending UTXOs in coin selection")
    parser.add_argument("--fees", action="store_true",
                        help="show recommended fee rates from mempool.space "
                             "with the estimated cost of a typical send")
    parser.add_argument("--inputs", type=int, default=1,
                        help="inputs for the fee estimate (default 1)")
    parser.add_argument("--outputs", type=int, default=2,
                        help="outputs for the fee estimate (default 2: "
                             "payment + change)")
    parser.add_argument("--vbytes", type=int,
                        help="transaction size in vbytes for the fee "
                             "estimate, instead of --inputs/--outputs")
    parser.add_argument("--receive", metavar="ADDRESS",
                        help="show a receive QR code for any address "
                             "(read-only, no keys needed)")
    parser.add_argument("--qr", action="store_true",
                        help="show a terminal QR code to receive to the "
                             "address(es) shown")
    parser.add_argument("--qr-file", metavar="PATH",
                        help="also save the receive QR code as a .png or .svg file "
                             "(with --count > 1, -<index> is added to the name)")
    parser.add_argument("--amount", metavar="BTC",
                        help="amount in BTC, e.g. 0.001 (QR request or coin selection)")
    parser.add_argument("--label", metavar="TEXT",
                        help="label for the QR payment request")
    parser.add_argument("--message", metavar="TEXT",
                        help="message for the QR payment request")
    parser.add_argument("--sign-message", metavar="TEXT",
                        help="sign TEXT with the key shown (HD or "
                             "--load-private-key), proving you control "
                             "the address without moving funds")
    parser.add_argument("--verify-message", metavar="TEXT",
                        help="verify a signed message (read-only; "
                             "needs --signature and --address)")
    parser.add_argument("--signature", metavar="BASE64",
                        help="base64 signature for --verify-message")
    parser.add_argument("--address", metavar="ADDRESS",
                        help="address that supposedly signed, for "
                             "--verify-message")
    parser.add_argument("--use-passphrase", action="store_true",
                        help="prompt for an optional BIP 39 passphrase "
                             "(a different passphrase = a different wallet)")
    args = parser.parse_args(argv)

    if args.amount is not None or args.qr_file:
        try:
            # Validate amount/extension before generating any keys.
            bip21_uri("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                      amount_btc=args.amount)
            if args.qr_file and not args.qr_file.lower().endswith((".png", ".svg")):
                raise ValueError("QR file must end in .png or .svg")
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
    if (args.coin_select or args.show_coin_select) and args.amount is None:
        print("Error: coin selection needs --amount BTC, e.g. --amount 0.001",
              file=sys.stderr)
        return 2
    if args.fee_rate is not None and not (0 < args.fee_rate <= 1000):
        print("Error: --fee-rate must be between 0 and 1000 sat/vB",
              file=sys.stderr)
        return 2
    if not (1 <= args.inputs <= 100) or not (1 <= args.outputs <= 100):
        print("Error: --inputs and --outputs must be between 1 and 100",
              file=sys.stderr)
        return 2
    if args.vbytes is not None and not (50 <= args.vbytes <= 100_000):
        print("Error: --vbytes must be between 50 and 100000", file=sys.stderr)
        return 2
    if args.history_limit < 1 or args.history_limit > 50:
        print("Error: --history-limit must be between 1 and 50", file=sys.stderr)
        return 2
    if args.count < 1 or args.count > 20:
        print("Error: --count must be between 1 and 20", file=sys.stderr)
        return 2
    if args.save_private_key and args.load_private_key:
        print("Choose either --save-private-key or --load-private-key, not both.",
              file=sys.stderr)
        return 2
    if args.verify_message is not None:
        if args.sign_message is not None:
            print("Choose either --sign-message or --verify-message, not both.",
                  file=sys.stderr)
            return 2
        if not args.signature or not args.address:
            print("--verify-message needs --signature and --address.",
                  file=sys.stderr)
            return 2
        valid = verify_message(args.address, args.verify_message,
                               args.signature)
        print(f"Address: {args.address.strip()}")
        print(f"Message: {args.verify_message}")
        print("Signature: VALID" if valid else "Signature: INVALID")
        return 0 if valid else 1
    standalone = {a.strip() for a in
                  (args.balance, args.receive, args.history, args.utxos,
                   args.coin_select) if a}
    if standalone and args.sign_message is not None:
        print("--sign-message cannot be combined with "
              "--balance/--receive/--history/--utxos/--coin-select.",
              file=sys.stderr)
        return 2
    if standalone:
        if len(standalone) > 1:
            print("Use one address for --balance/--receive/--history/--utxos/"
                  "--coin-select.",
                  file=sys.stderr)
            return 2
        if args.save_private_key or args.load_private_key or args.save_mnemonic:
            print("--balance/--receive/--history/--utxos/--coin-select are read-only "
                  "and cannot be "
                  "combined with saving/loading keys.", file=sys.stderr)
            return 2
        address = standalone.pop()
        print(f"Wallet Address: {address}")
        try:
            if args.balance:
                print_balance(address, testnet=True if args.testnet else None)
            if args.history or args.show_history:
                print_history(address,
                              testnet=True if args.testnet else None,
                              limit=args.history_limit)
            if args.utxos or args.show_utxos:
                print_utxos(address, testnet=True if args.testnet else None)
            if args.coin_select or args.show_coin_select:
                print_coin_selection(
                    address, amount_btc_to_sats(args.amount),
                    fee_rate=args.fee_rate,
                    testnet=True if args.testnet else None,
                    include_pending=args.include_pending)
            if args.fees:
                print_fees(testnet=args.testnet, vbytes=args.vbytes,
                           inputs=args.inputs, outputs=args.outputs)
            if args.receive or args.qr or args.qr_file:
                show_receive_qr(address, amount_btc=args.amount,
                                label=args.label, message=args.message,
                                qr_file=args.qr_file)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        return 0
    hd_mode = bool(args.new_mnemonic or args.restore_mnemonic or args.load_mnemonic)
    if args.sign_message is not None and not (hd_mode or args.load_private_key):
        print("--sign-message needs a key you control: use --load-mnemonic, "
              "--restore-mnemonic, --new-mnemonic, or --load-private-key.",
              file=sys.stderr)
        return 2
    if (args.fees and not hd_mode and not args.load_private_key
            and not args.save_private_key and not args.show_private_key
            and not args.qr and not args.qr_file
            and not args.check_balance and not args.show_history
            and not args.show_utxos and not args.show_coin_select):
        try:
            print_fees(testnet=args.testnet, vbytes=args.vbytes,
                       inputs=args.inputs, outputs=args.outputs)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        return 0
    if hd_mode and (args.save_private_key or args.load_private_key):
        print("HD mnemonic mode saves with --save-mnemonic, not --save-private-key.",
              file=sys.stderr)
        return 2
    if args.save_mnemonic and not (args.new_mnemonic or args.restore_mnemonic):
        print("--save-mnemonic needs --new-mnemonic or --restore-mnemonic.",
              file=sys.stderr)
        return 2

    try:
        if hd_mode:
            if args.new_mnemonic:
                mnemonic_phrase = generate_mnemonic(
                    strength=256 if args.words == 24 else 128
                )
                print("WARNING: write these words down offline, in order. "
                      "Anyone with them can spend these funds, and they "
                      "will be in your terminal history.", file=sys.stderr)
                print(f"Mnemonic: {mnemonic_phrase}")
            elif args.restore_mnemonic:
                mnemonic_phrase = validate_mnemonic(
                    getpass.getpass("Mnemonic (12 or 24 words): ")
                )
            else:
                mnemonic_phrase = load_mnemonic(
                    args.load_mnemonic, _prompt_password()
                )
            passphrase = (
                getpass.getpass("BIP 39 passphrase: ") if args.use_passphrase else ""
            )
            seed = mnemonic_to_seed(mnemonic_phrase, passphrase=passphrase)
            total_sats = 0
            for offset in range(args.count):
                index = args.index + offset
                path = hd_derivation_path(
                    index=index, testnet=args.testnet, legacy=args.legacy
                )
                private_key = derive_hd_private_key(seed, path)
                public_key = public_key_from_private_key(
                    private_key, compressed=True
                )
                address = (
                    public_key_to_address(public_key, testnet=args.testnet)
                    if args.legacy
                    else public_key_to_segwit_address(
                        public_key, testnet=args.testnet
                    )
                )
                print(f"[{index}] {path}  {address}")
                if args.qr or args.qr_file:
                    qr_file = args.qr_file
                    if qr_file and args.count > 1:
                        stem, dot, ext = qr_file.rpartition(".")
                        qr_file = f"{stem}-{index}.{ext}" if dot else f"{qr_file}-{index}"
                    show_receive_qr(address, amount_btc=args.amount,
                                    label=args.label, message=args.message,
                                    qr_file=qr_file)
                if args.check_balance:
                    try:
                        total_sats += print_balance(
                            address, testnet=args.testnet
                        )["total_sats"]
                    except ValueError as exc:
                        print(f"  Balance check failed: {exc}", file=sys.stderr)
                if args.show_history:
                    try:
                        print_history(address, testnet=args.testnet,
                                      limit=args.history_limit)
                    except ValueError as exc:
                        print(f"  History check failed: {exc}", file=sys.stderr)
                if args.show_utxos:
                    try:
                        print_utxos(address, testnet=args.testnet)
                    except ValueError as exc:
                        print(f"  UTXO check failed: {exc}", file=sys.stderr)
                if args.show_coin_select:
                    try:
                        print_coin_selection(
                            address, amount_btc_to_sats(args.amount),
                            fee_rate=args.fee_rate, testnet=args.testnet,
                            include_pending=args.include_pending)
                    except ValueError as exc:
                        print(f"  Coin selection failed: {exc}",
                              file=sys.stderr)
                if args.sign_message is not None:
                    signature = sign_message(
                        private_key, args.sign_message,
                        address_type="legacy" if args.legacy else "segwit")
                    print(f"[{index}] Signed message: {args.sign_message}")
                    print(f"[{index}] Signature: {signature}")
                if args.show_private_key:
                    print("WARNING: private key shown below will be in "
                          "terminal history.", file=sys.stderr)
                    print(f"[{index}] Private Key: {private_key.hex()}")
            if args.check_balance and args.count > 1:
                print(f"Total across {args.count} addresses: "
                      f"{format_sats(total_sats)}")
            if args.fees:
                try:
                    print_fees(testnet=args.testnet, vbytes=args.vbytes,
                               inputs=args.inputs, outputs=args.outputs)
                except ValueError as exc:
                    print(f"  Fee check failed: {exc}", file=sys.stderr)
            if args.save_mnemonic:
                save_mnemonic(
                    mnemonic_phrase, args.save_mnemonic,
                    _prompt_password(confirm=True),
                )
                print(f"Mnemonic saved ENCRYPTED to {args.save_mnemonic} "
                      "(0600 permissions).")
                print("If you lose that password, the file cannot be "
                      "decrypted -- your written words are the backup.")
            return 0

        if args.load_private_key:
            private_key = load_private_key(
                args.load_private_key, _prompt_password()
            )
        else:
            private_key = generate_private_key()
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.legacy:
        public_key = public_key_from_private_key(
            private_key, compressed=args.compressed
        )
        address = public_key_to_address(public_key, testnet=args.testnet)
    else:
        public_key = public_key_from_private_key(private_key, compressed=True)
        address = public_key_to_segwit_address(public_key, testnet=args.testnet)

    print(f"Public Key: {public_key.hex()}")
    print(f"Wallet Address: {address}")
    if args.check_balance:
        try:
            print_balance(address, testnet=args.testnet)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.show_history:
        try:
            print_history(address, testnet=args.testnet,
                          limit=args.history_limit)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.show_utxos:
        try:
            print_utxos(address, testnet=args.testnet)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.show_coin_select:
        try:
            print_coin_selection(
                address, amount_btc_to_sats(args.amount),
                fee_rate=args.fee_rate, testnet=args.testnet,
                include_pending=args.include_pending)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.sign_message is not None:
        if args.legacy:
            address_type = "legacy" if args.compressed else "legacy-uncompressed"
        else:
            address_type = "segwit"
        print(f"Signed message: {args.sign_message}")
        print(f"Signature: {sign_message(private_key, args.sign_message, address_type=address_type)}")
    if args.qr or args.qr_file:
        try:
            show_receive_qr(address, amount_btc=args.amount,
                            label=args.label, message=args.message,
                            qr_file=args.qr_file)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    if args.fees:
        try:
            print_fees(testnet=args.testnet, vbytes=args.vbytes,
                       inputs=args.inputs, outputs=args.outputs)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.save_private_key:
        try:
            save_private_key(
                private_key, args.save_private_key,
                _prompt_password(confirm=True),
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(f"Private key saved ENCRYPTED to {args.save_private_key} "
              "(0600 permissions).")
        print("Keep that file safe and never share it or commit it to git.")
        print("If you lose the password, the key cannot be recovered.")
    elif args.show_private_key:
        print("WARNING: you asked to show the private key. "
              "Anyone with access to this terminal history can spend these funds.",
              file=sys.stderr)
        print(f"Private Key: {private_key.hex()}")
    elif not args.load_private_key:
        print("Private key was NOT printed or saved, so this address is unusable "
              "unless you re-run with --save-private-key, --show-private-key, "
              "or --new-mnemonic.")
        print("Example: python bitcoin_wallet.py --new-mnemonic "
              "--save-mnemonic wallet.key --count 5")

    return 0
