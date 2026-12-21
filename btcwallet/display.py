"""Terminal formatting for balances, history, UTXOs, fees,
and coin selection previews."""

from datetime import datetime, timezone

from .coinselect import select_coins
from .mempool import (
    estimate_fee_sats,
    estimate_tx_vbytes,
    fetch_address_balance,
    fetch_address_history,
    fetch_address_utxos,
    fetch_recommended_fees,
)


def format_sats(sats: int) -> str:
    sign = "-" if sats < 0 else ""
    sats = abs(sats)
    return f"{sign}{sats / 100_000_000:.8f} BTC ({sign}{sats:,} sats)"


def print_balance(address: str, testnet=None) -> dict:
    balance = fetch_address_balance(address, testnet=testnet)
    print(f"  Confirmed: {format_sats(balance['confirmed_sats'])}")
    if balance["pending_sats"]:
        print(f"  Pending:   {format_sats(balance['pending_sats'])}")
        print(f"  Total:     {format_sats(balance['total_sats'])}")
    print(f"  Transactions: {balance['tx_count']}")
    return balance


def format_signed_sats(sats: int) -> str:
    sign = "+" if sats > 0 else ""
    return f"{sign}{format_sats(sats)}"


def print_history(address: str, testnet=None, limit: int = 10) -> list:
    rows = fetch_address_history(address, testnet=testnet, limit=limit)
    if not rows:
        print("  No transactions yet.")
        return rows
    print(f"  Recent transactions (showing {len(rows)}):")
    for row in rows:
        if row["confirmed"] and row["block_time"]:
            when = datetime.fromtimestamp(
                row["block_time"], tz=timezone.utc
            ).strftime("%Y-%m-%d %H:%M UTC")
        else:
            when = "pending"
        net = row["net_sats"]
        if net > 0:
            direction = "received"
        elif net < 0:
            direction = "sent"
        else:
            direction = "self-transfer"
        txid = row["txid"]
        short = f"{txid[:8]}...{txid[-6:]}" if len(txid) > 16 else txid
        line = (f"  {when}  {format_signed_sats(net)}  "
                f"{direction}  {short}")
        if row["spent_sats"] and row["fee_sats"]:
            line += f"  (tx fee {row['fee_sats']:,} sats)"
        print(line)
    return rows


def _format_rate(rate: float) -> str:
    return f"{rate:g}"


def print_fees(testnet: bool = False, vbytes=None,
               inputs: int = 1, outputs: int = 2) -> dict:
    fees = fetch_recommended_fees(testnet=testnet)
    if vbytes is None:
        vbytes = estimate_tx_vbytes(inputs=inputs, outputs=outputs)
        size_note = f"a typical {vbytes} vB send ({inputs} input(s), {outputs} output(s))"
    else:
        size_note = f"a {vbytes} vB transaction"
    network = "testnet" if testnet else "mainnet"
    print(f"Recommended fees (mempool.space, {network}), "
          f"estimated cost for {size_note}:")
    for label, key in (("Fastest (~10 min)", "fastest"),
                       ("Half hour", "half_hour"),
                       ("Hour", "hour"),
                       ("Economy", "economy"),
                       ("Minimum (relay)", "minimum")):
        rate = fees[key]
        print(f"  {label}: {_format_rate(rate)} sat/vB "
              f"-- est. {estimate_fee_sats(rate, vbytes):,} sats")
    print("  Fees change with mempool demand; this is an estimate, "
          "not a quote.")
    return fees


def print_utxos(address: str, testnet=None, limit: int = 50) -> list:
    """Print an address's unspent outputs, largest first."""
    rows = fetch_address_utxos(address, testnet=testnet)
    if not rows:
        print("  No UTXOs (nothing unspent at this address).")
        return rows
    rows.sort(key=lambda row: row["value_sats"], reverse=True)
    total = sum(row["value_sats"] for row in rows)
    confirmed = sum(row["value_sats"] for row in rows if row["confirmed"])
    print(f"  UTXOs: {len(rows)} totalling {format_sats(total)}")
    if confirmed != total:
        print(f"  Confirmed: {format_sats(confirmed)}")
    for row in rows[:limit]:
        if row["confirmed"] and row["block_time"]:
            when = datetime.fromtimestamp(
                row["block_time"], tz=timezone.utc
            ).strftime("%Y-%m-%d")
            if row["block_height"]:
                when += f" (block {row['block_height']:,})"
        else:
            when = "pending"
        txid = row["txid"]
        short = f"{txid[:8]}...{txid[-6:]}" if len(txid) > 16 else txid
        line = (f"  {format_sats(row['value_sats'])}  "
                f"{short}:{row['vout']}  {when}")
        if row["value_sats"] < 1000:
            line += "  (small: spending it costs ~68 vB of fee)"
        print(line)
    if len(rows) > limit:
        print(f"  ... and {len(rows) - limit} smaller UTXO(s) not shown")
    return rows


def print_coin_selection(address: str, amount_sats: int, fee_rate=None,
                         testnet=None, include_pending: bool = False) -> dict:
    """Preview which UTXOs a send of amount_sats would spend.

    Planning only: nothing is signed or broadcast. Without an
    explicit fee_rate, the current half-hour recommended rate is used.
    """
    if fee_rate is None:
        fees = fetch_recommended_fees(testnet=bool(testnet))
        fee_rate = fees["half_hour"]
        rate_note = "half-hour recommended"
    else:
        rate_note = "given"
    utxos = fetch_address_utxos(address, testnet=testnet)
    result = select_coins(utxos, amount_sats, fee_rate,
                          include_pending=include_pending)
    print(f"  Coin selection preview for sending "
          f"{format_sats(amount_sats)} at {fee_rate:g} sat/vB ({rate_note}):")
    for utxo in result["selected"]:
        txid = utxo["txid"]
        short = f"{txid[:8]}...{txid[-6:]}" if len(txid) > 16 else txid
        state = "confirmed" if utxo["confirmed"] else "pending"
        print(f"    spend {format_sats(utxo['value_sats'])}  "
              f"{short}:{utxo['vout']}  {state}")
    print(f"  Total in: {format_sats(result['total_in_sats'])} "
          f"({len(result['selected'])} input(s), {result['vbytes']} vB)")
    print(f"  Fee: {format_sats(result['fee_sats'])}")
    if result["change_sats"]:
        print(f"  Change back: {format_sats(result['change_sats'])}")
    else:
        print("  Change back: none")
    for warning in result["warnings"]:
        print(f"  Note: {warning}")
    return result
