"""Terminal formatting for balances, history, and fees."""

from datetime import datetime, timezone

from .mempool import (
    estimate_fee_sats,
    estimate_tx_vbytes,
    fetch_address_balance,
    fetch_address_history,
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
