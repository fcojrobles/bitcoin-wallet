"""Coin selection preview: which UTXOs would a send spend?

Planning only -- nothing is signed or broadcast. Given an amount
and a fee rate, pick inputs the way a simple wallet would:

1. If one UTXO covers amount + fee on its own, use the smallest
   such UTXO (fewest inputs, least change locked up).
2. Otherwise accumulate largest-first by effective value
   (value minus the fee to spend that input, ~68 vB at the rate).

Change below the dust threshold (294 sats for P2WPKH) is not
worth creating, so it is folded into the fee and flagged.
Pending (unconfirmed) UTXOs are excluded unless asked for, and
UTXOs worth less than their spending fee are skipped.
"""

from decimal import Decimal, InvalidOperation

from .mempool import estimate_fee_sats, estimate_tx_vbytes

DUST_SATS = 294
INPUT_VBYTES = 68


def amount_btc_to_sats(amount_btc) -> int:
    """Parse a BTC amount like "0.001" into satoshis, validating it."""
    try:
        amount = Decimal(str(amount_btc))
    except InvalidOperation as exc:
        raise ValueError(f"invalid amount: {amount_btc!r}") from exc
    if amount <= 0:
        raise ValueError("amount must be greater than 0")
    if amount > 21_000_000:
        raise ValueError("amount cannot exceed 21,000,000 BTC")
    if -amount.as_tuple().exponent > 8:
        raise ValueError("amount can have at most 8 decimal places (1 satoshi)")
    return int(amount * 100_000_000)


def _finalise(selected, amount_sats, fee_rate, warnings):
    total = sum(u["value_sats"] for u in selected)
    vbytes_change = estimate_tx_vbytes(inputs=len(selected), outputs=2)
    fee_change = estimate_fee_sats(fee_rate, vbytes_change)
    change = total - amount_sats - fee_change
    if change >= DUST_SATS:
        return {
            "selected": selected, "total_in_sats": total,
            "amount_sats": amount_sats, "fee_sats": fee_change,
            "change_sats": change, "vbytes": vbytes_change,
            "fee_rate": fee_rate, "warnings": warnings,
        }
    # No worthwhile change output: the remainder goes to miners.
    vbytes = estimate_tx_vbytes(inputs=len(selected), outputs=1)
    fee = total - amount_sats
    if change > 0:
        warnings.append(
            f"change of {change:,} sats is below the {DUST_SATS}-sat dust "
            "threshold, so it would be folded into the fee")
    elif change < 0:
        warnings.append(
            "no change output: the remainder covers the fee exactly-ish, "
            f"paying {fee:,} sats instead of the "
            f"{estimate_fee_sats(fee_rate, vbytes):,} sats a 1-output "
            "transaction needs")
    return {
        "selected": selected, "total_in_sats": total,
        "amount_sats": amount_sats, "fee_sats": fee,
        "change_sats": 0, "vbytes": vbytes,
        "fee_rate": fee_rate, "warnings": warnings,
    }


def select_coins(utxos, amount_sats: int, fee_rate: float,
                 include_pending: bool = False) -> dict:
    """Preview input selection for sending amount_sats at fee_rate sat/vB.

    utxos are rows from mempool.parse_address_utxos. Raises
    ValueError with the shortfall when the balance cannot cover
    amount + fee.
    """
    if amount_sats <= 0:
        raise ValueError("amount must be greater than 0")
    if fee_rate <= 0:
        raise ValueError("fee rate must be greater than 0")
    warnings = []
    spend_fee = estimate_fee_sats(fee_rate, INPUT_VBYTES)
    candidates = []
    pending_total = 0
    for utxo in utxos:
        if not utxo["confirmed"] and not include_pending:
            pending_total += utxo["value_sats"]
            continue
        if utxo["value_sats"] - spend_fee <= 0:
            warnings.append(
                f"skipped a {utxo['value_sats']:,}-sat UTXO: spending it "
                f"costs about {spend_fee:,} sats at this fee rate")
            continue
        candidates.append(utxo)
    if pending_total:
        warnings.append(
            f"excluded {pending_total:,} sats in pending UTXOs "
            "(use --include-pending to count them)")

    def covers(selected):
        total = sum(u["value_sats"] for u in selected)
        fee = estimate_fee_sats(
            fee_rate, estimate_tx_vbytes(inputs=len(selected), outputs=1))
        return total >= amount_sats + fee

    # 1. Smallest single UTXO that covers it alone.
    singles = sorted((u for u in candidates if covers([u])),
                     key=lambda u: u["value_sats"])
    if singles:
        selected = [singles[0]]
    else:
        # 2. Largest-first by effective value.
        ordered = sorted(candidates,
                         key=lambda u: u["value_sats"] - spend_fee,
                         reverse=True)
        selected = []
        for utxo in ordered:
            selected.append(utxo)
            if covers(selected):
                break
        else:
            available = sum(u["value_sats"] for u in candidates)
            fee = estimate_fee_sats(
                fee_rate,
                estimate_tx_vbytes(inputs=max(len(candidates), 1), outputs=1))
            raise ValueError(
                f"insufficient funds: need {amount_sats + fee:,} sats "
                f"(amount + est. fee), have {available:,} sats in "
                f"{'confirmed ' if not include_pending else ''}UTXOs")
    if any(not u["confirmed"] for u in selected):
        warnings.append("selection includes pending (unconfirmed) UTXOs; "
                        "a real send could be delayed or invalidated")
    return _finalise(selected, amount_sats, fee_rate, warnings)
