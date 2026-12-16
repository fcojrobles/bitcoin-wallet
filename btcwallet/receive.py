"""Receive QR codes encoding BIP 21 payment URIs."""

import urllib.parse
from decimal import Decimal, InvalidOperation

from .keys import _ADDRESS_RE


def bip21_uri(address: str, amount_btc=None, label=None, message=None) -> str:
    """Build a BIP 21 bitcoin: payment URI for an address."""
    address = address.strip()
    if not _ADDRESS_RE.match(address):
        raise ValueError(f"that does not look like a Bitcoin address: {address!r}")
    params = []
    if amount_btc is not None:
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
        params.append(("amount", format(amount.normalize(), "f")))
    if label:
        params.append(("label", label))
    if message:
        params.append(("message", message))
    uri = f"bitcoin:{address}"
    if params:
        uri += "?" + urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
    return uri


def show_receive_qr(address: str, amount_btc=None, label=None, message=None,
                    qr_file=None) -> str:
    """Print a terminal QR code for receiving, optionally save an image.

    Returns the BIP 21 URI encoded in the QR code.
    """
    import segno

    uri = bip21_uri(address, amount_btc=amount_btc, label=label, message=message)
    print(f"Payment URI: {uri}")
    segno.make(uri, error="m").terminal(compact=True)
    if qr_file:
        lower = qr_file.lower()
        if not lower.endswith((".png", ".svg")):
            raise ValueError("QR file must end in .png or .svg")
        segno.make(uri, error="m").save(qr_file, scale=8, border=2)
        print(f"QR code saved to {qr_file}")
    return uri
