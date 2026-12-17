"""Read-only chain data from mempool.space: balances,
transaction history, UTXOs, and recommended fees.

Only an address is ever sent -- never a private key or mnemonic.
Note the privacy trade-off: mempool.space (and your network) can
see which addresses you ask about, and asking about several HD
addresses together links them.
"""

import json
import math
import urllib.error
import urllib.parse
import urllib.request

from .keys import _ADDRESS_RE, is_testnet_address


def parse_address_balance(data: dict) -> dict:
    """Turn a mempool.space /address response into balance figures (sats)."""
    try:
        chain = data["chain_stats"]
        mempool = data["mempool_stats"]
        confirmed = int(chain["funded_txo_sum"]) - int(chain["spent_txo_sum"])
        pending = int(mempool["funded_txo_sum"]) - int(mempool["spent_txo_sum"])
        return {
            "address": data.get("address", ""),
            "confirmed_sats": confirmed,
            "pending_sats": pending,
            "total_sats": confirmed + pending,
            "tx_count": int(chain["tx_count"]) + int(mempool["tx_count"]),
        }
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("unexpected response from balance API") from exc


def _get_json(url: str, timeout: int = 10, what: str = "balance"):
    request = urllib.request.Request(
        url, headers={"User-Agent": "bitcoin-wallet (educational)"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code == 400:
            raise ValueError(f"{what} API rejected that address (invalid?)") from exc
        if exc.code == 429:
            raise ValueError(f"{what} API rate limit hit, try again shortly") from exc
        raise ValueError(f"{what} API error: HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise ValueError(f"could not reach {what} API: {exc}") from exc


def _mempool_get_json(address: str, suffix: str, testnet=None,
                      timeout: int = 10, what: str = "balance"):
    address = address.strip()
    if not _ADDRESS_RE.match(address):
        raise ValueError(f"that does not look like a Bitcoin address: {address!r}")
    if testnet is None:
        testnet = is_testnet_address(address)
    base = "https://mempool.space/testnet/api" if testnet else "https://mempool.space/api"
    url = f"{base}/address/{urllib.parse.quote(address, safe='')}{suffix}"
    return _get_json(url, timeout=timeout, what=what)


def fetch_address_balance(address: str, testnet=None, timeout: int = 10) -> dict:
    """Fetch an address balance from mempool.space.

    Only the address is sent -- never a private key or mnemonic.
    Note the privacy trade-off: mempool.space (and your network)
    can see which address you asked about.
    """
    data = _mempool_get_json(address, "", testnet=testnet,
                             timeout=timeout, what="balance")
    return parse_address_balance(data)


def parse_address_txs(address: str, data, limit: int = 10) -> list:
    """Turn a mempool.space /address/<addr>/txs response into history rows.

    Each row's net_sats is what the address gained (received minus
    spent) in that transaction, so a spend with change back to the
    same address shows the true amount that left.
    """
    if not isinstance(data, list):
        raise ValueError("unexpected response from history API")
    rows = []
    for tx in data[:limit]:
        try:
            received = sum(
                int(out["value"]) for out in tx.get("vout", [])
                if out.get("scriptpubkey_address") == address
            )
            spent = 0
            for txin in tx.get("vin", []):
                prevout = txin.get("prevout") or {}
                if prevout.get("scriptpubkey_address") == address:
                    spent += int(prevout["value"])
            status = tx.get("status") or {}
            rows.append({
                "txid": tx["txid"],
                "confirmed": bool(status.get("confirmed")),
                "block_height": status.get("block_height"),
                "block_time": status.get("block_time"),
                "received_sats": received,
                "spent_sats": spent,
                "net_sats": received - spent,
                "fee_sats": int(tx.get("fee") or 0),
            })
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("unexpected response from history API") from exc
    return rows


def fetch_address_history(address: str, testnet=None, limit: int = 10,
                          timeout: int = 30) -> list:
    """Fetch recent transactions for an address from mempool.space.

    Same privacy trade-off as the balance check: only the address
    is sent, but mempool.space can see which address you asked about.
    """
    address = address.strip()
    data = _mempool_get_json(address, "/txs", testnet=testnet,
                             timeout=timeout, what="history")
    return parse_address_txs(address, data, limit=limit)


def parse_recommended_fees(data: dict) -> dict:
    """Turn a mempool.space /v1/fees/recommended response into rates."""
    try:
        return {
            "fastest": float(data["fastestFee"]),
            "half_hour": float(data["halfHourFee"]),
            "hour": float(data["hourFee"]),
            "economy": float(data["economyFee"]),
            "minimum": float(data["minimumFee"]),
        }
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("unexpected response from fee API") from exc


def fetch_recommended_fees(testnet: bool = False, timeout: int = 10) -> dict:
    """Fetch recommended fee rates (sat/vB) from mempool.space."""
    base = "https://mempool.space/testnet/api" if testnet else "https://mempool.space/api"
    data = _get_json(f"{base}/v1/fees/recommended", timeout=timeout, what="fee")
    return parse_recommended_fees(data)


def estimate_tx_vbytes(inputs: int = 1, outputs: int = 2) -> int:
    """Estimated size of a SegWit P2WPKH transaction, in vbytes.

    About 10.5 vB overhead + 68 vB per input + 31 vB per output,
    so a typical 1-input, 2-output send (payment + change) is 141 vB.
    """
    if inputs < 1 or outputs < 1:
        raise ValueError("a transaction needs at least 1 input and 1 output")
    return math.ceil(10.5 + 68 * inputs + 31 * outputs)


def estimate_fee_sats(rate_sat_vb: float, vbytes: int) -> int:
    """Fee in sats for a transaction of vbytes at rate_sat_vb."""
    if rate_sat_vb < 0 or vbytes < 1:
        raise ValueError("fee rate and size must be positive")
    return math.ceil(rate_sat_vb * vbytes - 1e-9)


def parse_address_utxos(data) -> list:
    """Turn a mempool.space /address/<addr>/utxo response into rows.

    Each row is one unspent output ("coin"): the transaction that
    created it, its output index, its value in sats, and whether
    the funding transaction is confirmed.
    """
    if not isinstance(data, list):
        raise ValueError("unexpected response from UTXO API")
    rows = []
    for utxo in data:
        try:
            status = utxo.get("status") or {}
            rows.append({
                "txid": utxo["txid"],
                "vout": int(utxo["vout"]),
                "value_sats": int(utxo["value"]),
                "confirmed": bool(status.get("confirmed")),
                "block_height": status.get("block_height"),
                "block_time": status.get("block_time"),
            })
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("unexpected response from UTXO API") from exc
    return rows


def fetch_address_utxos(address: str, testnet=None, timeout: int = 30) -> list:
    """Fetch the unspent outputs (UTXOs) of an address.

    Same privacy trade-off as the balance check: only the address
    is sent, but mempool.space can see which address you asked about.
    """
    data = _mempool_get_json(address.strip(), "/utxo", testnet=testnet,
                             timeout=timeout, what="UTXO")
    return parse_address_utxos(data)
