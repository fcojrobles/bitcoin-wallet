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
import base64
import base58
import ecdsa
import getpass
import hashlib
import hmac
import json
import math
import os
import re
import stat
import sys
import unicodedata
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import urllib.error
import urllib.parse
import urllib.request

# PBKDF2 settings (OWASP recommendation for PBKDF2-HMAC-SHA256).
_PBKDF2_ITERATIONS = 600_000
_SALT_SIZE = 16


def ripemd160(data: bytes) -> bytes:
    """RIPEMD-160 hash, with a fallback for OpenSSL 3 builds.

    hashlib's ripemd160 is unavailable on many modern systems.
    pycryptodome provides the same hash if installed.
    """
    try:
        return hashlib.new("ripemd160", data).digest()
    except (ValueError, TypeError):
        pass
    try:
        from Crypto.Hash import RIPEMD160

        return RIPEMD160.new(data).digest()
    except ImportError:
        raise RuntimeError(
            "RIPEMD-160 is not available in hashlib on this system. "
            "Install pycryptodome: pip install pycryptodome"
        ) from None


def generate_private_key() -> bytes:
    """Generate a random 32-byte private key."""
    return os.urandom(32)


def public_key_from_private_key(private_key: bytes, compressed: bool = False) -> bytes:
    """Derive the public key from a private key.

    Uncompressed (default, for compatibility with the original script):
    0x04 || X (32 bytes) || Y (32 bytes)
    Compressed: 0x02/0x03 || X (32 bytes)
    """
    sk = ecdsa.SigningKey.from_string(private_key, curve=ecdsa.SECP256k1)
    vk = sk.get_verifying_key()
    point = vk.pubkey.point
    x = point.x().to_bytes(32, "big")
    if compressed:
        prefix = b"\x03" if point.y() % 2 else b"\x02"
        return prefix + x
    y = point.y().to_bytes(32, "big")
    return b"\x04" + x + y


def hash160(data: bytes) -> bytes:
    """HASH160: RIPEMD-160(SHA-256(data))."""
    return ripemd160(hashlib.sha256(data).digest())


def public_key_to_address(public_key: bytes, testnet: bool = False) -> str:
    """Convert a public key to a legacy P2PKH address (starts with 1...)."""
    network_byte = (b"\x6f" if testnet else b"\x00") + hash160(public_key)
    checksum = hashlib.sha256(hashlib.sha256(network_byte).digest()).digest()[:4]
    return base58.b58encode(network_byte + checksum).decode()


# --- Bech32 (BIP 173), for SegWit v0 addresses ---
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values) -> int:
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= generator[i]
    return chk


def _bech32_hrp_expand(hrp: str):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data, frombits: int, tobits: int, pad: bool = True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def _bech32_encode(hrp: str, data) -> str:
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in data + checksum)


def public_key_to_segwit_address(public_key: bytes, testnet: bool = False) -> str:
    """Convert a compressed public key to a SegWit P2WPKH address.

    Mainnet addresses start with bc1q..., testnet with tb1q...
    SegWit requires a compressed public key (33 bytes, 0x02/0x03).
    """
    if len(public_key) != 33 or public_key[0] not in (2, 3):
        raise ValueError(
            "SegWit P2WPKH requires a compressed public key "
            "(33 bytes starting with 0x02 or 0x03)"
        )
    witness_program = hash160(public_key)  # 20 bytes
    # Witness version 0, then the program converted from 8-bit to 5-bit.
    data = [0] + _convertbits(witness_program, 8, 5)
    return _bech32_encode("tb" if testnet else "bc", data)


# --- BIP 39 mnemonic + BIP 32 / BIP 84 HD derivation ---
_SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_HARDENED = 0x80000000


def generate_mnemonic(strength: int = 128) -> str:
    """Generate a new BIP 39 mnemonic. 128 bits = 12 words, 256 = 24."""
    from mnemonic import Mnemonic

    return Mnemonic("english").generate(strength=strength)


def validate_mnemonic(mnemonic_phrase: str) -> str:
    """Normalise and validate a mnemonic, returning the cleaned phrase."""
    from mnemonic import Mnemonic

    phrase = " ".join(mnemonic_phrase.strip().lower().split())
    if not Mnemonic("english").check(phrase):
        raise ValueError("invalid mnemonic (check the words and their order)")
    return phrase


def mnemonic_to_seed(mnemonic_phrase: str, passphrase: str = "") -> bytes:
    """BIP 39 seed: PBKDF2-HMAC-SHA512, 2048 iterations, 64-byte output."""
    phrase = validate_mnemonic(mnemonic_phrase)
    password = unicodedata.normalize("NFKD", phrase).encode()
    salt = unicodedata.normalize("NFKD", "mnemonic" + passphrase).encode()
    return hashlib.pbkdf2_hmac("sha512", password, salt, 2048, dklen=64)


def _hd_master(seed: bytes):
    digest = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    private_key, chain_code = digest[:32], digest[32:]
    if not (1 <= int.from_bytes(private_key, "big") < _SECP256K1_ORDER):
        raise ValueError("invalid HD master key (try a different seed)")
    return private_key, chain_code


def _hd_child(private_key: bytes, chain_code: bytes, index: int):
    if index >= _HARDENED:
        data = b"\x00" + private_key + index.to_bytes(4, "big")
    else:
        data = (
            public_key_from_private_key(private_key, compressed=True)
            + index.to_bytes(4, "big")
        )
    digest = hmac.new(chain_code, data, hashlib.sha512).digest()
    tweak = int.from_bytes(digest[:32], "big")
    if tweak >= _SECP256K1_ORDER:
        raise ValueError("invalid HD child key (try the next index)")
    child = (tweak + int.from_bytes(private_key, "big")) % _SECP256K1_ORDER
    if child == 0:
        raise ValueError("invalid HD child key (try the next index)")
    return child.to_bytes(32, "big"), digest[32:]


def derive_hd_private_key(seed: bytes, path: str) -> bytes:
    """Derive a private key from a BIP 39 seed at a path like m/84'/0'/0'/0/0.

    A trailing ' or h means hardened derivation.
    """
    parts = path.strip().split("/")
    if not parts or parts[0] != "m":
        raise ValueError(f"derivation path must start with 'm': {path!r}")
    private_key, chain_code = _hd_master(seed)
    for part in parts[1:]:
        hardened = part.endswith(("'", "h", "H"))
        number = part[:-1] if hardened else part
        if not number.isdigit():
            raise ValueError(f"invalid derivation path component: {part!r}")
        index = int(number)
        if index >= _HARDENED:
            raise ValueError(f"derivation index too large: {part!r}")
        private_key, chain_code = _hd_child(
            private_key, chain_code, index + _HARDENED if hardened else index
        )
    return private_key


def hd_derivation_path(
    index: int = 0, testnet: bool = False, legacy: bool = False
) -> str:
    """Standard path: BIP 84 SegWit m/84'/coin'/0'/0/index (BIP 44 for legacy)."""
    if index < 0 or index >= _HARDENED:
        raise ValueError("address index must be between 0 and 2147483647")
    purpose = 44 if legacy else 84
    coin_type = 1 if testnet else 0
    return f"m/{purpose}'/{coin_type}'/0'/0/{index}"


def mnemonic_to_address(
    mnemonic_phrase: str,
    index: int = 0,
    testnet: bool = False,
    legacy: bool = False,
    passphrase: str = "",
) -> str:
    """Derive one address from a mnemonic at the standard HD path."""
    seed = mnemonic_to_seed(mnemonic_phrase, passphrase=passphrase)
    path = hd_derivation_path(index=index, testnet=testnet, legacy=legacy)
    private_key = derive_hd_private_key(seed, path)
    public_key = public_key_from_private_key(private_key, compressed=True)
    if legacy:
        return public_key_to_address(public_key, testnet=testnet)
    return public_key_to_segwit_address(public_key, testnet=testnet)


# --- Balance check via mempool.space (read-only, no keys sent) ---
_ADDRESS_RE = re.compile(r"^[a-zA-Z0-9]{26,62}$")


def is_testnet_address(address: str) -> bool:
    return address.startswith(("tb1", "m", "n", "2"))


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


# --- Fee estimator via mempool.space ---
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


# --- Receive QR codes (BIP 21 payment URIs) ---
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


def _derive_fernet_key(password: str, salt: bytes):
    """Derive a Fernet key from a password with PBKDF2-HMAC-SHA256."""
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=_PBKDF2_ITERATIONS,
    )
    return Fernet(base64.urlsafe_b64encode(kdf.derive(password.encode())))


def _encrypt_text(plaintext: str, password: str, format_name: str) -> dict:
    if not password:
        raise ValueError("password must not be empty")
    salt = os.urandom(_SALT_SIZE)
    token = _derive_fernet_key(password, salt).encrypt(plaintext.encode())
    return {
        "format": format_name,
        "kdf": "pbkdf2-sha256",
        "iterations": _PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode(),
        "token": token.decode(),
    }


def _decrypt_text(data: dict, password: str) -> str:
    from cryptography.fernet import InvalidToken

    try:
        salt = base64.b64decode(data["salt"])
        token = data["token"].encode()
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError("not a valid encrypted wallet file") from exc
    try:
        return _derive_fernet_key(password, salt).decrypt(token).decode()
    except InvalidToken as exc:
        raise ValueError("wrong password or corrupted wallet file") from exc


def encrypt_private_key(private_key: bytes, password: str) -> dict:
    """Encrypt a private key. Returns a JSON-serialisable dict.

    Uses a fresh random salt and Fernet (AES-128-CBC + HMAC-SHA256,
    authenticated). A wrong password or tampered file fails to decrypt.
    """
    return _encrypt_text(
        private_key.hex(), password, "bitcoin-wallet-encrypted-v1"
    )


def decrypt_private_key(data: dict, password: str) -> bytes:
    """Decrypt a dict produced by encrypt_private_key."""
    try:
        return bytes.fromhex(_decrypt_text(data, password))
    except ValueError as exc:
        # Re-raise wrong-password/corrupt errors unchanged; only a
        # non-hex plaintext gets the generic message.
        if "wrong password" in str(exc) or "not a valid" in str(exc):
            raise
        raise ValueError("corrupted wallet file") from exc


def encrypt_mnemonic(mnemonic_phrase: str, password: str) -> dict:
    """Encrypt a validated mnemonic phrase for saving to a file."""
    return _encrypt_text(
        validate_mnemonic(mnemonic_phrase),
        password,
        "bitcoin-wallet-encrypted-mnemonic-v1",
    )


def decrypt_mnemonic(data: dict, password: str) -> str:
    """Decrypt a dict produced by encrypt_mnemonic."""
    return validate_mnemonic(_decrypt_text(data, password))


def _write_0600(path: str, content: bytes) -> None:
    """Write content to a file readable only by its owner."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content)
    finally:
        os.close(fd)
    # Enforce 0600 even if the file already existed with looser perms.
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def save_private_key(private_key: bytes, path: str, password: str) -> None:
    """Save a private key encrypted with password to path (0600)."""
    payload = encrypt_private_key(private_key, password)
    _write_0600(path, json.dumps(payload, indent=2).encode())


def load_private_key(path: str, password: str) -> bytes:
    """Load and decrypt a private key saved by save_private_key."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return decrypt_private_key(data, password)


def save_mnemonic(mnemonic_phrase: str, path: str, password: str) -> None:
    """Save a mnemonic encrypted with password to path (0600)."""
    payload = encrypt_mnemonic(mnemonic_phrase, password)
    _write_0600(path, json.dumps(payload, indent=2).encode())


def load_mnemonic(path: str, password: str) -> str:
    """Load and decrypt a mnemonic saved by save_mnemonic."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return decrypt_mnemonic(data, password)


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
                        help="requested amount in BTC for the QR code, e.g. 0.001")
    parser.add_argument("--label", metavar="TEXT",
                        help="label for the QR payment request")
    parser.add_argument("--message", metavar="TEXT",
                        help="message for the QR payment request")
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
    standalone = {a.strip() for a in (args.balance, args.receive, args.history) if a}
    if standalone:
        if len(standalone) > 1:
            print("Use one address for --balance/--receive/--history.",
                  file=sys.stderr)
            return 2
        if args.save_private_key or args.load_private_key or args.save_mnemonic:
            print("--balance/--receive/--history are read-only and cannot be "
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
    if (args.fees and not hd_mode and not args.load_private_key
            and not args.save_private_key and not args.show_private_key
            and not args.qr and not args.qr_file
            and not args.check_balance and not args.show_history):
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


if __name__ == "__main__":
    raise SystemExit(main())
