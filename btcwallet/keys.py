"""Keys and addresses: private keys, public keys, legacy P2PKH
and SegWit P2WPKH (bech32, BIP 173) addresses."""

import base58
import ecdsa
import hashlib
import os
import re

_ADDRESS_RE = re.compile(r"^[a-zA-Z0-9]{26,62}$")
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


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


def is_testnet_address(address: str) -> bool:
    return address.startswith(("tb1", "m", "n", "2"))
