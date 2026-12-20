"""Bitcoin signed messages: prove you control an address without
moving any funds.

Implements the classic "Bitcoin Signed Message" format used by
Bitcoin Core and Electrum, with BIP 137 header bytes so signatures
also verify for SegWit addresses:

    27-30  legacy P2PKH, uncompressed public key
    31-34  legacy P2PKH, compressed public key
    35-38  nested SegWit P2SH-P2WPKH (verify only)
    39-42  native SegWit P2WPKH (bc1q... / tb1q...)

The signed digest is double-SHA256 of the magic prefix
"\\x18Bitcoin Signed Message:\\n" + varint(len) + message.
The signature is 65 bytes (header, r, s), base64-encoded, and
the header carries a recovery id so a verifier can recover the
public key and check it matches the claimed address.
"""

import base64
import hashlib

import ecdsa

from .keys import (
    hash160,
    is_testnet_address,
    public_key_from_private_key,
    public_key_to_address,
    public_key_to_segwit_address,
)

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p1 == p2:
        slope = (3 * x1 * x1) * pow(2 * y1, -1, _P) % _P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (slope * slope - x1 - x2) % _P
    y3 = (slope * (x1 - x3) - y1) % _P
    return (x3, y3)


def _point_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def message_digest(message: str) -> bytes:
    """Double-SHA256 of the prefixed message, as wallets sign it."""
    data = message.encode("utf-8")
    prefixed = b"\x18Bitcoin Signed Message:\n" + _varint(len(data)) + data
    return hashlib.sha256(hashlib.sha256(prefixed).digest()).digest()


def _recover_public_key(digest: bytes, r: int, s: int, recid: int):
    """Recover the signer's public key point from an ECDSA signature."""
    x = r + (recid // 2) * _N
    if x >= _P:
        return None
    # y^2 = x^3 + 7 (mod p); p % 4 == 3, so sqrt is a power.
    y = pow((pow(x, 3, _P) + 7) % _P, (_P + 1) // 4, _P)
    if (y % 2) != (recid & 1):
        y = _P - y
    point_r = (x, y)
    e = int.from_bytes(digest, "big")
    r_inv = pow(r, -1, _N)
    # Q = r^-1 * (s*R - e*G)
    return _point_mul(r_inv, _point_add(
        _point_mul(s, point_r),
        _point_mul(_N - (e % _N), _G),
    ))


def _point_to_public_key(point, compressed: bool) -> bytes:
    x, y = point
    if compressed:
        return (b"\x03" if y % 2 else b"\x02") + x.to_bytes(32, "big")
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def sign_message(private_key: bytes, message: str,
                 address_type: str = "segwit") -> str:
    """Sign a message, returning the base64 signature.

    address_type is "segwit" (bc1q..., the default), "legacy"
    (compressed 1...), or "legacy-uncompressed".
    """
    headers = {"legacy-uncompressed": 27, "legacy": 31, "segwit": 39}
    if address_type not in headers:
        raise ValueError(f"unknown address type: {address_type!r}")
    digest = message_digest(message)
    signing_key = ecdsa.SigningKey.from_string(
        private_key, curve=ecdsa.SECP256k1)
    signature = signing_key.sign_digest_deterministic(
        digest, hashfunc=hashlib.sha256,
        sigencode=ecdsa.util.sigencode_string)
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    # Low-s normalisation (BIP 62); flipping s flips the recovery parity.
    flipped = False
    if s > _N // 2:
        s = _N - s
        flipped = True
    expected = public_key_from_private_key(private_key, compressed=True)
    for recid in range(4):
        point = _recover_public_key(digest, r, s, recid)
        if point and _point_to_public_key(point, compressed=True) == expected:
            header = headers[address_type] + recid
            raw = bytes([header]) + r.to_bytes(32, "big") + s.to_bytes(32, "big")
            return base64.b64encode(raw).decode()
    raise ValueError("could not recover a recovery id for the signature")


def _nested_segwit_address(public_key: bytes, testnet: bool) -> str:
    """P2SH-P2WPKH address (3... / 2...), for verifying BIP 137 sigs."""
    import base58

    redeem = b"\x00\x14" + hash160(public_key)
    payload = (b"\xc4" if testnet else b"\x05") + hash160(redeem)
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return base58.b58encode(payload + checksum).decode()


def verify_message(address: str, message: str, signature: str) -> bool:
    """Check a signed message against an address. True if it matches."""
    address = address.strip()
    try:
        raw = base64.b64decode(signature.strip(), validate=True)
    except (ValueError, TypeError):
        return False
    if len(raw) != 65:
        return False
    header = raw[0]
    if 27 <= header <= 30:
        kind, recid = "legacy-uncompressed", header - 27
    elif 31 <= header <= 34:
        kind, recid = "legacy", header - 31
    elif 35 <= header <= 38:
        kind, recid = "nested-segwit", header - 35
    elif 39 <= header <= 42:
        kind, recid = "segwit", header - 39
    else:
        return False
    r = int.from_bytes(raw[1:33], "big")
    s = int.from_bytes(raw[33:], "big")
    if not (1 <= r < _N and 1 <= s < _N):
        return False
    point = _recover_public_key(message_digest(message), r, s, recid)
    if point is None:
        return False
    testnet = is_testnet_address(address)
    if kind == "legacy-uncompressed":
        derived = public_key_to_address(
            _point_to_public_key(point, compressed=False), testnet=testnet)
    elif kind == "legacy":
        derived = public_key_to_address(
            _point_to_public_key(point, compressed=True), testnet=testnet)
    elif kind == "nested-segwit":
        derived = _nested_segwit_address(
            _point_to_public_key(point, compressed=True), testnet=testnet)
    else:
        derived = public_key_to_segwit_address(
            _point_to_public_key(point, compressed=True), testnet=testnet)
    return derived == address
