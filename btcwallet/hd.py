"""HD wallet: BIP 39 mnemonics and BIP 32 derivation
(BIP 84 SegWit / BIP 44 legacy paths)."""

import hashlib
import hmac
import unicodedata

from .keys import (
    public_key_from_private_key,
    public_key_to_address,
    public_key_to_segwit_address,
)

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
