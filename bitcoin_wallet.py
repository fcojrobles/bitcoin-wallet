"""A simple Bitcoin wallet, written in Python.

Educational only. Do NOT use this for real funds.

By default this script does NOT print the private key. Use
--save-private-key to save it to a file with 0600 permissions, or
--show-private-key if you explicitly want it on screen (it will end
up in your terminal history).
"""

import argparse
import base58
import ecdsa
import hashlib
import os
import stat
import sys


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


def public_key_to_address(public_key: bytes, testnet: bool = False) -> str:
    """Convert a public key to a legacy P2PKH address."""
    sha256_hash = hashlib.sha256(public_key).digest()
    ripemd160_hash = ripemd160(sha256_hash)
    network_byte = (b"\x6f" if testnet else b"\x00") + ripemd160_hash
    checksum = hashlib.sha256(hashlib.sha256(network_byte).digest()).digest()[:4]
    return base58.b58encode(network_byte + checksum).decode()


def save_private_key(private_key: bytes, path: str) -> None:
    """Save a private key hex to a file readable only by its owner."""
    # Write with 0600 from the start, so the key is never world-readable.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, private_key.hex().encode())
    finally:
        os.close(fd)
    # Enforce 0600 even if the file already existed with looser perms.
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compressed", action="store_true",
                        help="use a compressed public key")
    parser.add_argument("--testnet", action="store_true",
                        help="generate a testnet address (starts with m/n)")
    parser.add_argument("--show-private-key", action="store_true",
                        help="print the private key (it will be in terminal history)")
    parser.add_argument("--save-private-key", metavar="PATH",
                        help="save the private key hex to PATH with 0600 permissions")
    args = parser.parse_args(argv)

    if args.show_private_key and args.save_private_key:
        print("Choose either --show-private-key or --save-private-key, not both.",
              file=sys.stderr)
        return 2

    private_key = generate_private_key()
    public_key = public_key_from_private_key(private_key, compressed=args.compressed)
    address = public_key_to_address(public_key, testnet=args.testnet)

    print(f"Public Key: {public_key.hex()}")
    print(f"Wallet Address: {address}")

    if args.save_private_key:
        save_private_key(private_key, args.save_private_key)
        print(f"Private key saved to {args.save_private_key} (0600 permissions).")
        print("Keep that file safe and never share it or commit it to git.")
    elif args.show_private_key:
        print("WARNING: you asked to show the private key. "
              "Anyone with access to this terminal history can spend these funds.",
              file=sys.stderr)
        print(f"Private Key: {private_key.hex()}")
    else:
        print("Private key was NOT printed or saved, so this address is unusable "
              "unless you re-run with --save-private-key or --show-private-key.")
        print("Example: python bitcoin_wallet.py --save-private-key wallet.key")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
