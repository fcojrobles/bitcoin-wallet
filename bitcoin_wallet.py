"""A simple Bitcoin wallet, written in Python.

Educational only. Do NOT use this for real funds.

By default this script does NOT print the private key. Use
--save-private-key to save it encrypted (password-protected, 0600
permissions) to a file, or --show-private-key if you explicitly want
it on screen (it will end up in your terminal history).
"""

import argparse
import base64
import base58
import ecdsa
import getpass
import hashlib
import json
import os
import stat
import sys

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


def public_key_to_address(public_key: bytes, testnet: bool = False) -> str:
    """Convert a public key to a legacy P2PKH address."""
    sha256_hash = hashlib.sha256(public_key).digest()
    ripemd160_hash = ripemd160(sha256_hash)
    network_byte = (b"\x6f" if testnet else b"\x00") + ripemd160_hash
    checksum = hashlib.sha256(hashlib.sha256(network_byte).digest()).digest()[:4]
    return base58.b58encode(network_byte + checksum).decode()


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


def encrypt_private_key(private_key: bytes, password: str) -> dict:
    """Encrypt a private key. Returns a JSON-serialisable dict.

    Uses a fresh random salt and Fernet (AES-128-CBC + HMAC-SHA256,
    authenticated). A wrong password or tampered file fails to decrypt.
    """
    if not password:
        raise ValueError("password must not be empty")
    salt = os.urandom(_SALT_SIZE)
    token = _derive_fernet_key(password, salt).encrypt(private_key.hex().encode())
    return {
        "format": "bitcoin-wallet-encrypted-v1",
        "kdf": "pbkdf2-sha256",
        "iterations": _PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode(),
        "token": token.decode(),
    }


def decrypt_private_key(data: dict, password: str) -> bytes:
    """Decrypt a dict produced by encrypt_private_key."""
    from cryptography.fernet import InvalidToken

    try:
        salt = base64.b64decode(data["salt"])
        token = data["token"].encode()
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError("not a valid encrypted wallet file") from exc
    try:
        plaintext = _derive_fernet_key(password, salt).decrypt(token)
    except InvalidToken as exc:
        raise ValueError("wrong password or corrupted wallet file") from exc
    try:
        return bytes.fromhex(plaintext.decode())
    except ValueError as exc:
        raise ValueError("corrupted wallet file") from exc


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
                        help="use a compressed public key")
    parser.add_argument("--testnet", action="store_true",
                        help="generate a testnet address (starts with m/n)")
    parser.add_argument("--show-private-key", action="store_true",
                        help="print the private key (it will be in terminal history)")
    parser.add_argument("--save-private-key", metavar="PATH",
                        help="save the private key ENCRYPTED to PATH (0600, password prompted)")
    parser.add_argument("--load-private-key", metavar="PATH",
                        help="load an encrypted private key from PATH (password prompted) "
                             "and show its address, instead of generating a new one")
    args = parser.parse_args(argv)

    if args.save_private_key and args.load_private_key:
        print("Choose either --save-private-key or --load-private-key, not both.",
              file=sys.stderr)
        return 2
    if args.load_private_key and args.show_private_key:
        # Allowed: decrypt, then show. Warn below as usual.
        pass

    try:
        if args.load_private_key:
            password = _prompt_password()
            private_key = load_private_key(args.load_private_key, password)
        else:
            private_key = generate_private_key()
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    public_key = public_key_from_private_key(private_key, compressed=args.compressed)
    address = public_key_to_address(public_key, testnet=args.testnet)

    print(f"Public Key: {public_key.hex()}")
    print(f"Wallet Address: {address}")

    if args.save_private_key:
        try:
            password = _prompt_password(confirm=True)
            save_private_key(private_key, args.save_private_key, password)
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
              "unless you re-run with --save-private-key or --show-private-key.")
        print("Example: python bitcoin_wallet.py --save-private-key wallet.key")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
