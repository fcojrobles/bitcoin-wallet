"""Encrypted storage for private keys and mnemonics.

PBKDF2-HMAC-SHA256 (600,000 iterations) + Fernet, saved as JSON
with 0600 permissions. Losing the password makes a file
unrecoverable -- the written mnemonic is the real backup.
"""

import base64
import json
import os
import stat

from .hd import validate_mnemonic

# PBKDF2 settings (OWASP recommendation for PBKDF2-HMAC-SHA256).
_PBKDF2_ITERATIONS = 600_000
_SALT_SIZE = 16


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
