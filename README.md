# bitcoin-wallet

A simple Bitcoin wallet, written in Python.

> **Educational only. Do not use this for real funds.**

## Setup

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Generate an address, without printing the private key
python bitcoin_wallet.py

# Save the private key ENCRYPTED to a file (0600 permissions).
# You will be prompted for a password (twice, to confirm).
# The file holds a salt + Fernet token, not the key in plaintext.
# Lose the password and the key is unrecoverable.
python bitcoin_wallet.py --save-private-key wallet.key

# Load an encrypted key and show its address again
python bitcoin_wallet.py --load-private-key wallet.key

# Use a compressed public key, or a testnet address
python bitcoin_wallet.py --compressed
python bitcoin_wallet.py --testnet

# Only if you explicitly want the key on screen
# (it will end up in your terminal history)
python bitcoin_wallet.py --show-private-key
```

By default the private key is neither printed nor saved, so the
generated address is unusable unless you re-run with
`--save-private-key` or `--show-private-key`.

Encryption: PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte
salt) derives a key from your password, which encrypts the key with
Fernet (AES-128-CBC + HMAC-SHA256, authenticated). A wrong password
or tampered file fails to decrypt.

## Tests

```bash
python -m unittest discover -s tests -v
```

The tests check address generation against the known vector for
private key `1`: uncompressed `1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm`,
compressed `1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH`, plus
encrypt/decrypt round-trips, wrong-password rejection, and tamper
detection.
