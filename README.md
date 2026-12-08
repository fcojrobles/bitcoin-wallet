# bitcoin-wallet

A simple Bitcoin wallet, written in Python.

> **Educational only. Do not use this for real funds.**

## Setup

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Generate a modern SegWit address (bc1q...), without printing
# the private key. This is the default.
python bitcoin_wallet.py

# Old-style legacy address (1...), if you really want one
python bitcoin_wallet.py --legacy

# Testnet SegWit address (tb1q...)
python bitcoin_wallet.py --testnet

# Save the private key ENCRYPTED to a file (0600 permissions).
# You will be prompted for a password (twice, to confirm).
# The file holds a salt + Fernet token, not the key in plaintext.
# Lose the password and the key is unrecoverable.
python bitcoin_wallet.py --save-private-key wallet.key

# Load an encrypted key and show its address again
python bitcoin_wallet.py --load-private-key wallet.key

# Only if you explicitly want the key on screen
# (it will end up in your terminal history)
python bitcoin_wallet.py --show-private-key
```

By default the private key is neither printed nor saved, so the
generated address is unusable unless you re-run with
`--save-private-key` or `--show-private-key`.

SegWit: P2WPKH addresses are bech32 (BIP 173) encoding of witness
version 0 plus HASH160 of the compressed public key. Mainnet starts
with `bc1q...`, testnet with `tb1q...`. SegWit transactions are
cheaper than legacy ones, which is why it's now the default here.
Legacy P2PKH (`1...`) is still available with `--legacy`.

Encryption: PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte
salt) derives a key from your password, which encrypts the key with
Fernet (AES-128-CBC + HMAC-SHA256, authenticated). A wrong password
or tampered file fails to decrypt.

## Tests

```bash
python -m unittest discover -s tests -v
```

The tests check address generation against known vectors for
private key `1`: legacy uncompressed
`1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm`, legacy compressed
`1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH`, SegWit
`bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4` (testnet
`tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx`), plus
encrypt/decrypt round-trips, wrong-password rejection, and tamper
detection.
