# bitcoin-wallet

A simple Bitcoin wallet, written in Python.

> **Educational only. Do not use this for real funds.**

## Setup

```bash
pip install -r requirements.txt
```

## Project layout

```
bitcoin_wallet.py    entry point (usage unchanged)
btcwallet/
    keys.py          private/public keys, legacy + SegWit addresses
    hd.py            BIP 39 mnemonics, BIP 32 HD derivation
    storage.py       encrypted saving/loading of keys and mnemonics
    mempool.py       balance, history, UTXOs, and fees via mempool.space
    receive.py       BIP 21 payment URIs and QR codes
    signing.py       signed messages (prove address ownership)
    display.py       terminal formatting for balances/history/fees
    cli.py           the command-line interface
    coinselect.py    coin selection preview for a send
tests/               one test file per module
```

`python -m btcwallet` works too, and the public functions are
re-exported from both `btcwallet` and `bitcoin_wallet`
(e.g. `from btcwallet import mnemonic_to_address`).

## HD wallet (BIP 39 mnemonic) — recommended

```bash
# Create a new wallet: shows a 12-word mnemonic (write it down
# offline, in order -- anyone with the words can spend the funds)
# and the first SegWit address, m/84'/0'/0'/0/0
python bitcoin_wallet.py --new-mnemonic

# 24 words, show 5 addresses, and save the mnemonic ENCRYPTED
python bitcoin_wallet.py --new-mnemonic --words 24 --count 5 \
    --save-mnemonic wallet.key

# Restore from your words (prompted, hidden input)
python bitcoin_wallet.py --restore-mnemonic --count 5

# Load the encrypted mnemonic file instead of typing the words
python bitcoin_wallet.py --load-mnemonic wallet.key --count 5

# Testnet HD addresses (tb1q..., path m/84'/1'/0'/0/index)
python bitcoin_wallet.py --restore-mnemonic --testnet

# Optional BIP 39 passphrase (a different passphrase is a
# completely different wallet -- do not forget it)
python bitcoin_wallet.py --restore-mnemonic --use-passphrase
```

HD derivation is BIP 32 with the standard BIP 84 SegWit path
`m/84'/0'/0'/0/index` (coin type `1'` on testnet). With `--legacy`
it uses the BIP 44 path `m/44'/...` and `1...` addresses instead.
`--index N` starts at address N, `--count N` shows up to 20.

## Receive QR code

```bash
# QR code for any address, no keys needed
python bitcoin_wallet.py --receive bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu

# Request a specific amount, with a label, and save a PNG to share
python bitcoin_wallet.py --receive bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu \
    --amount 0.001 --label "Coffee" --qr-file receive.png

# QR for your HD address (with --count > 1, files get -<index> added)
python bitcoin_wallet.py --load-mnemonic wallet.key --qr --qr-file receive.svg
```

The QR code encodes a BIP 21 payment URI
(`bitcoin:<address>?amount=...&label=...`), so a phone wallet that
scans it pre-fills the address and amount. Amounts are in BTC, up
to 8 decimal places. Terminal QR uses block characters; saved
files can be `.png` or `.svg`. Always check the address and amount
on the sending wallet before paying -- a QR code is just text.

## Balance check

```bash
# Check any address, no keys needed (testnet is auto-detected
# from tb1.../m.../n... prefixes)
python bitcoin_wallet.py --balance bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu

# Check the balances of your HD addresses, with a total
python bitcoin_wallet.py --load-mnemonic wallet.key --count 5 --check-balance
python bitcoin_wallet.py --restore-mnemonic --testnet --check-balance
```

Balances come from the public mempool.space API
(`GET /api/address/<address>`, testnet under `/testnet/api`):
confirmed balance is funded minus spent in `chain_stats`, pending
is the same for `mempool_stats`. Only the address is sent, never a
private key or mnemonic -- but note the privacy trade-off:
mempool.space and your network can see which addresses you ask
about, and checking several HD addresses together links them.

## Transaction history

```bash
# Recent transactions for any address, no keys needed
python bitcoin_wallet.py --history bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu

# Balance and history together, showing the last 5
python bitcoin_wallet.py --balance bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu \
    --show-history --history-limit 5

# History for your HD addresses
python bitcoin_wallet.py --load-mnemonic wallet.key --count 3 --show-history
```

Each line shows the date (UTC, or `pending` for unconfirmed), the
net amount the address gained or lost in that transaction -- so a
spend with change back to the same address shows the true amount
that left -- the direction, a shortened txid, and the transaction
fee when the address was an input. Data comes from mempool.space
(`GET /api/address/<address>/txs`, most recent first, up to 50),
with the same privacy trade-off as the balance check: only the
address is sent, but mempool.space can see which address you asked
about.

## UTXO list

```bash
# The unspent outputs ("coins") behind an address, largest first
python bitcoin_wallet.py --utxos bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu

# Balance, history, and UTXOs together
python bitcoin_wallet.py --balance bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu \
    --show-history --show-utxos

# UTXOs for your HD addresses
python bitcoin_wallet.py --load-mnemonic wallet.key --count 3 --show-utxos
```

Bitcoin has no account balances -- a balance is the sum of an
address's unspent transaction outputs. Each line shows one coin:
its value, the transaction and output index that created it
(`txid:vout`, shortened), and when it confirmed (or `pending`).
Small UTXOs under 1,000 sats are flagged, because spending one
adds about 68 vB of fee to a transaction. Data comes from
mempool.space (`GET /api/address/<address>/utxo`), with the same
privacy trade-off as the balance check.

## Coin selection preview

Which coins would a send spend? Preview it without signing or
broadcasting anything:

```bash
# Preview sending 0.001 BTC from an address (fee rate defaults
# to the current half-hour recommended rate)
python bitcoin_wallet.py --coin-select bc1q... --amount 0.001

# At a specific fee rate, counting pending UTXOs too
python bitcoin_wallet.py --coin-select bc1q... --amount 0.001 \
    --fee-rate 5 --include-pending

# For your HD addresses
python bitcoin_wallet.py --load-mnemonic wallet.key \
    --show-coin-select --amount 0.001
```

Selection: the smallest single UTXO that covers amount + fee if
one exists, otherwise largest-first by effective value (value
minus the ~68 vB fee to spend that input). The preview shows the
inputs, total in, fee, and change back. Change under the 294-sat
dust threshold is flagged and folded into the fee instead of
creating an output worth less than spending it. Pending UTXOs are
excluded unless `--include-pending`, and UTXOs worth less than
their spending fee at the chosen rate are skipped with a note.

## Fee estimator

```bash
# Recommended fee rates, with the estimated cost of a typical send
python bitcoin_wallet.py --fees

# A send spending 3 inputs (e.g. consolidating), or an exact size
python bitcoin_wallet.py --fees --inputs 3
python bitcoin_wallet.py --fees --vbytes 250
python bitcoin_wallet.py --fees --testnet
```

Rates come from mempool.space (`GET /api/v1/fees/recommended`):
fastest (~next block), half hour, hour, economy, and the minimum
relay rate, in sat/vB. The estimated cost assumes a SegWit P2WPKH
transaction -- about 10.5 vB overhead + 68 vB per input + 31 vB
per output, so a typical 1-input, 2-output send (payment + change)
is 141 vB. Fees move with mempool demand, so treat this as an
estimate of what a send would cost right now, not a quote. This
wallet cannot send yet; the estimator is for planning.

## Message signing

Prove you control an address without moving any funds:

```bash
# Sign with your HD wallet (first address, or --index N)
python bitcoin_wallet.py --load-mnemonic wallet.key \
    --sign-message "I control this address"

# Anyone can verify, no keys needed
python bitcoin_wallet.py --verify-message "I control this address" \
    --signature "J1rv5EvR..." --address bc1q...
# Signature: VALID
```

This is the classic "Bitcoin Signed Message" format (magic prefix,
double-SHA256, ECDSA with a recovery id, base64 signature) with
BIP 137 header bytes, so signatures verify in other wallets for
SegWit `bc1q...` and legacy `1...` addresses alike. Verification
also accepts nested SegWit `3...` signatures. Signing needs a key
you control (`--load-mnemonic`, `--restore-mnemonic`,
`--new-mnemonic`, or `--load-private-key`) -- it refuses to sign
with a throwaway generated key. Only sign messages you understand:
a signature proves ownership, and some services treat it as
authorisation.

## Single-key mode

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

By default a single private key is neither printed nor saved, so
that address is unusable unless you re-run with
`--save-private-key`, `--show-private-key`, or `--new-mnemonic`.

SegWit: P2WPKH addresses are bech32 (BIP 173) encoding of witness
version 0 plus HASH160 of the compressed public key. Mainnet starts
with `bc1q...`, testnet with `tb1q...`.

Encryption: PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte
salt) derives a key from your password, which encrypts the key or
mnemonic with Fernet (AES-128-CBC + HMAC-SHA256, authenticated).
A wrong password or tampered file fails to decrypt. The written
mnemonic words are the real backup; the encrypted file is just
convenience.

## Tests

```bash
python -m unittest discover -s tests -v
```

The tests check known vectors: private key `1` legacy
`1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm` / compressed
`1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH`, SegWit
`bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4`, the official BIP 39
seed vector for `abandon` x11 + `about` with passphrase `TREZOR`,
and its first HD SegWit address
`bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`, plus
encrypt/decrypt round-trips, wrong-password rejection, and
balance, transaction-history, UTXO, and fee parsing / API handling with a
mocked HTTP response
(no network in tests), and BIP 21 URI / QR file generation.
