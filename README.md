# btcposbal2csv (Rust)

This repo is based on: https://github.com/graymauser/btcposbal2csv 

Educational and proof-of-concept (PoC) code 

A pure-Rust port of the `btcposbal2csv` utility and its companion
`convert2ripemd160` tool. It reads a Bitcoin Core `chainstate` LevelDB and
writes one CSV row per unspent transaction output with a positive balance, or
reads a CSV of Bitcoin addresses and appends their hash160 / witness program in
hex.

Everything is implemented in Rust; the binaries do not invoke Python or link
against Bitcoin Core.

## Features

- Reads both Bitcoin Core chainstate layouts:
  - v0.15 and later (`C` keys, compressed `Coin` records)
  - v0.08 to v0.14 (`c` keys, legacy unspentness bitvector with multiple
    outputs per record)
- Handles the chainstate obfuscation key and `CTxOutCompressor` amount
  decompression.
- Output types:
  - P2PKH and P2SH (Base58Check)
  - P2PK, with secp256k1 public-key recovery for uncompressed keys
    (types 4/5) and P2PKH-style address derivation
  - P2WPKH and P2WSH (Bech32)
  - P2TR / witness v1 with a 32-byte program (Bech32m)
  - Witness versions 2-16, plus witness v1 with a non-32-byte program
    (Bech32m, opt-in via `--other_witness`)
  - Unknown/non-standard scripts are emitted as `unknown` rows with an empty
    address and their raw `script_pubkey`
- Exports the output index (`vout`) and reconstructed locking script
  (`script_pubkey`) for every row.
- Resolves block heights to UTC dates by reading `<datadir>/blocks/index`
  (`--blocks_index` overrides the path).
- Streaming export by default, in-memory sorting with `--sort`, and SQLite
  staging with `--lowmem` / `--keep_sqlite`.
- Mainnet, testnet and regtest address formats via `--network`.
- `convert2ripemd160` validates Base58Check checksums and Bech32/Bech32m
  encodings, appends a `ripemd` column, and reports malformed rows on stderr.

## Requirements

- Rust 1.88 or newer (edition 2021).
- A Bitcoin Core data directory containing `chainstate` and, optionally,
  `blocks/index`.

Stop Bitcoin Core (or use a snapshot/copy) before opening a live data
directory. LevelDB may replay logs and rewrite metadata when opened, even
read-only in intent. The utility never creates a missing chainstate database,
but it does open existing databases with LevelDB recovery enabled.

## Build

```sh
cargo build --release
```

The binaries are written to `target/release/btcposbal2csv` and
`target/release/convert2ripemd160`.

## Usage

### btcposbal2csv

```text
btcposbal2csv [OPTIONS] <PATH_TO_CHAINSTATE_DIR> <OUTFILE>
```

Example:

```sh
btcposbal2csv ~/.bitcoin/chainstate utxos.csv --sort DESC --lowmem

btcposbal2csv ~/.bitcoin/chainstate ./utxos.csv --lowmem --keep_sqlite ./utxos.sql --blocks_index ~/.bitcoin/blocks/index --P2PK true --other_witness true
```

CSV columns:

```text
height,date,address,txid,value_satoshi,type,vout,script_pubkey
```

- `date` is `YYYY-MM-DD` in UTC, or empty when no block index/date is
  available.
- `txid` is the display-order (reversed) hexadecimal transaction id; `vout` is
  the output index within that transaction, so `txid:vout` identifies the UTXO.
- `type` is one of `p2pkh`, `p2sh`, `p2pk`, `p2wpkh`, `p2wsh`, `p2tr`,
  `witness_vN`, or `unknown`. `witness_v1` means version 1 with a non-32-byte
  program; `unknown` rows have an empty `address`.
- `script_pubkey` is the locking script in lowercase hex. For standard legacy
  types (P2PKH, P2SH, P2PK) it is reconstructed canonically from the stored
  hash/public key; for all other types it is the exact script bytes.
- Zero-value outputs are skipped in the CSV and SQLite staging table (matching
  the Python utility).

See [`notes.md`](notes.md) for SQL queries and workflows using `vout`,
`script_pubkey`, and `unknown` rows.

Options:

| Option | Default | Description |
| --- | --- | --- |
| `--bitcoin_version VERSION` | `0.15` | Chainstate format version. Values below `0.08` are rejected; `0.08`-`0.14` use the legacy decoder, `>= 0.15` the modern decoder. |
| `--lowmem` | off | Stage rows in a temporary SQLite database instead of memory. |
| `--keep_sqlite PATH` | none | Keep the SQLite staging database at `PATH` (requires `--lowmem`). |
| `--sort ASC\|DESC` | unsorted | Sort rows by `value_satoshi`. Only uppercase `ASC` or `DESC` are accepted. |
| `--blocks_index PATH` | `<datadir>/blocks/index` | Block index LevelDB used to resolve dates. A missing index is non-fatal; dates are left empty. |
| `--network main\|test\|regtest` | `main` | Address prefix/HRP selection. |
| `--P2PKH BOOL` | `true` | Include P2PKH outputs. |
| `--P2SH BOOL` | `true` | Include P2SH outputs. |
| `--P2PK BOOL` | `false` | Include P2PK outputs. |
| `--P2WPKH BOOL` | `true` | Include P2WPKH outputs. |
| `--P2WSH BOOL` | `true` | Include P2WSH outputs. |
| `--P2TR BOOL` | `true` | Include P2TR outputs. |
| `--other_witness BOOL` | `false` | Include witness versions 2-16 and witness v1 with a non-32-byte program. |

Boolean options accept the same permissive values as the Python utility:
`1`, `true`, `yes`, `y`, and `t` (case-insensitive, surrounding whitespace
ignored) are true; anything else is false.

Progress and statistics are printed to stderr, so stdout remains available for
piping. Undecodable/non-standard scripts and witness outputs excluded by filters
are included in the `unable to decode N transactions` / `totaling X satoshi`
summary. Undecodable scripts are also emitted as `unknown` rows (with empty
`address`); witness outputs excluded by filters are not emitted.

SQLite staging uses the table:

```sql
CREATE TABLE balance (
    height BIGINT NOT NULL,
    date TEXT NOT NULL,
    address TEXT NOT NULL,
    txid TEXT NOT NULL,
    amount BIGINT NOT NULL,
    script_type TEXT NOT NULL,
    vout BIGINT NOT NULL,
    script_pubkey TEXT NOT NULL
);
```

### convert2ripemd160

```text
convert2ripemd160 <csv file>
```

Reads the CSV from the given path and writes the CSV with an extra `ripemd`
column to stdout. The address column is selected by header name `address` when
present, otherwise column 0 (the old format). Malformed addresses are skipped
with a `skipping line N: ...` warning on stderr.

For Base58Check addresses the output is the 20-byte hash160 in lowercase hex;
for Bech32/Bech32m addresses it is the witness program in lowercase hex. The
Rust port verifies Base58Check checksums and expects a 20-byte payload, unlike
the Python helper which sliced bytes without validation.

## Differences from the Python version

The CLI, address derivation, filtering, sorting, SQLite staging, progress
messages, and exit semantics are intended to match `btcposbal2csv-v4`.
Intentional changes include:

- The CSV schema and SQLite staging table add `vout` and `script_pubkey` after
  the original columns.
- Undecodable/non-standard scripts are emitted as `unknown` rows with an empty
  address instead of only being counted, and witness v1 outputs with a
  non-32-byte program are emitted as `witness_v1` under `--other_witness`.
- The legacy v0.08-v0.14 scanner derives the transaction id from the LevelDB
  key (`c | txid | index`), where the Python version referenced a missing
  field.
- `convert2ripemd160` validates Base58Check checksums and 20-byte payloads
  instead of blindly stripping four bytes.
- Invalid chainstate paths fail before creating or truncating the output CSV.
- `--bitcoin_version` and `--sort` are validated during argument parsing.
- Duplicate `--P2PKH`-style flags use the last value (standard CLI behavior).

## Tests

```sh
cargo test
```

The suite covers:

- Golden vectors ported from the Python tests (`tests/vectors.json`):
  varints, amount compression, coin decoding for both layouts, address
  derivation, obfuscation, and documented multi-output legacy records.
- CLI parsing, boolean/sort/version validation, and network choices.
- End-to-end CLI runs against synthetic LevelDB fixtures: streaming, sorting,
  `--lowmem`, `--keep_sqlite`, temporary SQLite cleanup, missing chainstate and
  block index, type filters, and the "unable to decode" summary.
- `vout` assignment (including legacy multi-output indices), reconstructed
  `script_pubkey` values for standard and P2PK types, and emission of `unknown`
  rows with their raw scripts.
- `convert2ripemd160` unit and binary tests.
- Compatibility tests against committed LevelDB fixtures written by the C++
  LevelDB implementation via `plyvel`, including a log-only database and a
  compacted SSTable database with a deleted record.

The fixtures in `tests/fixtures/` are always copied to a temporary directory
before opening so the committed files remain unmodified.

## License

BSD-3-Clause, matching the original utility.


## Donations

If you find this project useful, you can support its development with Bitcoin (native SegWit):

```
bc1q6jskxdgjevhs407gw0th2k3tkzg092hsymu72d
```

Scan or tap:

![Bitcoin donation QR code](.github/qrcode.png)

## Disclaimer

Educational software, provided as-is with no warranties. Use at your own risk.