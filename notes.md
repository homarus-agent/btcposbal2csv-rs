# Working with `vout`, `script_pubkey`, and `unknown` rows

These notes describe what the extra chainstate fields added to
`btcposbal2csv` unlock. The export is still a **point-in-time snapshot of the
unspent output set (UTXO set)**; it is not transaction history. Everything
below is grounded in the columns the tool now writes.

## What the export now contains

CSV header:

```text
height,date,address,txid,value_satoshi,type,vout,script_pubkey
```

- `vout` is the output index inside `txid`, so `txid:vout` is the UTXO outpoint.
- `script_pubkey` is the full locking script in lowercase hex.
  - For standard legacy types (`p2pkh`, `p2sh`, `p2pk`) it is reconstructed
    canonically from the compressed chainstate payload (hash160 or pubkey).
  - For witness and non-standard types it is the exact script stored in
    chainstate.
- `type` can now also be `unknown`: scripts that could not be decoded to an
  address (non-standard, `OP_RETURN`, invalid witness lengths, trailing
  opcodes, etc.). These rows have an empty `address` and carry the raw
  `script_pubkey`.
- Witness v1 with a non-32-byte program and witness v2-16 are still controlled
  by `--other_witness true`; without it they are counted only.
- `--lowmem --keep_sqlite out.sqlite` stages the same data in the `balance`
  table. Column names differ slightly: `amount` (instead of `value_satoshi`)
  and `script_type` (instead of `type`).

### Example rows (from the repo's synthetic v0.15 fixture)

Unknown/invalid witness script (`00 13` + 19 bytes) — emitted as `unknown`:

```csv
107,2009-01-04,,262524232221201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807,10000000,unknown,0,0013751e76e8199196d454941c45d1b3a323f1433b
```

Standard P2TR row:

```csv
105,2009-01-04,bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr,24232221201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a0908070605,100000,p2tr,0,5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c
```

Legacy multi-output record with a real `vout` (output 4):

```csv
120891,2011-04-23,19uXX5nHK9hYQqvEYUi1tBGieLqYB5aSN4,5f5e5d5c5b5a595857565554535251504f4e4d4c4b4a49484746454443424140,234925952,p2pkh,4,76a91461b01caab50f1b8e9c50a5057eb43c2d9563a4ee88ac
```

Malformed Taproot-shaped output (the Dec 2026 class) appears like this
(illustrative; actual txid/height omitted):

```text
<height>,<date>,bc1p…(42-char bech32m),<txid>,<value>,witness_v1,<vout>,5114<40 hex chars = 20-byte program>
```

It is emitted as `witness_v1` only when `--other_witness true` is passed.
Without that flag it is counted in the "unable to decode" summary.

---

## 1. Reclassify scripts offline, without rescanning chainstate

`script_pubkey` is the source of truth; `type` and `address` are derived
views. Dump once, then iterate classification rules against a frozen database.

Ways to parse the hex:

- `bitcoin-cli decodescript <script_hex>` — asm/type/address view from Bitcoin
  Core.
- `rust-bitcoin`: `ScriptBuf::from_hex(...)` + `.classify()` / `.instructions()`.
- Python: `python-bitcoinlib` (`CScript`), or a small opcode walker.
- Any script interpreter or `IsStandard`/`Solver` port for policy-level checks.

This is how you cover classes the built-in classifier intentionally does not
label: bare multisig, timelocks (CLTV/CSV), HTLCs, non-minimal pushes,
trailing opcodes, `OP_RETURN` protocols, off-curve x-only keys, etc.

## 2. Find the "improperly formatted Taproot" class

The Dec 2026 sweep came from witness v1 outputs with a **20-byte** program:
scriptPubKey `51 14 <20 bytes>`. BIP341 only assigns spending rules to v1
programs of 32 bytes; other v1 lengths remain unencumbered (anyone-can-spend),
and relay policy refuses to relay spends of them, so only a miner can sweep.

SQL against the `--keep_sqlite` `balance` table:

```sql
-- Exact Dec 2026 shape: OP_1 OP_PUSHBYTES_20 <20 bytes>
SELECT txid, vout, amount, address, script_pubkey
FROM balance
WHERE script_type = 'witness_v1'
  AND length(script_pubkey) = 44
  AND substr(script_pubkey, 1, 4) = '5114';

-- All v1 programs that are not 32 bytes (emitted with --other_witness true)
SELECT count(*) AS outputs, sum(amount) AS satoshis
FROM balance
WHERE script_type = 'witness_v1';
```

For the CSV, use `value_satoshi` / `type` instead of `amount` /
`script_type`.

Caveats:

- These rows exist only if `--other_witness true` was used.
- Already-swept outputs are gone from chainstate; the Dec 10 funding outputs
  cannot be recovered from a post-Dec-12 snapshot. Only what is unspent at
  scan time is visible.
- Scripts that are *not* exact witness programs (trailing opcodes, push length
  out of range, non-minimal pushes) are emitted as `unknown`, not
  `witness_v1`. Parse them explicitly if you want the full anyone-can-spend
  picture.

## 3. Inventory and classify `unknown` rows

The previously silent non-standard outputs now have a named bucket and raw
scripts.

```sql
-- Everything the built-in classifier could not turn into an address
SELECT count(*) AS outputs, sum(amount) AS satoshis
FROM balance
WHERE script_type = 'unknown';

-- OP_RETURN outputs (provably unspendable data carriers)
SELECT count(*), sum(amount)
FROM balance
WHERE script_type = 'unknown' AND script_pubkey LIKE '6a%';

-- Bucket unknown scripts by first opcode and byte length
SELECT substr(script_pubkey, 1, 2) AS first_opcode,
       length(script_pubkey) / 2 AS script_bytes,
       count(*) AS outputs,
       sum(amount) AS satoshis
FROM balance
WHERE script_type = 'unknown'
GROUP BY 1, 2
ORDER BY outputs DESC
LIMIT 20;
```

Useful follow-ups with a real parser:

- `OP_RETURN` payload prefixes (commitments, timestamps, token protocols).
- Bare multisig (`OP_m <pubkeys> OP_n OP_CHECKMULTISIG`).
- Non-standard anyone-can-spend legacy scripts (`OP_TRUE`, scripts left with
  a truthy stack item, trailing `OP_DROP`/extra opcodes after a push).
- Invalid v1/32 x-only keys (curve check with secp256k1; those are unspendable,
  not anyone-can-spend — a different issue from Dec 2026).

## 4. Outpoint identity, watchlists, and snapshot diffing

With `vout`, each row is a unique outpoint `txid:vout`. Two things become
possible that are unreliable with `txid` alone (a transaction can have many
outputs, including several with identical value or script):

1. **Exact joins:** match the export against an explorer, `bitcoin-cli
   gettxout <txid> <vout>`, Electrum, internal wallet UTXO tables, or a list of
   flagged outpoints/scripts.
2. **Snapshot diffs:** take two snapshots A (earlier) and B (later) and treat
   outputs present in A but absent in B as spent (or reorged away) between the
   scans.

```sql
ATTACH 'snapshot_a.sqlite' AS a;
ATTACH 'snapshot_b.sqlite' AS b;

SELECT a.height, a.txid, a.vout, a.amount, a.script_type, a.address,
       a.script_pubkey
FROM a.balance AS a
LEFT JOIN b.balance AS b
  ON a.txid = b.txid AND a.vout = b.vout
WHERE b.txid IS NULL;
```

This is also a lightweight watchlist/alert mechanism: put known unencumbered
outpoints (e.g. v1/20-byte outputs) in a table, and have a later snapshot diff
report the ones that disappeared. Remember the limits:

- A diff tells you *that* an outpoint was spent between snapshots, not the
  spending txid, block, fee, or recipient. For that you need block/transaction
  data (`blk*.dat`, `getrawtransaction`, or an explorer API).
- Reorgs can remove a recently created output from a snapshot.
- To cover the Dec 2026 event after the fact, you would need history; a UTXO
  snapshot taken after the sweep has no trace of those outputs.

## 5. Address reuse, clustering, and at-risk accounting

Use `script_pubkey` (not `address`) as the grouping key; it is exact and works
for unaddressable rows too.

```sql
-- Reused scripts still holding coins (address/script reuse)
SELECT script_pubkey, script_type, count(*) AS outputs,
       sum(amount) AS satoshis, min(height), max(height)
FROM balance
GROUP BY script_pubkey, script_type
HAVING count(*) > 1
ORDER BY outputs DESC
LIMIT 20;

-- Value at risk in candidate anyone-can-spend scripts
SELECT script_type, count(*) AS outputs, sum(amount) AS satoshis
FROM balance
WHERE script_type IN ('unknown', 'witness_v1')
GROUP BY script_type;
```

Other analyses:

- Are multiple UTXOs paying the same malformed program (same malformed
  address/program reused)?
- Group by P2PK pubkey or P2PKH/P2SH hash to study key/hash reuse.
- Dust analysis: small-value outputs by type/script pattern.
- Track changes in these totals across repeated snapshots as a time series.

## 6. Protocol and UTXO-set research

With canonical scripts for standard types and raw scripts for the rest you can
study UTXO-set composition:

- Counts/value by script class, date, and height.
- `OP_RETURN` payloads and prefixes.
- Bare multisig, CLTV/CSV, HTLC-like templates, non-minimal or non-standard
  encodings with a proper parser.
- Compare your classifier's labels against Bitcoin Core (`decodescript`,
  `Solver`/`IsStandard`) and `rust-bitcoin`'s `.classify()`.

What you cannot see from chainstate: inputs/scriptSig, witness stacks,
redeemScripts for P2SH, or witness scripts for P2WSH (only their hashes).
Privacy protocols, Lightning channels, and inscription/envelope content live in
spend data, not in the UTXO's locking script, so they are outside this file.

## 7. Regression corpus and validation

- Export real scripts for a parser fuzz/regression corpus.
- Feed `script_pubkey` into `decodescript`/`rust-bitcoin` and compare with the
  tool's `type` and reconstructed `address`.
- Verify P2PK uncompressed recovery: stored type 4/5 x-coordinate expands to
  the canonical 65-byte key and `<pubkey> OP_CHECKSIG` script.
- Cross-check with `gettxout <txid> <vout>` while an output is still unspent to
  confirm value/script/confirmations.

## 8. Practical workflow notes

- Take a copy/snapshot of the chainstate before opening; LevelDB may recover
  or rewrite metadata in place.
- Use `--lowmem --keep_sqlite utxos.sqlite` to query with SQLite directly; add
  indexes on `script_type`, `txid`, or `length(script_pubkey)` as needed.
- For very large chainstates and multi-column analysis, export to
  Parquet/DuckDB or run SQLite queries batch-wise; hex scripts roughly double
  the row width compared with the old schema.
- `unknown` rows have an empty `address`; `convert2ripemd160` will report them
  as `skipping line N` warnings. That is expected — use `script_pubkey` for
  those rows instead.
- Zero-value outputs are still skipped by the CSV/SQLite exporters, including
  `unknown` ones.
- The "unable to decode" stderr total counts both emitted `unknown` rows and
  witness outputs excluded by filters, so it is not the same as the number of
  `unknown` rows in the CSV.
