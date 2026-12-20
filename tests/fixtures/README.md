# LevelDB fixtures

These small databases were written with the C++ LevelDB implementation
through Python `plyvel`, to verify that the pure-Rust `rusty-leveldb` reader
is compatible with real Bitcoin Core-style databases.

- `chainstate_v015/`: compacted SSTable database with obfuscated v0.15+
  records: P2PKH, P2PK (compressed and uncompressed types), P2WPKH, P2WSH,
  P2TR, witness v2, an invalid witness program, a zero-value output, and a
  deleted record. Obfuscation key `1112131415161718`.
- `chainstate_v014/`: log-only database with obfuscated legacy (`c` key)
  records, including a multi-output record.
- `blocks_index/`: log-only block-index database with records for heights
  0, 100-108, 120891 and 123456. Block timestamps use
  `1231006505 + height * 600` (UTC).

All fixtures are copied to a temporary directory before tests open them,
because LevelDB may recover logs or rewrite metadata in place.
