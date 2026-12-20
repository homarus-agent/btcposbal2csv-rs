//! Shared helpers for building synthetic chainstate/block-index LevelDBs.

#![allow(dead_code)]

use std::path::Path;

use btcposbal2csv::{deobfuscate_bytes, encode_b128};
use rusty_leveldb::{Options, DB};

pub const GENESIS_TIME: u32 = 1_231_006_505;
pub const OBFUSCATION_KEY: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
pub const OBFUSCATE_KEY_DB: &[u8] = b"\x0e\x00obfuscate_key";

pub fn h160() -> Vec<u8> {
    hex("751e76e8199196d454941c45d1b3a323f1433bd6")
}

pub fn pubkey_x() -> Vec<u8> {
    hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
}

pub fn wpkh_script() -> Vec<u8> {
    let mut s = hex("0014");
    s.extend(h160());
    s
}

pub fn wsh_script() -> Vec<u8> {
    hex("00201863143c14c5166800bd442ce096a895f0876acdf6fa38cd0f6d5c4d8a0e8d7e")
}

pub fn tr_script() -> Vec<u8> {
    hex("5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c")
}

pub fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Build a v0.15+ serialized coin: code | compressed amount | type | data.
pub fn coin(code: u64, compressed_amount: u64, out_type: u64, data: &[u8]) -> Vec<u8> {
    let mut out = encode_b128(code as u128);
    out.extend(encode_b128(compressed_amount as u128));
    out.extend(encode_b128(out_type as u128));
    out.extend_from_slice(data);
    out
}

pub fn open_write_db(path: &Path) -> DB {
    let opt = Options {
        create_if_missing: true,
        ..Default::default()
    };
    DB::open(path, opt).expect("open writable test LevelDB")
}

/// Write a chainstate-like LevelDB.
///
/// `records` are `(txid, vout, coin)` and are written under
/// `<version_prefix> | txid | varint(vout)`, obfuscated with the test key.
pub fn write_chainstate(path: &Path, version_prefix: u8, records: &[([u8; 32], u64, Vec<u8>)]) {
    let mut db = open_write_db(path);
    let mut obf = vec![OBFUSCATION_KEY.len() as u8];
    obf.extend_from_slice(&OBFUSCATION_KEY);
    db.put(OBFUSCATE_KEY_DB, &obf).unwrap();
    for (txid, vout, coin) in records {
        let mut key = vec![version_prefix];
        key.extend_from_slice(txid);
        key.extend(encode_b128(*vout as u128));
        let value = deobfuscate_bytes(&OBFUSCATION_KEY, coin);
        db.put(&key, &value).unwrap();
    }
    db.close().unwrap();
}

/// Write a block-index-like LevelDB with `(height, ntime)` records.
pub fn write_block_index(path: &Path, times: &[(u64, u32)]) {
    let mut db = open_write_db(path);
    let mut obf = vec![OBFUSCATION_KEY.len() as u8];
    obf.extend_from_slice(&OBFUSCATION_KEY);
    db.put(OBFUSCATE_KEY_DB, &obf).unwrap();
    for &(height, ntime) in times {
        let mut header = Vec::with_capacity(80);
        header.extend_from_slice(&1u32.to_le_bytes());
        header.extend_from_slice(&[0u8; 32]); // prev hash
        header.extend_from_slice(&[0u8; 32]); // merkle root
        header.extend_from_slice(&ntime.to_le_bytes());
        header.extend_from_slice(&[0u8; 8]); // bits + nonce
        let mut record = encode_b128(80100);
        record.extend(encode_b128(height as u128));
        record.extend_from_slice(&header);
        let key = b"b"
            .iter()
            .copied()
            .chain(height.to_le_bytes())
            .collect::<Vec<_>>();
        let value = deobfuscate_bytes(&OBFUSCATION_KEY, &record);
        db.put(&key, &value).unwrap();
    }
    db.close().unwrap();
}

pub fn txid(seed: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8);
    }
    out
}

pub fn reversed_hex(txid: &[u8; 32]) -> String {
    let mut rev = txid.to_vec();
    rev.reverse();
    btcposbal2csv::hex_encode(&rev)
}

pub fn base_datadir(root: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let chainstate = root.join("chainstate");
    let blocks = root.join("blocks").join("index");
    std::fs::create_dir_all(&blocks).unwrap();
    (chainstate, blocks)
}
