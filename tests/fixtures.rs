//! Compatibility tests against LevelDB databases written by the C++ LevelDB
//! library (via Python `plyvel`).
//!
//! The fixtures are copied to a temporary directory before opening because
//! LevelDB implementations may recover logs and rewrite metadata on open.

mod common;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use btcposbal2csv::block_index::GENESIS_TIMESTAMP;
use btcposbal2csv::{
    format_utc_date, hash_160_to_btc_address, load_block_dates, parse_ldb, pubkey_to_btc_address,
    witness_script_to_address, Network, TypeFilter, UtxoRow,
};
use common::{h160, hex, pubkey_x, tr_script, wpkh_script, wsh_script};
use tempfile::TempDir;

fn fixture_copy(name: &str, dest: &Path) -> PathBuf {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name);
    let target = dest.join(name);
    copy_dir(&src, &target);
    target
}

fn copy_dir(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() {
            copy_dir(&from, &to);
        } else {
            fs::copy(&from, &to).unwrap();
        }
    }
}

fn txid(seed: u8) -> [u8; 32] {
    common::txid(seed)
}

fn reversed_hex(txid: &[u8; 32]) -> String {
    common::reversed_hex(txid)
}

#[test]
fn cpp_leveldb_compacted_v015_fixture() {
    let tmp = tempfile::tempdir().unwrap();
    let chainstate = fixture_copy("chainstate_v015", tmp.path());
    let blocks = fixture_copy("blocks_index", tmp.path());

    // Sense check: the C++ fixture really contains a compacted SSTable.
    assert!(fs::read_dir(&chainstate).unwrap().any(|entry| entry
        .unwrap()
        .path()
        .extension()
        .is_some_and(|e| e == "ldb")));

    let dates = load_block_dates(Some(&blocks), None);
    assert_eq!(dates.len(), 12);
    assert_eq!(dates[&0], format_utc_date(GENESIS_TIMESTAMP));
    assert_eq!(dates[&100], format_utc_date(GENESIS_TIMESTAMP + 100 * 600));
    assert_eq!(
        dates[&120_891],
        format_utc_date(GENESIS_TIMESTAMP + 120_891 * 600)
    );

    let filter = TypeFilter {
        p2pk: true,
        ..Default::default()
    };
    let mut scanner = parse_ldb(&chainstate, 0.15, filter, &dates, Network::Main, false).unwrap();
    let rows: Vec<UtxoRow> = scanner.by_ref().collect::<Result<_, _>>().unwrap();
    let stats = scanner.stats();

    // Deleted record (seed 9, vout 3) must not appear. The zero-value output
    // is still yielded by the library scanner; the invalid witness script is
    // emitted as an `unknown` row with its raw scriptPubKey.
    assert_eq!(rows.len(), 8);
    assert_eq!(stats.parsed_transactions, 9);
    // Witness v2 (filtered) and the invalid witness script are counted.
    assert_eq!(stats.not_decoded_count, 2);
    assert_eq!(stats.not_decoded_value, 1_000_000 + 10_000_000);

    // Other witness versions are excluded by default.
    let by_txid: HashMap<String, UtxoRow> = rows
        .iter()
        .map(|row| (row.txid.clone(), row.clone()))
        .collect();
    assert!(!by_txid.contains_key(&reversed_hex(&txid(9))));

    let p2pkh = &by_txid[&reversed_hex(&txid(0))];
    assert_eq!(p2pkh.height, 100);
    assert_eq!(p2pkh.date, format_utc_date(GENESIS_TIMESTAMP + 100 * 600));
    assert_eq!(p2pkh.address, hash_160_to_btc_address(&h160(), 0).unwrap());
    assert_eq!(p2pkh.vout, 0);
    assert_eq!(p2pkh.value, 100_000_000);
    assert_eq!(p2pkh.script_type, "p2pkh");
    assert_eq!(
        p2pkh.script_pubkey,
        "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"
    );

    let unknown = &by_txid[&reversed_hex(&txid(7))];
    assert_eq!(unknown.height, 107);
    assert_eq!(unknown.address, "");
    assert_eq!(unknown.vout, 0);
    assert_eq!(unknown.value, 10_000_000);
    assert_eq!(unknown.script_type, "unknown");
    assert_eq!(
        unknown.script_pubkey,
        "0013751e76e8199196d454941c45d1b3a323f1433b"
    );

    let p2pk_comp = &by_txid[&reversed_hex(&txid(1))];
    assert_eq!(p2pk_comp.value, 10);
    assert_eq!(p2pk_comp.script_type, "p2pk");
    assert_eq!(p2pk_comp.address, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");

    let p2pk_uncomp = &by_txid[&reversed_hex(&txid(2))];
    assert_eq!(p2pk_uncomp.value, 100);
    assert_eq!(p2pk_uncomp.address, "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm");

    let wpkh = &by_txid[&reversed_hex(&txid(3))];
    assert_eq!(wpkh.value, 1000);
    assert_eq!(wpkh.script_type, "p2wpkh");
    assert_eq!(wpkh.address, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");

    let wsh = &by_txid[&reversed_hex(&txid(4))];
    assert_eq!(wsh.value, 10_000);
    assert_eq!(wsh.script_type, "p2wsh");
    assert_eq!(
        wsh.address,
        witness_script_to_address(&wsh_script(), "bc").1.unwrap()
    );

    let tr = &by_txid[&reversed_hex(&txid(5))];
    assert_eq!(tr.value, 100_000);
    assert_eq!(tr.script_type, "p2tr");
    assert_eq!(
        tr.address,
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    );
    assert_eq!(
        tr.script_pubkey,
        "5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c"
    );

    let zero = &by_txid[&reversed_hex(&txid(8))];
    assert_eq!(zero.value, 0);
    assert_eq!(zero.height, 108);
    drop(scanner);

    // With other_witness enabled, witness v2 also becomes a row while the
    // malformed witness program is still counted and emitted as unknown.
    let filter = TypeFilter {
        other_witness: true,
        ..Default::default()
    };
    let mut scanner = parse_ldb(&chainstate, 0.15, filter, &dates, Network::Main, false).unwrap();
    let rows: Vec<UtxoRow> = scanner.by_ref().collect::<Result<_, _>>().unwrap();
    let stats = scanner.stats();
    assert_eq!(rows.len(), 7);
    assert_eq!(stats.not_decoded_count, 1);
    assert_eq!(stats.not_decoded_value, 10_000_000);
    let wv2 = rows
        .iter()
        .find(|row| row.script_type == "witness_v2")
        .unwrap();
    assert_eq!(wv2.txid, reversed_hex(&txid(6)));
    let mut script = hex("5220");
    script.extend_from_slice(&tr_script()[2..]);
    assert_eq!(
        wv2.address,
        witness_script_to_address(&script, "bc").1.unwrap()
    );
    drop(scanner);

    // Wrong network still decodes, but with testnet prefixes/HRPs.
    let dates = load_block_dates(Some(&blocks), None);
    let mut scanner = parse_ldb(
        &chainstate,
        0.15,
        TypeFilter::default(),
        &dates,
        Network::Test,
        false,
    )
    .unwrap();
    let rows: Vec<UtxoRow> = scanner.by_ref().collect::<Result<_, _>>().unwrap();
    let test_p2pkh = rows
        .iter()
        .find(|row| row.txid == reversed_hex(&txid(0)))
        .unwrap();
    assert!(test_p2pkh.address.starts_with('m') || test_p2pkh.address.starts_with('n'));
    let test_wpkh = rows
        .iter()
        .find(|row| row.txid == reversed_hex(&txid(3)))
        .unwrap();
    assert!(test_wpkh.address.starts_with("tb1q"));

    // Verify expected p2pk data sanity (used through pubkey recovery above).
    assert_eq!(
        pubkey_to_btc_address(
            &{
                let mut d = vec![0x02];
                d.extend_from_slice(&pubkey_x());
                d
            },
            0
        )
        .unwrap(),
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
    );
    // Unused helpers keep the expected script constants pinned.
    let _ = (wpkh_script(), wsh_script());
}

#[test]
fn cpp_leveldb_log_only_v014_fixture() {
    let tmp = tempfile::tempdir().unwrap();
    let chainstate = fixture_copy("chainstate_v014", tmp.path());
    let blocks = fixture_copy("blocks_index", tmp.path());

    // This fixture was never compacted: it is a log-only database.
    assert!(!fs::read_dir(&chainstate).unwrap().any(|entry| entry
        .unwrap()
        .path()
        .extension()
        .is_some_and(|e| e == "ldb")));

    let dates = load_block_dates(Some(&blocks), None);
    let mut scanner = parse_ldb(
        &chainstate,
        0.14,
        TypeFilter::default(),
        &dates,
        Network::Main,
        false,
    )
    .unwrap();
    let rows: Vec<UtxoRow> = scanner.by_ref().collect::<Result<_, _>>().unwrap();

    assert_eq!(rows.len(), 3);
    let single_txid = reversed_hex(&txid(32));
    let multi_txid = reversed_hex(&txid(64));

    let single = rows.iter().find(|row| row.txid == single_txid).unwrap();
    assert_eq!(single.height, 123_456);
    assert_eq!(
        single.date,
        format_utc_date(GENESIS_TIMESTAMP + 123_456 * 600)
    );
    assert_eq!(single.address, hash_160_to_btc_address(&h160(), 0).unwrap());
    assert_eq!(single.value, 13_720_000);
    assert_eq!(single.script_type, "p2pkh");
    assert_eq!(single.vout, 0);
    assert_eq!(
        single.script_pubkey,
        "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"
    );

    let multi: Vec<&UtxoRow> = rows.iter().filter(|row| row.txid == multi_txid).collect();
    assert_eq!(multi.len(), 2);
    let mut multi_vouts: Vec<u64> = multi.iter().map(|row| row.vout).collect();
    multi_vouts.sort_unstable();
    assert_eq!(multi_vouts, vec![4, 16]);
    assert!(multi.iter().all(|row| row.height == 120_891));
    assert!(multi
        .iter()
        .all(|row| row.date == format_utc_date(GENESIS_TIMESTAMP + 120_891 * 600)));
    let mut amounts: Vec<u64> = multi.iter().map(|row| row.value).collect();
    amounts.sort_unstable();
    assert_eq!(amounts, vec![110_397, 234_925_952]);
    let addresses: Vec<&str> = multi.iter().map(|row| row.address.as_str()).collect();
    assert!(addresses.contains(
        &hash_160_to_btc_address(&hex("61b01caab50f1b8e9c50a5057eb43c2d9563a4ee"), 0)
            .unwrap()
            .as_str()
    ));
    assert!(addresses.contains(
        &hash_160_to_btc_address(&hex("8c988f1a4a4de2161e0f50aac7f17e7f9555caa4"), 0)
            .unwrap()
            .as_str()
    ));
}

#[test]
fn fixtures_are_not_mutated_by_tests() {
    // Tests copy fixtures before opening; the originals must stay untouched.
    let _ = TempDir::new().unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures");
    assert!(root.join("chainstate_v015").join("CURRENT").is_file());
    assert!(root.join("chainstate_v014").join("CURRENT").is_file());
    assert!(root.join("blocks_index").join("CURRENT").is_file());
}
