//! End-to-end tests running the compiled binaries against synthetic LevelDBs.

mod common;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use btcposbal2csv::block_index::GENESIS_TIMESTAMP;
use btcposbal2csv::cli::CSV_HEADER;
use btcposbal2csv::{
    format_utc_date, hash_160_to_btc_address, hex_encode, load_block_dates, parse_ldb,
    script_pubkey_for, witness_script_to_address, Network, TypeFilter, UtxoRow,
};
use common::*;
use rusqlite::Connection;
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_btcposbal2csv")
}

fn run(args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("run btcposbal2csv")
}

fn path_str(path: &Path) -> &str {
    path.to_str().unwrap()
}

struct BasicFixture {
    tmp: TempDir,
    chainstate: PathBuf,
    blocks: PathBuf,
    txids: HashMap<&'static str, [u8; 32]>,
    ntimes: HashMap<u64, u32>,
}

fn basic_fixture() -> BasicFixture {
    let tmp = tempfile::tempdir().unwrap();
    let (chainstate, blocks) = base_datadir(tmp.path());

    let txids: HashMap<&'static str, [u8; 32]> = [
        ("p2pkh", txid(0)),
        ("p2wpkh", txid(32)),
        ("p2tr", txid(64)),
        ("zero", txid(96)),
    ]
    .into_iter()
    .collect();

    let wpkh = wpkh_script();
    let tr = tr_script();
    let records = vec![
        (txids["p2pkh"], 0, coin(200, 9, 0, &h160())), // height 100, 1e8 sat
        (
            txids["p2wpkh"],
            0,
            coin(203, 10, 6 + wpkh.len() as u64, &wpkh),
        ), // height 101
        (txids["p2tr"], 0, coin(204, 11, 6 + tr.len() as u64, &tr)), // height 102
        (txids["zero"], 0, coin(206, 0, 0, &h160())),  // height 103, skipped in CSV
    ];
    write_chainstate(&chainstate, b'C', &records);

    let mut ntimes = HashMap::new();
    ntimes.insert(0u64, GENESIS_TIME);
    for height in 100..=103u64 {
        ntimes.insert(height, GENESIS_TIME + height as u32 * 600);
    }
    let times: Vec<(u64, u32)> = ntimes.iter().map(|(&h, &t)| (h, t)).collect();
    write_block_index(&blocks, &times);

    BasicFixture {
        tmp,
        chainstate,
        blocks,
        txids,
        ntimes,
    }
}

#[test]
fn load_block_dates_and_parse_ldb() {
    let fx = basic_fixture();
    let dates = load_block_dates(Some(&fx.blocks), None);
    assert_eq!(dates.len(), 5);
    assert_eq!(dates[&0], format_utc_date(fx.ntimes[&0]));
    assert_eq!(dates[&100], format_utc_date(fx.ntimes[&100]));
    assert_eq!(dates[&102], format_utc_date(fx.ntimes[&102]));

    // Default blocks_index discovery from <datadir>/chainstate.
    let discovered = load_block_dates(None, Some(&fx.chainstate));
    assert_eq!(discovered, dates);
    // A missing explicit index is not fatal.
    assert!(load_block_dates(Some(&fx.tmp.path().join("nope")), None).is_empty());

    let filter = TypeFilter {
        p2pkh: true,
        p2sh: false,
        p2pk: false,
        p2wpkh: true,
        p2wsh: false,
        p2tr: true,
        other_witness: false,
    };
    let mut scanner =
        parse_ldb(&fx.chainstate, 0.15, filter, &dates, Network::Main, false).unwrap();
    let rows: Vec<UtxoRow> = scanner.by_ref().collect::<Result<_, _>>().unwrap();
    let stats = scanner.stats();
    assert_eq!(rows.len(), 4); // includes zero-value output at library level
    assert_eq!(stats.parsed_transactions, 4);
    assert_eq!(stats.not_decoded_count, 0);

    let by_txid: HashMap<String, UtxoRow> = rows
        .into_iter()
        .map(|row| (row.txid.clone(), row))
        .collect();
    let p2pkh_txid = reversed_hex(&fx.txids["p2pkh"]);
    assert_eq!(
        by_txid[&p2pkh_txid],
        UtxoRow {
            height: 100,
            date: format_utc_date(fx.ntimes[&100]),
            address: hash_160_to_btc_address(&h160(), 0).unwrap(),
            txid: p2pkh_txid,
            vout: 0,
            value: 100_000_000,
            script_type: "p2pkh".to_string(),
            script_pubkey: hex_encode(&script_pubkey_for(0, &h160()).unwrap()),
        }
    );
    let zero_txid = reversed_hex(&fx.txids["zero"]);
    assert_eq!(by_txid[&zero_txid].value, 0);
    assert_eq!(
        by_txid[&reversed_hex(&fx.txids["p2tr"])].script_type,
        "p2tr"
    );
}

fn read_csv(path: &Path) -> (Vec<String>, Vec<Vec<String>>) {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .from_path(path)
        .unwrap();
    let mut headers = Vec::new();
    let mut rows = Vec::new();
    for (i, record) in reader.records().enumerate() {
        let record = record.unwrap();
        if i == 0 {
            headers = record.iter().map(str::to_string).collect();
        } else {
            rows.push(record.iter().map(str::to_string).collect());
        }
    }
    (headers, rows)
}

fn csv_amounts(path: &Path) -> Vec<u64> {
    let (_, rows) = read_csv(path);
    rows.iter().map(|r| r[4].parse().unwrap()).collect()
}

#[test]
fn cli_streaming_and_sorting() {
    let fx = basic_fixture();
    let tmp_path = fx.tmp.path().to_path_buf();
    let out = tmp_path.join("out.csv");
    let base = [
        path_str(&fx.chainstate),
        path_str(&out),
        "--blocks_index",
        path_str(&fx.blocks),
    ];

    let result = run(&base);
    assert!(
        result.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let (headers, rows) = read_csv(&out);
    assert_eq!(headers, CSV_HEADER);
    assert_eq!(rows.len(), 3); // zero-value output skipped
    let types: HashSet<&str> = rows.iter().map(|r| r[5].as_str()).collect();
    assert_eq!(types, HashSet::from(["p2pkh", "p2wpkh", "p2tr"]));

    let p2pkh = rows.iter().find(|r| r[5] == "p2pkh").unwrap();
    assert_eq!(p2pkh[0], "100");
    assert_eq!(p2pkh[1], format_utc_date(fx.ntimes[&100]));
    assert_eq!(p2pkh[2], hash_160_to_btc_address(&h160(), 0).unwrap());
    assert_eq!(p2pkh[3], reversed_hex(&fx.txids["p2pkh"]));
    assert_eq!(p2pkh[4], "100000000");
    assert_eq!(p2pkh[5], "p2pkh");
    assert_eq!(p2pkh[6], "0");
    assert_eq!(
        p2pkh[7],
        "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"
    );

    // Newline style is LF, like the Python csv writer.
    let raw = fs::read_to_string(&out).unwrap();
    assert!(!raw.contains('\r'));

    let result = run(&[&base[..], &["--sort", "DESC"]].concat());
    assert!(result.status.success(), "{result:?}");
    assert_eq!(csv_amounts(&out), vec![1_000_000_000, 100_000_000, 2]);

    let result = run(&[&base[..], &["--sort", "ASC", "--lowmem"]].concat());
    assert!(result.status.success(), "{result:?}");
    assert_eq!(csv_amounts(&out), vec![2, 100_000_000, 1_000_000_000]);

    // Descending with lowmem also works and preserves amount ordering.
    let result = run(&[&base[..], &["--sort", "DESC", "--lowmem"]].concat());
    assert!(result.status.success(), "{result:?}");
    assert_eq!(csv_amounts(&out), vec![1_000_000_000, 100_000_000, 2]);

    // Unsorted lowmem keeps all rows.
    let result = run(&[&base[..], &["--lowmem"]].concat());
    assert!(result.status.success(), "{result:?}");
    let (_, rows) = read_csv(&out);
    assert_eq!(rows.len(), 3);

    // Disabling every present type yields only the header, even with --lowmem.
    let result = run(&[
        &base[..],
        &[
            "--P2PKH", "0", "--P2WPKH", "0", "--P2TR", "0", "--lowmem", "--sort", "ASC",
        ],
    ]
    .concat());
    assert!(result.status.success(), "{result:?}");
    let (headers, rows) = read_csv(&out);
    assert_eq!(headers, CSV_HEADER);
    assert!(rows.is_empty());
}

#[test]
fn keep_sqlite_and_temporary_sqlite_cleanup() {
    let fx = basic_fixture();
    let root = fx.tmp.path();
    let out = root.join("out.csv");
    let db_path = root.join("kept.sqlite");

    let args = [
        path_str(&fx.chainstate),
        path_str(&out),
        "--lowmem",
        "--sort",
        "ASC",
        "--keep_sqlite",
        path_str(&db_path),
    ];
    let result = run(&args);
    assert!(
        result.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(db_path.is_file());
    assert_eq!(csv_amounts(&out), vec![2, 100_000_000, 1_000_000_000]);

    {
        let conn = Connection::open(&db_path).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM balance", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 3);
        let columns: Vec<String> = conn
            .prepare("PRAGMA table_info(balance)")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            columns,
            vec![
                "height",
                "date",
                "address",
                "txid",
                "amount",
                "script_type",
                "vout",
                "script_pubkey"
            ]
        );
        let amounts: Vec<i64> = conn
            .prepare("SELECT amount FROM balance ORDER BY rowid")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(amounts.len(), 3);
        assert!(amounts.contains(&2));
    }

    // Reusing an existing keep_sqlite database drops/recreates the table.
    let args = [
        path_str(&fx.chainstate),
        path_str(&out),
        "--lowmem",
        "--sort",
        "DESC",
        "--keep_sqlite",
        path_str(&db_path),
    ];
    let result = run(&args);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(csv_amounts(&out), vec![1_000_000_000, 100_000_000, 2]);

    // A temporary sqlite database is deleted after a normal run.
    let sqlite_tmp = root.join("sqlite-tmp");
    fs::create_dir_all(&sqlite_tmp).unwrap();
    let result = Command::new(bin())
        .args([
            path_str(&fx.chainstate),
            path_str(&out),
            "--lowmem",
            "--sort",
            "ASC",
        ])
        .env("TMPDIR", &sqlite_tmp)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read_dir(&sqlite_tmp).unwrap().count(), 0);
}

#[test]
fn missing_chainstate_fails_without_creating_anything() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("does-not-exist");
    let out = tmp.path().join("out.csv");
    let result = run(&[path_str(&missing), path_str(&out)]);
    assert!(!result.status.success());
    assert!(!missing.exists());
    assert!(!out.exists());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("not a chainstate LevelDB"), "{stderr}");
}

#[test]
fn missing_blocks_index_leaves_dates_empty() {
    let fx = basic_fixture();
    let out = fx.tmp.path().join("out.csv");
    let missing_index = fx.tmp.path().join("no-index");
    let result = run(&[
        path_str(&fx.chainstate),
        path_str(&out),
        "--blocks_index",
        path_str(&missing_index),
    ]);
    assert!(
        result.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let (_, rows) = read_csv(&out);
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|r| r[1].is_empty()));
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("found dates for 0 blocks"), "{stderr}");
}

struct RichFixture {
    tmp: TempDir,
    chainstate: PathBuf,
    blocks: PathBuf,
    witness_v2_script: Vec<u8>,
    invalid_script: Vec<u8>,
}

fn rich_fixture() -> RichFixture {
    let tmp = tempfile::tempdir().unwrap();
    let (chainstate, blocks) = base_datadir(tmp.path());
    let h = h160();
    let wpkh = wpkh_script();
    let wsh = wsh_script();
    let tr = tr_script();
    // Witness v2: OP_2 PUSH32 <32-byte program>.
    let mut witness_v2 = vec![0x52, 0x20];
    witness_v2.extend_from_slice(&tr[2..]); // 32-byte program
                                            // Invalid witness program: version 0 with a 19-byte program.
    let mut invalid = vec![0x00, 0x13];
    invalid.extend_from_slice(&h[..19]);

    let records = vec![
        (txid(0), 0, coin(20, 1, 0, &h)),          // height 10, 1 sat, p2pkh
        (txid(1), 0, coin(22, 2, 1, &h)),          // height 11, 10 sat, p2sh
        (txid(2), 0, coin(24, 3, 2, &pubkey_x())), // height 12, p2pk compressed
        (txid(3), 0, coin(26, 4, 4, &pubkey_x())), // height 13, p2pk uncompressed
        (txid(4), 0, coin(28, 5, 6 + wpkh.len() as u64, &wpkh)), // height 14, p2wpkh
        (txid(5), 0, coin(30, 6, 6 + wsh.len() as u64, &wsh)), // height 15, p2wsh
        (txid(6), 0, coin(32, 7, 6 + tr.len() as u64, &tr)), // height 16, p2tr
        (
            txid(7),
            0,
            coin(34, 8, 6 + witness_v2.len() as u64, &witness_v2),
        ), // height 17, witness_v2
        (txid(8), 0, coin(36, 9, 6 + invalid.len() as u64, &invalid)), // height 18, invalid witness
    ];
    write_chainstate(&chainstate, b'C', &records);

    let times: Vec<(u64, u32)> = (0..=18u64)
        .map(|h| (h, GENESIS_TIMESTAMP + h as u32 * 600))
        .collect();
    write_block_index(&blocks, &times);

    RichFixture {
        tmp,
        chainstate,
        blocks,
        witness_v2_script: witness_v2,
        invalid_script: invalid,
    }
}

#[test]
fn type_filters_and_unable_to_decode_stats() {
    let fx = rich_fixture();
    let root = fx.tmp.path();
    let out = root.join("out.csv");
    let base = [
        path_str(&fx.chainstate),
        path_str(&out),
        "--blocks_index",
        path_str(&fx.blocks),
    ];

    // Defaults: p2pkh, p2sh, p2wpkh, p2wsh, p2tr; p2pk and witness v2 are off.
    let result = run(&base);
    assert!(
        result.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("unable to decode 2 transactions"),
        "{stderr}"
    );
    assert!(stderr.contains("totaling 110000000 satoshi"), "{stderr}");
    let (_, rows) = read_csv(&out);
    assert_eq!(rows.len(), 6); // 5 standard types + the unknown invalid script
    let by_type: HashMap<&str, &Vec<String>> = rows.iter().map(|r| (r[5].as_str(), r)).collect();
    assert_eq!(
        by_type.keys().copied().collect::<HashSet<_>>(),
        HashSet::from(["p2pkh", "p2sh", "p2wpkh", "p2wsh", "p2tr", "unknown"])
    );
    let unknown = by_type["unknown"];
    assert_eq!(unknown[2], "");
    assert_eq!(unknown[3], reversed_hex(&txid(8)));
    assert_eq!(unknown[4], "100000000");
    assert_eq!(unknown[6], "0");
    assert_eq!(unknown[7], hex_encode(&fx.invalid_script));
    assert_eq!(
        by_type["p2pkh"][2],
        hash_160_to_btc_address(&h160(), 0).unwrap()
    );
    assert_eq!(
        by_type["p2sh"][2],
        hash_160_to_btc_address(&h160(), 5).unwrap()
    );
    assert_eq!(
        by_type["p2pkh"][1],
        format_utc_date(GENESIS_TIMESTAMP + 10 * 600)
    );
    assert_eq!(by_type["p2tr"][4], "1000000");

    // Include P2PK outputs. Compressed and recovered uncompressed keys share
    // the same hash160 for the generator point, but the uncompressed key
    // recovers y and hashes the full 65-byte key.
    let result = run(&[&base[..], &["--P2PK", "True"]].concat());
    assert!(result.status.success(), "{result:?}");
    let (_, rows) = read_csv(&out);
    assert_eq!(rows.len(), 8);
    let p2pk: Vec<&Vec<String>> = rows.iter().filter(|r| r[5] == "p2pk").collect();
    assert_eq!(p2pk.len(), 2);
    let addresses: HashSet<&str> = p2pk.iter().map(|r| r[2].as_str()).collect();
    assert!(addresses.contains("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"));
    assert!(addresses.contains("1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm"));

    // Include witness versions 2-16; only the invalid script stays undecoded.
    let result = run(&[&base[..], &["--other_witness", "yes"]].concat());
    assert!(result.status.success(), "{result:?}");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("unable to decode 1 transactions"),
        "{stderr}"
    );
    assert!(stderr.contains("totaling 100000000 satoshi"), "{stderr}");
    let (_, rows) = read_csv(&out);
    assert_eq!(rows.len(), 7);
    let wv2 = rows.iter().find(|r| r[5] == "witness_v2").unwrap();
    assert_eq!(wv2[7], hex_encode(&fx.witness_v2_script));
    assert_eq!(
        wv2[2],
        witness_script_to_address(&fx.witness_v2_script, "bc")
            .1
            .unwrap()
    );

    // Excluded legacy types are skipped silently (not counted as undecodable).
    let result = run(&[&base[..], &["--P2PKH", "0", "--P2SH", "0"]].concat());
    assert!(result.status.success(), "{result:?}");
    let (_, rows) = read_csv(&out);
    assert_eq!(rows.len(), 4); // 3 remaining standard types + unknown
    let types: HashSet<&str> = rows.iter().map(|r| r[5].as_str()).collect();
    assert_eq!(types, HashSet::from(["unknown", "p2wpkh", "p2wsh", "p2tr"]));
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("unable to decode 2 transactions"),
        "{stderr}"
    );

    // Disabling everything yields the header plus the one unknown script.
    let result = run(&[
        &base[..],
        &[
            "--P2PKH", "0", "--P2SH", "0", "--P2WPKH", "0", "--P2WSH", "0", "--P2TR", "0",
        ],
    ]
    .concat());
    assert!(result.status.success(), "{result:?}");
    let (headers, rows) = read_csv(&out);
    assert_eq!(headers, CSV_HEADER);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][5], "unknown");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("unable to decode 5 transactions"),
        "{stderr}"
    );
    assert!(stderr.contains("totaling 111110000 satoshi"), "{stderr}");

    // Explicit lowmem run with --sort still works when only unknown rows remain.
    let result = run(&[
        &base[..],
        &[
            "--lowmem", "--sort", "ASC", "--P2PKH", "0", "--P2SH", "0", "--P2WPKH", "0", "--P2WSH",
            "0", "--P2TR", "0",
        ],
    ]
    .concat());
    assert!(result.status.success(), "{result:?}");
    let (headers, rows) = read_csv(&out);
    assert_eq!(headers, CSV_HEADER);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][5], "unknown");
}

#[test]
fn network_option_changes_address_formats() {
    let fx = rich_fixture();
    let root = fx.tmp.path();
    let out = root.join("out-test.csv");

    let result = run(&[
        path_str(&fx.chainstate),
        path_str(&out),
        "--blocks_index",
        path_str(&fx.blocks),
        "--network",
        "test",
    ]);
    assert!(result.status.success(), "{result:?}");
    let (_, rows) = read_csv(&out);
    let by_type: HashMap<&str, &Vec<String>> = rows.iter().map(|r| (r[5].as_str(), r)).collect();
    assert!(by_type["p2pkh"][2].starts_with('m') || by_type["p2pkh"][2].starts_with('n'));
    assert!(by_type["p2sh"][2].starts_with('2'));
    assert!(by_type["p2wpkh"][2].starts_with("tb1q"));
    assert!(by_type["p2wsh"][2].starts_with("tb1q"));
    assert!(by_type["p2tr"][2].starts_with("tb1p"));

    let out = root.join("out-regtest.csv");
    let result = run(&[
        path_str(&fx.chainstate),
        path_str(&out),
        "--blocks_index",
        path_str(&fx.blocks),
        "--network",
        "regtest",
    ]);
    assert!(result.status.success(), "{result:?}");
    let (_, rows) = read_csv(&out);
    let by_type: HashMap<&str, &Vec<String>> = rows.iter().map(|r| (r[5].as_str(), r)).collect();
    assert!(by_type["p2wpkh"][2].starts_with("bcrt1q"));
    assert!(by_type["p2tr"][2].starts_with("bcrt1p"));
}

#[test]
fn legacy_v014_chainstate_export() {
    let tmp = tempfile::tempdir().unwrap();
    let (chainstate, blocks) = base_datadir(tmp.path());
    let out = tmp.path().join("legacy.csv");

    // Single-output record from the Python golden vector.
    let single = hex("0103df3900751e76e8199196d454941c45d1b3a323f1433bd686c340");
    // Documented Bitcoin Core multi-output record (outputs 4 and 16).
    let multi = hex(concat!(
        "0109044086ef97d5790061b01caab50f1b8e9c50a5057eb43c2d9563a4eebbd12300",
        "8c988f1a4a4de2161e0f50aac7f17e7f9555caa486af3b"
    ));
    let records = vec![(txid(0), 0, single), (txid(32), 0, multi)];
    write_chainstate(&chainstate, b'c', &records);
    write_block_index(
        &blocks,
        &[
            (0, GENESIS_TIMESTAMP),
            (120_891, GENESIS_TIMESTAMP + 120_891 * 600),
            (123_456, GENESIS_TIMESTAMP + 123_456 * 600),
        ],
    );

    let result = run(&[
        path_str(&chainstate),
        path_str(&out),
        "--blocks_index",
        path_str(&blocks),
        "--bitcoin_version",
        "0.14",
    ]);
    assert!(
        result.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let (headers, rows) = read_csv(&out);
    assert_eq!(headers, CSV_HEADER);
    assert_eq!(rows.len(), 3);

    let single_txid = reversed_hex(&txid(0));
    let multi_txid = reversed_hex(&txid(32));
    let single_row = rows.iter().find(|r| r[3] == single_txid).unwrap();
    assert_eq!(single_row[0], "123456");
    assert_eq!(single_row[2], hash_160_to_btc_address(&h160(), 0).unwrap());
    assert_eq!(single_row[4], "13720000");
    assert_eq!(single_row[5], "p2pkh");
    assert_eq!(single_row[6], "0");
    assert_eq!(
        single_row[7],
        hex_encode(&script_pubkey_for(0, &h160()).unwrap())
    );

    let multi_rows: Vec<&Vec<String>> = rows.iter().filter(|r| r[3] == multi_txid).collect();
    assert_eq!(multi_rows.len(), 2);
    assert!(multi_rows.iter().all(|r| r[0] == "120891"));
    let mut vouts: Vec<u64> = multi_rows
        .iter()
        .map(|r| r[6].parse::<u64>().unwrap())
        .collect();
    vouts.sort_unstable();
    assert_eq!(vouts, vec![4, 16]);
    let mut amounts: Vec<u64> = multi_rows.iter().map(|r| r[4].parse().unwrap()).collect();
    amounts.sort_unstable();
    assert_eq!(amounts, vec![110_397, 234_925_952]);
    let first_addr =
        hash_160_to_btc_address(&hex("61b01caab50f1b8e9c50a5057eb43c2d9563a4ee"), 0).unwrap();
    let second_addr =
        hash_160_to_btc_address(&hex("8c988f1a4a4de2161e0f50aac7f17e7f9555caa4"), 0).unwrap();
    assert!(multi_rows.iter().any(|r| r[2] == first_addr));
    assert!(multi_rows.iter().any(|r| r[2] == second_addr));
}

#[test]
fn invalid_bitcoin_version_is_rejected_by_cli() {
    let fx = basic_fixture();
    let out = fx.tmp.path().join("never.csv");
    let result = run(&[
        path_str(&fx.chainstate),
        path_str(&out),
        "--bitcoin_version",
        "0.07",
    ]);
    assert_eq!(result.status.code(), Some(2));
    assert!(!out.exists());
}
