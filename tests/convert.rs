//! Tests for address -> hash160/witness-program conversion and the CSV filter.

use std::io::Cursor;
use std::process::Command;

use btcposbal2csv::convert::{address_hash, convert_csv};

const H160: &str = "751e76e8199196d454941c45d1b3a323f1433bd6";
const P2PKH: &str = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
const P2SH: &str = "3CNHUhP3uyB9EUtRLsmvFUmvGdjGdkTxJw";
const WPKH: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const TR: &str = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
const TR_PROGRAM: &str = "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c";

#[test]
fn address_hash_vectors() {
    assert_eq!(address_hash(P2PKH).unwrap(), H160);
    assert_eq!(address_hash(P2SH).unwrap(), H160);
    assert_eq!(address_hash(WPKH).unwrap(), H160);
    assert_eq!(address_hash(TR).unwrap(), TR_PROGRAM);
    // Bech32 accepts all-uppercase; Base58 is case-sensitive.
    assert_eq!(address_hash(&WPKH.to_uppercase()).unwrap(), H160);
    assert_eq!(
        address_hash("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx").unwrap(),
        H160
    );
}

#[test]
fn address_hash_rejects_malformed_addresses() {
    assert!(address_hash("not-an-address").is_err());
    // Bad Bech32 checksum.
    assert!(address_hash("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5").is_err());
    // Bad Base58Check checksum.
    assert!(address_hash("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMJ").is_err());
    // Base58Check with a non-20-byte payload and valid checksum is rejected.
    let payload = [0u8; 21];
    let mut body = vec![0u8];
    body.extend_from_slice(&payload);
    let checksum = btcposbal2csv::address::sha256d(&body);
    body.extend_from_slice(&checksum[..4]);
    let addr = btcposbal2csv::base58::b58encode(&body);
    assert!(address_hash(&addr).is_err());
}

fn run_convert(input: &str) -> (String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    convert_csv(Cursor::new(input.as_bytes()), &mut out, &mut err).unwrap();
    (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[test]
fn convert_new_format_skips_bad_rows() {
    let input = format!(
        "height,date,address,txid,value_satoshi,type\n\
         100,2009-01-13,{P2PKH},aa,1,p2pkh\n\
         101,2009-01-13,{WPKH},bb,2,p2wpkh\n\
         102,2009-01-13,not-an-address,cc,3,p2pkh\n\
         103,2009-01-13,{TR},dd,4,p2tr\n"
    );
    let (out, err) = run_convert(&input);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 4); // header + 3 valid rows
    assert_eq!(
        lines[0],
        "height,date,address,txid,value_satoshi,type,ripemd"
    );
    assert!(lines[1].ends_with(&format!(",{H160}")));
    assert!(lines[2].ends_with(&format!(",{H160}")));
    assert!(lines[3].ends_with(&format!(",{TR_PROGRAM}")));
    assert!(err.contains("skipping line 4"), "{err}");
    assert!(!out.contains('\r'));
}

#[test]
fn convert_old_format_and_column_detection() {
    // Old format has address as column 0 and no "address" header.
    let input = format!("address,value_satoshi,last_height\n{P2PKH},100,200\n");
    let (out, err) = run_convert(&input);
    assert_eq!(
        out,
        format!("address,value_satoshi,last_height,ripemd\n{P2PKH},100,200,{H160}\n")
    );
    assert!(err.is_empty());

    // New-style header with address in a non-first column and a quoted field.
    let input = format!(
        "height,note,address,txid,value_satoshi,type\n\
         1,\"hello, \"\"world\"\"\",{WPKH},aa,2,p2wpkh\n"
    );
    let (out, err) = run_convert(&input);
    assert!(err.is_empty());
    let mut reader = csv::Reader::from_reader(out.as_bytes());
    let headers = reader.headers().unwrap().clone();
    assert_eq!(headers.get(2), Some("address"));
    assert_eq!(headers.get(6), Some("ripemd"));
    let records: Vec<csv::StringRecord> = reader.records().map(|r| r.unwrap()).collect();
    assert_eq!(records.len(), 1);
    assert_eq!(&records[0][1], "hello, \"world\"");
    assert_eq!(&records[0][6], H160);
}

#[test]
fn convert_missing_column_and_empty_input() {
    let input = format!("height,date,address\n100,2009-01-13\n101,2009-01-13,{P2PKH}\n");
    let (out, err) = run_convert(&input);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2); // header + valid second row
    assert!(lines[1].ends_with(&format!(",{H160}")));
    assert!(err.contains("skipping line 2"), "{err}");

    let (out, err) = run_convert("");
    assert!(out.is_empty());
    assert!(err.is_empty());
}

#[test]
fn convert_binary_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let csvfile = tmp.path().join("addresses.csv");
    let content = format!(
        "height,date,address,txid,value_satoshi,type\n\
         100,2009-01-13,{P2PKH},aa,1,p2pkh\n\
         101,2009-01-13,{WPKH},bb,2,p2wpkh\n\
         102,2009-01-13,not-an-address,cc,3,p2pkh\n"
    );
    std::fs::write(&csvfile, content).unwrap();

    let result = Command::new(env!("CARGO_BIN_EXE_convert2ripemd160"))
        .arg(&csvfile)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stdout = String::from_utf8(result.stdout).unwrap();
    let rows: Vec<Vec<String>> = csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(stdout.as_bytes())
        .records()
        .map(|r| r.unwrap().iter().map(str::to_string).collect())
        .collect();
    assert_eq!(rows.len(), 3); // header + 2 valid rows
    assert_eq!(rows[0].last().unwrap(), "ripemd");
    assert_eq!(rows[1].last().unwrap(), H160);
    assert_eq!(rows[2].last().unwrap(), H160);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("skipping line 4"), "{stderr}");

    // Missing input file is a clean error.
    let result = Command::new(env!("CARGO_BIN_EXE_convert2ripemd160"))
        .arg(tmp.path().join("missing.csv"))
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("could not open"));
}
