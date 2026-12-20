//! Golden-vector tests ported from the Python test suite.

use btcposbal2csv::{
    b128_decode_bytes, decode_utxo, deobfuscate_bytes, encode_b128, full_pubkey_bytes,
    hash_160_to_btc_address, hex_encode, pubkey_to_btc_address, script_pubkey_for,
    txout_decompress, witness_script_to_address,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors.json")).expect("valid vectors.json")
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// vectors.json stores some byte strings as {"__hex__": "<ASCII hex>"}.
fn marked_hex(value: &Value) -> Vec<u8> {
    let ascii = value["__hex__"].as_str().expect("__hex__ string");
    let text = String::from_utf8(unhex(ascii)).expect("ASCII hex inside __hex__");
    unhex(&text)
}

#[test]
fn varint_vectors() {
    let v = vectors();
    for vector in v["varints"].as_array().unwrap() {
        let raw = unhex(vector["hex"].as_str().unwrap());
        let expected = vector["value"].as_u64().unwrap();
        let (decoded, end) = b128_decode_bytes(&raw, 0).unwrap();
        assert_eq!(decoded, expected, "hex={}", vector["hex"]);
        assert_eq!(end, raw.len());
        assert_eq!(encode_b128(expected as u128), raw, "hex={}", vector["hex"]);
    }
    assert!(b128_decode_bytes(b"\x80", 0).is_err());
    assert!(b128_decode_bytes(b"", 0).is_err());
}

#[test]
fn decompress_vectors() {
    let v = vectors();
    for vector in v["decompress"].as_array().unwrap() {
        let compressed = vector["compressed"].as_u64().unwrap();
        let expected = vector["amount"].as_u64().unwrap() as u128;
        assert_eq!(txout_decompress(compressed), expected);
    }
}

#[test]
fn decode_v015_vectors() {
    let v = vectors();
    let outpoint = unhex(v["outpoint_hex"].as_str().unwrap());
    let expected_txid = &outpoint[1..33];

    for (name, coin_hex) in v["coins"].as_object().unwrap() {
        let coin = unhex(coin_hex.as_str().unwrap());
        let got = decode_utxo(&coin, &outpoint, 0.15).unwrap();
        let expected = &v["decode_v015"][name];

        assert_eq!(got.tx_id, expected_txid, "{name}");
        assert_eq!(got.index, expected["index"].as_u64().unwrap(), "{name}");
        assert_eq!(
            got.coinbase,
            expected["coinbase"].as_u64().unwrap() != 0,
            "{name}"
        );
        assert_eq!(got.height, expected["height"].as_u64().unwrap(), "{name}");
        assert_eq!(got.outs.len(), 1, "{name}");

        let want_out = &expected["outs"][0];
        let out = &got.outs[0];
        assert_eq!(out.amount, want_out["amount"].as_u64().unwrap(), "{name}");
        assert_eq!(
            out.out_type,
            want_out["out_type"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(out.data, marked_hex(&want_out["data"]), "{name}");
    }
}

#[test]
fn decode_v08_vector() {
    let v = vectors();
    let raw = unhex(v["v08_hex"].as_str().unwrap());
    let expected = &v["decode_v08"];

    let got = decode_utxo(&raw, &[], 0.08).unwrap();
    assert_eq!(got.version, expected["version"].as_u64().unwrap());
    assert_eq!(got.coinbase, expected["coinbase"].as_u64().unwrap() != 0);
    assert_eq!(got.height, expected["height"].as_u64().unwrap());
    assert!(got.tx_id.is_empty());
    assert_eq!(got.outs.len(), 1);
    assert_eq!(
        got.outs[0].index,
        expected["outs"][0]["index"].as_u64().unwrap()
    );
    assert_eq!(
        got.outs[0].amount,
        expected["outs"][0]["amount"].as_u64().unwrap()
    );
    assert_eq!(got.outs[0].out_type, 0);
    assert_eq!(got.outs[0].data, marked_hex(&expected["outs"][0]["data"]));

    // The transaction id comes from the `c`-prefixed outpoint key.
    let mut key = vec![b'c'];
    key.extend(0u8..32);
    key.extend(encode_b128(3));
    let got_keyed = decode_utxo(&raw, &key, 0.14).unwrap();
    assert_eq!(got_keyed.tx_id, (0u8..32).collect::<Vec<_>>());
    assert_eq!(got_keyed.index, 3);
}

#[test]
fn decode_legacy_multi_output_documented_vector() {
    // Example from Bitcoin Core v0.14 src/coins.h: coinbase with unspent
    // outputs 4 and 16, plus the unspentness bitvector 0x04 0x40.
    let raw = unhex(concat!(
        "0109044086ef97d5790061b01caab50f1b8e9c50a5057eb43c2d9563a4eebbd12300",
        "8c988f1a4a4de2161e0f50aac7f17e7f9555caa486af3b"
    ));
    let got = decode_utxo(&raw, &[], 0.14).unwrap();
    assert_eq!(got.version, 1);
    assert!(got.coinbase);
    assert_eq!(got.height, 120_891);
    assert_eq!(got.outs.len(), 2);

    assert_eq!(got.outs[0].index, 4);
    assert_eq!(got.outs[0].amount, 234_925_952);
    assert_eq!(got.outs[0].out_type, 0);
    assert_eq!(
        got.outs[0].data,
        unhex("61b01caab50f1b8e9c50a5057eb43c2d9563a4ee")
    );

    assert_eq!(got.outs[1].index, 16);
    assert_eq!(got.outs[1].amount, 110_397);
    assert_eq!(got.outs[1].out_type, 0);
    assert_eq!(
        got.outs[1].data,
        unhex("8c988f1a4a4de2161e0f50aac7f17e7f9555caa4")
    );
}

#[test]
fn rejects_bad_records() {
    let v = vectors();
    let outpoint = unhex(v["outpoint_hex"].as_str().unwrap());

    // Wrong key prefix.
    let mut bad_key = outpoint.clone();
    bad_key[0] = 0x01;
    assert!(decode_utxo(&[0], &bad_key, 0.15).is_err());
    // Short key.
    assert!(decode_utxo(&[0], b"Cshort", 0.15).is_err());
    // Unsupported version.
    assert!(decode_utxo(&[0], &outpoint, 0.07).is_err());
    // Truncated coin value.
    assert!(decode_utxo(&[0], &outpoint, 0.15).is_err());
    // Truncated legacy bitvector / trailing bytes.
    assert!(decode_utxo(&[1, 0x08], &[], 0.14).is_err());
    let mut trailing = unhex(v["v08_hex"].as_str().unwrap());
    trailing.push(0);
    assert!(decode_utxo(&trailing, &[], 0.14).is_err());
}

#[test]
fn deobfuscation_vectors() {
    let v = vectors();
    for vector in v["deobfuscate"].as_array().unwrap() {
        let key = unhex(vector["key"].as_str().unwrap());
        let value = unhex(vector["value"].as_str().unwrap());
        let expected = unhex(vector["expected"].as_str().unwrap());
        assert_eq!(deobfuscate_bytes(&key, &value), expected);
    }
    assert_eq!(deobfuscate_bytes(&[], &[1, 2, 3]), vec![1, 2, 3]);
}

#[test]
fn address_vectors() {
    let v = vectors();
    let addresses = &v["addresses"];
    let h160 = unhex("751e76e8199196d454941c45d1b3a323f1433bd6");
    let pubkey = unhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");

    assert_eq!(
        hash_160_to_btc_address(&h160, 0).unwrap(),
        addresses["p2pkh"].as_str().unwrap()
    );
    assert_eq!(
        hash_160_to_btc_address(&h160, 5).unwrap(),
        addresses["p2sh"].as_str().unwrap()
    );
    assert_eq!(
        pubkey_to_btc_address(&pubkey, 0).unwrap(),
        addresses["p2pk_comp"].as_str().unwrap()
    );

    for key in ["wpkh", "wsh", "tr"] {
        let script = unhex(v["scripts"][key].as_str().unwrap());
        let expected_label = addresses[match key {
            "wpkh" => "p2wpkh",
            "wsh" => "p2wsh",
            _ => "p2tr",
        }][0]
            .as_str()
            .unwrap();
        let expected_address = addresses[match key {
            "wpkh" => "p2wpkh",
            "wsh" => "p2wsh",
            _ => "p2tr",
        }][1]
            .as_str()
            .unwrap();
        let (label, address) = witness_script_to_address(&script, "bc");
        assert_eq!(label.as_deref(), Some(expected_label));
        assert_eq!(address.as_deref(), Some(expected_address));
    }

    let non_witness = unhex("76a914751e76e8199196d454941c45d1b3a323f1433bd688ac");
    assert_eq!(witness_script_to_address(&non_witness, "bc"), (None, None));

    // Types 4/5 store only the x coordinate; recover the full uncompressed key.
    let uncompressed_data = marked_hex(&v["decode_v015"]["p2pk_uncomp"]["outs"][0]["data"]);
    assert_eq!(uncompressed_data.len(), 33);
    assert_eq!(
        pubkey_to_btc_address(&uncompressed_data, 0).unwrap(),
        "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm"
    );
}

#[test]
fn script_pubkey_reconstruction() {
    let h160 = unhex("751e76e8199196d454941c45d1b3a323f1433bd6");
    assert_eq!(
        hex_encode(&script_pubkey_for(0, &h160).unwrap()),
        "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"
    );
    assert_eq!(
        hex_encode(&script_pubkey_for(1, &h160).unwrap()),
        "a914751e76e8199196d454941c45d1b3a323f1433bd687"
    );

    let comp = unhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    assert_eq!(
        hex_encode(&script_pubkey_for(2, &comp).unwrap()),
        "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac"
    );

    // Types 4/5 recover the full uncompressed key from the x coordinate.
    let mut uncomp_stored = vec![0x04];
    uncomp_stored.extend_from_slice(&comp[1..]);
    let full = full_pubkey_bytes(&uncomp_stored).unwrap();
    assert_eq!(full.len(), 65);
    assert_eq!(
        hex_encode(&script_pubkey_for(4, &uncomp_stored).unwrap()),
        format!("41{}ac", hex_encode(&full))
    );
    assert!(script_pubkey_for(2, &[0u8; 33]).is_err());

    // Witness and other non-standard scripts pass through verbatim.
    let tr = unhex("5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c");
    assert_eq!(script_pubkey_for(6 + tr.len() as u64, &tr).unwrap(), tr);
    let op_return = unhex("6a0401020304");
    assert_eq!(
        script_pubkey_for(6 + op_return.len() as u64, &op_return).unwrap(),
        op_return
    );
}
