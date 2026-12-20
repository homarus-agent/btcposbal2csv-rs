//! Bitcoin address derivation for legacy, P2PK and segwit outputs.

use clap::ValueEnum;
use num_bigint::BigUint;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

use crate::base58::b58encode;
use crate::bech32;
use crate::error::{err, AppError, Result};

/// Network parameters: Base58 version bytes and the Bech32 HRP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Network {
    Main,
    Test,
    Regtest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkParams {
    pub p2pkh: u8,
    pub p2sh: u8,
    pub hrp: &'static str,
}

impl Network {
    pub fn params(self) -> NetworkParams {
        match self {
            Network::Main => NetworkParams {
                p2pkh: 0,
                p2sh: 5,
                hrp: "bc",
            },
            Network::Test => NetworkParams {
                p2pkh: 111,
                p2sh: 196,
                hrp: "tb",
            },
            Network::Regtest => NetworkParams {
                p2pkh: 111,
                p2sh: 196,
                hrp: "bcrt",
            },
        }
    }
}

/// Lowercase hexadecimal encoding.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Double SHA-256, used for Base58Check checksums.
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

/// RIPEMD-160(SHA-256(data)).
pub fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    let ripemd = Ripemd160::digest(sha);
    let mut out = [0u8; 20];
    out.copy_from_slice(&ripemd);
    out
}

/// Base58Check-encode a 20-byte hash160 with the given version byte.
pub fn hash_160_to_btc_address(h160: &[u8], version: u8) -> Result<String> {
    if h160.len() != 20 {
        return err(format!("hash160 must be 20 bytes, got {}", h160.len()));
    }
    let mut payload = Vec::with_capacity(25);
    payload.push(version);
    payload.extend_from_slice(h160);
    let checksum = sha256d(&payload);
    payload.extend_from_slice(&checksum[..4]);
    Ok(b58encode(&payload))
}

/// Expand chainstate public-key data to full SEC1-encoded bytes.
///
/// The chainstate stores 33 bytes for pubkey outputs: the leading type byte
/// (0x02-0x05) followed by the 32-byte x coordinate. Types 4/5 represent an
/// uncompressed public key; the full 65-byte key is recovered by solving
/// `y^2 = x^3 + 7 (mod p)`. A full 65-byte uncompressed key is also accepted.
pub fn full_pubkey_bytes(pubkey: &[u8]) -> Result<Vec<u8>> {
    match pubkey.len() {
        65 => Ok(pubkey.to_vec()),
        33 => {
            let prefix = pubkey[0];
            let x = &pubkey[1..];
            match prefix {
                2 | 3 => Ok(pubkey.to_vec()),
                4 | 5 => {
                    // secp256k1 field prime p = 2^256 - 2^32 - 977.
                    let p = (BigUint::from(1u32) << 256usize)
                        - (BigUint::from(1u32) << 32usize)
                        - BigUint::from(977u32);
                    let xi = BigUint::from_bytes_be(x);
                    let x2 = (&xi * &xi) % &p;
                    let x3 = (&x2 * &xi) % &p;
                    let alpha = (&x3 + BigUint::from(7u32)) % &p;
                    let exp = (&p + BigUint::from(1u32)) >> 2usize;
                    let mut beta = alpha.modpow(&exp, &p);
                    if (&beta * &beta) % &p != alpha {
                        return err(format!("invalid public key: {}", hex_encode(pubkey)));
                    }
                    // Types 4/5 encode an uncompressed key; 4 means even y, 5 odd y.
                    let want_odd = prefix == 5;
                    if beta.bit(0) != want_odd {
                        beta = &p - &beta;
                    }
                    let beta_bytes = beta.to_bytes_be();
                    if beta_bytes.len() > 32 {
                        return err(format!("invalid public key: {}", hex_encode(pubkey)));
                    }
                    let mut full = Vec::with_capacity(65);
                    full.push(0x04);
                    full.extend_from_slice(x);
                    full.resize(1 + 32 + (32 - beta_bytes.len()), 0);
                    full.extend_from_slice(&beta_bytes);
                    Ok(full)
                }
                _ => err(format!("unknown public key type: {}", hex_encode(pubkey))),
            }
        }
        _ => err(format!(
            "invalid public key length {}, expected 33 or 65 bytes",
            pubkey.len()
        )),
    }
}

/// Derive the P2PKH address for a P2PK output stored in the chainstate.
///
/// The chainstate stores 33 bytes for pubkey outputs: the leading type byte
/// (0x02-0x05) followed by the 32-byte x coordinate. Types 4/5 represent an
/// uncompressed public key; the full 65-byte key is recovered by solving
/// `y^2 = x^3 + 7 (mod p)` before hashing. A full 65-byte uncompressed key is
/// also accepted.
pub fn pubkey_to_btc_address(pubkey: &[u8], version: u8) -> Result<String> {
    let full_pubkey = full_pubkey_bytes(pubkey)?;
    let h160 = hash160(&full_pubkey);
    hash_160_to_btc_address(&h160, version)
}

/// Witness script kind, used for filtering and the CSV `type` column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessKind {
    P2wpkh,
    P2wsh,
    P2tr,
    WitnessV(u8),
}

impl WitnessKind {
    pub fn label(self) -> String {
        match self {
            WitnessKind::P2wpkh => "p2wpkh".to_string(),
            WitnessKind::P2wsh => "p2wsh".to_string(),
            WitnessKind::P2tr => "p2tr".to_string(),
            WitnessKind::WitnessV(v) => format!("witness_v{v}"),
        }
    }
}

/// Classify a raw witness scriptPubKey and derive its address.
///
/// Returns `None` for non-standard witness programs (wrong version opcode,
/// bad push length, bad program length, or version 0 with a length other than
/// 20/32). Witness versions 2-16 and version 1 with a non-32-byte program are
/// returned as `WitnessV(n)`.
pub fn witness_address_from_raw(raw: &[u8], hrp: &str) -> Option<(WitnessKind, String)> {
    if raw.len() < 4 {
        return None;
    }
    let version_op = raw[0];
    let push = raw[1];
    let program = &raw[2..];
    if push as usize != program.len() || !(2..=40).contains(&program.len()) {
        return None;
    }

    let (witver, kind) = if version_op == 0x00 {
        let kind = match program.len() {
            20 => WitnessKind::P2wpkh,
            32 => WitnessKind::P2wsh,
            _ => return None,
        };
        (0u8, kind)
    } else if (0x51..=0x60).contains(&version_op) {
        let witver = version_op - 0x50;
        let kind = if witver == 1 && program.len() == 32 {
            WitnessKind::P2tr
        } else {
            WitnessKind::WitnessV(witver)
        };
        (witver, kind)
    } else {
        return None;
    };

    let address = bech32::encode(hrp, witver, program)?;
    Some((kind, address))
}

/// Classify a witness scriptPubKey and return `(label, address)` as strings.
///
/// Mirrors the helper in the Python version: `(None, None)` is returned when
/// the script is not a standard witness program.
pub fn witness_script_to_address(script: &[u8], hrp: &str) -> (Option<String>, Option<String>) {
    match witness_address_from_raw(script, hrp) {
        Some((kind, address)) => (Some(kind.label()), Some(address)),
        None => (None, None),
    }
}

/// Convenience wrapper returning an [`AppError`] for a bad explicit network.
pub fn params_for(network: &str) -> Result<NetworkParams> {
    let network = match network {
        "main" => Network::Main,
        "test" => Network::Test,
        "regtest" => Network::Regtest,
        other => return Err(AppError::new(format!("unknown network {other:?}"))),
    };
    Ok(network.params())
}

#[cfg(test)]
mod tests {
    use super::*;

    const H160_HEX: &str = "751e76e8199196d454941c45d1b3a323f1433bd6";
    const PUBKEY_HEX: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn legacy_addresses() {
        let h160 = unhex(H160_HEX);
        assert_eq!(
            hash_160_to_btc_address(&h160, 0).unwrap(),
            "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
        );
        assert_eq!(
            hash_160_to_btc_address(&h160, 5).unwrap(),
            "3CNHUhP3uyB9EUtRLsmvFUmvGdjGdkTxJw"
        );
        assert!(hash_160_to_btc_address(&[0u8; 19], 0).is_err());
    }

    #[test]
    fn p2pk_and_uncompressed_recovery() {
        let pubkey = unhex(PUBKEY_HEX);
        assert_eq!(
            pubkey_to_btc_address(&pubkey, 0).unwrap(),
            "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
        );
        // Uncompressed type 4 stores 0x04 + x coordinate only.
        let mut compact = vec![0x04];
        compact.extend_from_slice(&pubkey[1..]);
        assert_eq!(
            pubkey_to_btc_address(&compact, 0).unwrap(),
            "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm"
        );
        assert!(pubkey_to_btc_address(&[0u8; 33], 0).is_err());
        assert!(pubkey_to_btc_address(&[1u8; 32], 0).is_err());
    }

    #[test]
    fn witness_addresses() {
        let hrp = "bc";
        let wpkh_script = unhex(&format!("0014{H160_HEX}"));
        assert_eq!(
            witness_script_to_address(&wpkh_script, hrp),
            (
                Some("p2wpkh".to_string()),
                Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string())
            )
        );
        let wsh = "00201863143c14c5166800bd442ce096a895f0876acdf6fa38cd0f6d5c4d8a0e8d7e";
        assert_eq!(
            witness_script_to_address(&unhex(wsh), hrp).1.unwrap(),
            "bc1qrp33g0q5c5txsq9agskwp94gjhcgw6kd7mar3ng0d4wymzsw34lqdagrxm"
        );
        let tr = "5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c";
        assert_eq!(
            witness_script_to_address(&unhex(tr), hrp),
            (
                Some("p2tr".to_string()),
                Some("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr".to_string())
            )
        );
        assert_eq!(
            witness_script_to_address(&unhex(&format!("76a914{H160_HEX}88ac")), hrp),
            (None, None)
        );
        // Future witness version 2.
        let (kind, _) = witness_address_from_raw(
            &unhex("5220a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c"),
            hrp,
        )
        .unwrap();
        assert_eq!(kind, WitnessKind::WitnessV(2));
    }

    #[test]
    fn network_prefixes() {
        let h160 = unhex(H160_HEX);
        let addr = hash_160_to_btc_address(&h160, 111).unwrap();
        assert!(addr.starts_with('m') || addr.starts_with('n'));
        let wpkh = unhex(&format!("0014{H160_HEX}"));
        assert!(witness_script_to_address(&wpkh, "tb")
            .1
            .unwrap()
            .starts_with("tb1"));
        assert!(witness_script_to_address(&wpkh, "bcrt")
            .1
            .unwrap()
            .starts_with("bcrt1"));
    }
}
