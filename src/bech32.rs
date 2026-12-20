//! Reference Bech32/Bech32m and segwit address codec (BIP173 and BIP350).
//!
//! Ported from the Python reference implementation bundled with the original
//! utility. Witness version 0 uses Bech32; versions 1-16 use Bech32m.

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATOR: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];

pub const BECH32_CONST: u32 = 1;
pub const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn charset_rev(c: u8) -> Option<u8> {
    CHARSET.iter().position(|&x| x == c).map(|p| p as u8)
}

/// Compute the Bech32/Bech32m checksum polymod.
pub fn bech32_polymod(values: impl IntoIterator<Item = u8>) -> u32 {
    let mut chk: u32 = 1;
    for value in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ value as u32;
        for (i, &generator) in GENERATOR.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= generator;
            }
        }
    }
    chk
}

/// Expand the human-readable part for checksum computation.
pub fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let bytes = hrp.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 2 + 1);
    out.extend(bytes.iter().map(|b| b >> 5));
    out.push(0);
    out.extend(bytes.iter().map(|b| b & 31));
    out
}

/// Return the checksum constant found for `hrp` and `data`: 1 for Bech32,
/// `BECH32M_CONST` for Bech32m, or an invalid value.
pub fn bech32_verify_checksum(hrp: &str, data: &[u8]) -> u32 {
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(data);
    bech32_polymod(values)
}

/// Compute the six checksum values for `hrp` and `data`.
pub fn bech32_create_checksum(hrp: &str, data: &[u8], constant: u32) -> [u8; 6] {
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0; 6]);
    let polymod = bech32_polymod(values) ^ constant;
    let mut out = [0u8; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = ((polymod >> (5 * (5 - i))) & 31) as u8;
    }
    out
}

/// Encode `data` (5-bit values) with the given HRP and checksum constant.
pub fn bech32_encode(hrp: &str, data: &[u8], constant: u32) -> String {
    let checksum = bech32_create_checksum(hrp, data, constant);
    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for &d in data.iter().chain(checksum.iter()) {
        out.push(CHARSET[d as usize] as char);
    }
    out
}

/// Decode a Bech32/Bech32m string into HRP, payload (without checksum) and
/// the checksum constant. Returns `None` for any invalid encoding.
pub fn bech32_decode_with_checksum(bech: &str) -> Option<(String, Vec<u8>, u32)> {
    let bytes = bech.as_bytes();
    if bytes.iter().any(|&b| !(33..=126).contains(&b)) {
        return None;
    }
    let lower = bech.to_ascii_lowercase();
    let upper = bech.to_ascii_uppercase();
    if bech != lower && bech != upper {
        return None;
    }
    let pos = lower.rfind('1')?;
    if pos < 1 || pos + 7 > lower.len() || lower.len() > 90 {
        return None;
    }
    let mut data = Vec::with_capacity(lower.len() - pos - 1);
    for &b in &lower.as_bytes()[pos + 1..] {
        data.push(charset_rev(b)?);
    }
    let hrp = &lower[..pos];
    let checksum = bech32_verify_checksum(hrp, &data);
    if checksum != BECH32_CONST && checksum != BECH32M_CONST {
        return None;
    }
    data.truncate(data.len() - 6);
    Some((hrp.to_string(), data, checksum))
}

/// Decode a Bech32/Bech32m string into HRP and payload (without checksum).
pub fn bech32_decode(bech: &str) -> Option<(String, Vec<u8>)> {
    bech32_decode_with_checksum(bech).map(|(hrp, data, _)| (hrp, data))
}

/// General power-of-two base conversion, matching the BIP173 reference code.
pub fn convertbits(data: &[u8], frombits: u32, tobits: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut ret = Vec::new();
    let maxv: u32 = (1 << tobits) - 1;
    let max_acc: u32 = (1 << (frombits + tobits - 1)) - 1;
    for &value in data {
        let value = value as u32;
        if (value >> frombits) != 0 {
            return None;
        }
        acc = ((acc << frombits) | value) & max_acc;
        bits += frombits;
        while bits >= tobits {
            bits -= tobits;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            ret.push(((acc << (tobits - bits)) & maxv) as u8);
        }
    } else if bits >= frombits || ((acc << (tobits - bits)) & maxv) != 0 {
        return None;
    }
    Some(ret)
}

/// Encode a segwit address: Bech32 for witness version 0, Bech32m for 1-16.
pub fn encode(hrp: &str, witver: u8, witprog: &[u8]) -> Option<String> {
    if witver > 16 || !(2..=40).contains(&witprog.len()) {
        return None;
    }
    if witver == 0 && witprog.len() != 20 && witprog.len() != 32 {
        return None;
    }
    let mut data = convertbits(witprog, 8, 5, true)?;
    data.insert(0, witver);
    let constant = if witver == 0 {
        BECH32_CONST
    } else {
        BECH32M_CONST
    };
    Some(bech32_encode(hrp, &data, constant))
}

/// Decode a segwit address, accepting both Bech32 and Bech32m, and enforcing
/// the BIP173/BIP350 rules for the witness version.
pub fn decode(hrp: &str, addr: &str) -> Option<(u8, Vec<u8>)> {
    let (hrpgot, data, checksum) = bech32_decode_with_checksum(addr)?;
    if hrpgot != hrp || data.is_empty() {
        return None;
    }
    let witver = data[0];
    if witver > 16 {
        return None;
    }
    let decoded = convertbits(&data[1..], 5, 8, false)?;
    if !(2..=40).contains(&decoded.len()) {
        return None;
    }
    if witver == 0 && decoded.len() != 20 && decoded.len() != 32 {
        return None;
    }
    let expected = if witver == 0 {
        BECH32_CONST
    } else {
        BECH32M_CONST
    };
    if checksum != expected {
        return None;
    }
    Some((witver, decoded))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip173_valid_addresses() {
        let cases: &[(&str, &str, u8, &str)] = &[
            (
                "bc",
                "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
                0,
                "751e76e8199196d454941c45d1b3a323f1433bd6",
            ),
            (
                "tb",
                "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
                0,
                "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
            ),
        ];
        for (hrp, addr, ver, prog) in cases {
            let (got_ver, got_prog) = decode(hrp, addr).unwrap();
            assert_eq!(got_ver, *ver);
            assert_eq!(got_prog, hex_to_bytes(prog));
            let encoded = encode(hrp, got_ver, &got_prog).unwrap();
            assert_eq!(encoded, addr.to_ascii_lowercase());
        }
    }

    #[test]
    fn bech32m_taproot() {
        let addr = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        let (ver, prog) = decode("bc", addr).unwrap();
        assert_eq!(ver, 1);
        assert_eq!(
            prog,
            hex_to_bytes("a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c")
        );
        assert_eq!(encode("bc", 1, &prog).unwrap(), addr);
    }

    #[test]
    fn rejects_invalid_strings() {
        // Mixed case.
        assert!(decode("bc", "bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_none());
        // Wrong checksum.
        assert!(decode("bc", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5").is_none());
        // Wrong HRP.
        assert!(decode("tb", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_none());
        // Segwit v0 encoded with Bech32m is invalid.
        let h160 = hex_to_bytes("751e76e8199196d454941c45d1b3a323f1433bd6");
        let mut data = convertbits(&h160, 8, 5, true).unwrap();
        data.insert(0, 0);
        let bad = bech32_encode("bc", &data, BECH32M_CONST);
        assert!(decode("bc", &bad).is_none());
    }

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
