//! Minimal Base58 and Base58Check codec used for legacy Bitcoin addresses.

use crate::error::{err, AppError, Result};

pub const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Encode bytes using the Bitcoin Base58 alphabet.
pub fn b58encode(input: &[u8]) -> String {
    let zeros = input.iter().take_while(|&&b| b == 0).count();
    // Base58 digits, least significant first.
    let mut digits: Vec<u8> = Vec::new();
    for &byte in input {
        let mut carry = byte as u32;
        for digit in digits.iter_mut() {
            carry += (*digit as u32) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }

    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push('1');
    }
    for &digit in digits.iter().rev() {
        out.push(ALPHABET[digit as usize] as char);
    }
    out
}

/// Decode a Bitcoin Base58 string.
pub fn b58decode(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    let zeros = bytes.iter().take_while(|&&b| b == b'1').count();
    // Decoded bytes, least significant first.
    let mut decoded: Vec<u8> = Vec::new();
    for &byte in bytes {
        let value = ALPHABET.iter().position(|&c| c == byte).ok_or_else(|| {
            AppError::new(format!("invalid base58 character {:?}", char::from(byte)))
        })? as u32;

        let mut carry = value;
        for digit in decoded.iter_mut() {
            carry += (*digit as u32) * 58;
            *digit = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            decoded.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }

    let mut out = vec![0u8; zeros];
    out.extend(decoded.iter().rev());
    Ok(out)
}

/// Verify a Base58Check payload and return the version byte and payload.
///
/// Returns an error when the string is not valid Base58, is too short, or the
/// double-SHA256 checksum does not match.
pub fn b58check_decode(input: &str) -> Result<(u8, Vec<u8>)> {
    let raw = b58decode(input)?;
    if raw.len() < 5 {
        return err("base58check payload is too short");
    }
    let (body, checksum) = raw.split_at(raw.len() - 4);
    let digest = crate::address::sha256d(body);
    if digest[..4] != *checksum {
        return err("invalid base58check checksum");
    }
    Ok((body[0], body[1..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base58_known_vectors() {
        assert_eq!(b58encode(b""), "");
        assert_eq!(b58encode(&[0]), "1");
        assert_eq!(b58encode(&[0, 0, 1]), "112");
        assert_eq!(b58encode(b"hello world"), "StV1DL6CwTryKyV");
        assert_eq!(b58encode(&[0u8; 20]), "11111111111111111111");
        assert_eq!(b58decode("StV1DL6CwTryKyV").unwrap(), b"hello world");
        assert_eq!(b58decode("112").unwrap(), vec![0, 0, 1]);
        assert!(b58decode("0OIl").is_err());
    }

    #[test]
    fn base58check_checksum() {
        let ok = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
        assert_eq!(
            b58check_decode(ok).unwrap(),
            (
                0,
                vec![
                    0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94, 0x1c, 0x45, 0xd1,
                    0xb3, 0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6
                ]
            )
        );
        // Last character changed: checksum must fail.
        assert!(b58check_decode("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMJ").is_err());
    }
}
