//! Bitcoin Core's base-128 varint and amount compression.
//!
//! The chainstate LevelDB uses the `VARINT` serialization from Bitcoin Core
//! (`serialize.h`) for heights, output indexes, compressed amounts and script
//! type codes.

use crate::error::{err, Result};

/// Decode one Bitcoin Core base-128 varint.
///
/// Returns the value and the offset of the first byte after the varint.
/// Non-final bytes have their high bit set; the original Bitcoin Core encoder
/// adds one for every continuation byte, so decoding subtracts one again.
pub fn b128_decode_bytes(data: &[u8], offset: usize) -> Result<(u64, usize)> {
    let mut n: u64 = 0;
    let mut offset = offset;
    loop {
        if offset >= data.len() {
            return err("truncated base-128 varint");
        }
        let d = data[offset];
        offset += 1;
        n = n
            .checked_mul(128)
            .and_then(|v| v.checked_add((d & 0x7f) as u64))
            .ok_or_else(|| crate::error::AppError::new("base-128 varint overflows u64"))?;
        if d & 0x80 != 0 {
            n = n
                .checked_add(1)
                .ok_or_else(|| crate::error::AppError::new("base-128 varint overflows u64"))?;
        } else {
            return Ok((n, offset));
        }
    }
}

/// Encode a value with Bitcoin Core's base-128 varint encoding.
///
/// This is the inverse of [`b128_decode_bytes`]. It is primarily useful for
/// tests and for building synthetic chainstates.
pub fn encode_b128(n: u128) -> Vec<u8> {
    let mut k: u128 = 0;
    let mut min_k: u128 = 0;
    while n > if k == 0 { 127 } else { 128 * min_k + 127 } {
        k += 1;
        min_k = (128u128.pow((k + 1) as u32) - 128) / 127;
    }
    let mut m = n - min_k;
    let mut digits = Vec::new();
    while m > 0 {
        digits.push((m % 128) as u8);
        m /= 128;
    }
    digits.resize(k as usize + 1, 0);
    let mut out = Vec::with_capacity(digits.len());
    for d in digits.iter().skip(1).rev() {
        out.push(d | 0x80);
    }
    out.push(digits[0]);
    out
}

/// Decompress a `CTxOutCompressor` amount from the chainstate.
///
/// Port of `txout_decompress` from the original utility, which in turn follows
/// Bitcoin Core's `compressor.cpp`.
pub fn txout_decompress(x: u64) -> u128 {
    if x == 0 {
        return 0;
    }
    let mut x = x as u128 - 1;
    let e = (x % 10) as u32;
    x /= 10;
    let mut n = if e < 9 {
        let d = (x % 9) + 1;
        x /= 9;
        x * 10 + d
    } else {
        x + 1
    };
    for _ in 0..e {
        n *= 10;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_varints() {
        let values = [
            0u128,
            1,
            2,
            126,
            127,
            128,
            129,
            255,
            256,
            16_383,
            16_384,
            1_000_000,
            2_100_000_000_000_000,
            u32::MAX as u128,
            u32::MAX as u128 + 1,
            u64::MAX as u128,
        ];
        for value in values {
            let encoded = encode_b128(value);
            let (decoded, end) = b128_decode_bytes(&encoded, 0).unwrap();
            assert_eq!(decoded as u128, value, "encoded={encoded:02x?}");
            assert_eq!(end, encoded.len());
        }
    }
}
