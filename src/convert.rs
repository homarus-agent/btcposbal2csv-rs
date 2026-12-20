//! Convert addresses in a CSV file to their hash160 / witness program hex.

use std::io::{Read, Write};

use csv::{ReaderBuilder, StringRecord, Terminator, WriterBuilder};

use crate::address::hex_encode;
use crate::base58::b58check_decode;
use crate::bech32;
use crate::error::{err, AppError, Result};

const HRPS: [&str; 3] = ["bc", "tb", "bcrt"];

/// Return the hash160 (Base58 addresses) or witness program (Bech32
/// addresses) as lowercase hex.
///
/// Legacy Base58Check addresses have their checksum validated and must carry a
/// 20-byte payload. This is slightly stricter than the Python helper, which
/// sliced decoded bytes without checking the checksum or length.
pub fn address_hash(address: &str) -> Result<String> {
    let low = address.to_ascii_lowercase();
    for hrp in HRPS {
        if low.starts_with(hrp) && low.as_bytes().get(hrp.len()) == Some(&b'1') {
            let (_, program) = bech32::decode(hrp, &low)
                .ok_or_else(|| AppError::new(format!("invalid bech32 address: {address}")))?;
            return Ok(hex_encode(&program));
        }
    }

    let (_, payload) = b58check_decode(address)?;
    if payload.len() != 20 {
        return err(format!(
            "base58 address payload must be 20 bytes, got {}",
            payload.len()
        ));
    }
    Ok(hex_encode(&payload))
}

/// Read CSV from `input`, append a `ripemd` column, and write CSV to `output`.
///
/// The address column is selected by the `address` header when present,
/// otherwise column 0 is used. Rows that cannot be parsed are reported to
/// `errout` and skipped. An empty input produces no output.
pub fn convert_csv<R: Read, W: Write, E: Write>(input: R, output: W, mut errout: E) -> Result<()> {
    let mut reader = ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input);

    let mut record = StringRecord::new();
    if !reader.read_record(&mut record)? {
        return Ok(());
    }

    let header: Vec<String> = record.iter().map(str::to_string).collect();
    let address_column = header.iter().position(|h| h == "address").unwrap_or(0);

    let mut writer = WriterBuilder::new()
        .terminator(Terminator::Any(b'\n'))
        .from_writer(output);

    let header_out: Vec<&str> = header
        .iter()
        .map(String::as_str)
        .chain(std::iter::once("ripemd"))
        .collect();
    writer.write_record(&header_out)?;

    let mut lineno: u64 = 2;
    loop {
        match reader.read_record(&mut record) {
            Ok(false) => break,
            Ok(true) => {
                if record.is_empty() {
                    lineno += 1;
                    continue;
                }
                let result = match record.get(address_column) {
                    Some(address) => address_hash(address),
                    None => err("missing address column"),
                };
                match result {
                    Ok(hash) => {
                        let fields: Vec<&str> = record
                            .iter()
                            .chain(std::iter::once(hash.as_str()))
                            .collect();
                        writer.write_record(&fields)?;
                    }
                    Err(e) => {
                        writeln!(errout, "skipping line {lineno}: {e}")?;
                    }
                }
                lineno += 1;
            }
            Err(e) => return Err(e.into()),
        }
    }

    writer.flush()?;
    Ok(())
}
