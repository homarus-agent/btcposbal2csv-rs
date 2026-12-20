//! Read block timestamps from Bitcoin Core's `blocks/index` LevelDB.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use rusty_leveldb::{LdbIterator, DB};

use crate::chainstate::{deobfuscate_bytes, OBFUSCATE_KEY};
use crate::error::Result;
use crate::leveldb::{is_leveldb_dir, open_existing};
use crate::varint::b128_decode_bytes;

/// Timestamp of the Bitcoin genesis block; older/junk records are ignored.
pub const GENESIS_TIMESTAMP: u32 = 1_231_006_505;

/// Format a Unix timestamp as a UTC `YYYY-MM-DD` date.
///
/// Uses Howard Hinnant's `civil_from_days` algorithm, so no date/time crate
/// is needed.
pub fn format_utc_date(unix_seconds: u32) -> String {
    let days = (unix_seconds / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = mp + if mp < 10 { 3 } else { -9 }; // [1, 12]
    let y = y + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}")
}

fn scan_dates(db: &mut DB, o_key: &[u8], skip_version: bool) -> Result<HashMap<u64, String>> {
    let mut dates = HashMap::new();
    let mut iter = db.new_iter()?;
    iter.seek(b"b");
    while iter.valid() {
        let Some((key, obfuscated)) = iter.current() else {
            break;
        };
        if key.first() != Some(&b'b') {
            break;
        }
        let value = deobfuscate_bytes(o_key, obfuscated.as_ref());
        if value.len() >= 80 {
            // CDiskBlockIndex stores nHeight as a varint after the stream
            // version (when present) and ends with the 80-byte block header.
            // nTime is 12..8 bytes from the end.
            let parsed = (|| -> Result<(u64, u32)> {
                let offset = if skip_version {
                    b128_decode_bytes(&value, 0)?.1
                } else {
                    0
                };
                let (height, _) = b128_decode_bytes(&value, offset)?;
                let start = value.len() - 12;
                let ntime = u32::from_le_bytes([
                    value[start],
                    value[start + 1],
                    value[start + 2],
                    value[start + 3],
                ]);
                Ok((height, ntime))
            })();
            if let Ok((height, ntime)) = parsed {
                if ntime >= GENESIS_TIMESTAMP {
                    dates.insert(height, format_utc_date(ntime));
                }
            }
        }
        iter.advance();
    }
    Ok(dates)
}

fn read_dates(blocks_index: &Path) -> Result<HashMap<u64, String>> {
    let mut db = open_existing(blocks_index)?;
    let o_key = match db.get(OBFUSCATE_KEY) {
        Some(record) if record.len() > 1 => record[1..].to_vec(),
        _ => Vec::new(),
    };

    // Older chainstates may not include the record stream-version varint.
    // Genesis is always at height 0, so its presence identifies the layout.
    let dates = scan_dates(&mut db, &o_key, true)?;
    if dates.contains_key(&0) {
        Ok(dates)
    } else {
        scan_dates(&mut db, &o_key, false)
    }
}

fn default_blocks_index(chainstate: &Path) -> Option<PathBuf> {
    // chainstate normally lives at <datadir>/chainstate; the block index is
    // its sibling at <datadir>/blocks/index.
    let absolute = std::path::absolute(chainstate).ok()?;
    Some(absolute.parent()?.join("blocks").join("index"))
}

/// Build a `{height: "YYYY-MM-DD"}` map from Bitcoin Core's block index.
///
/// When `blocks_index` is `None`, `<datadir>/blocks/index` is derived from
/// `chainstate`. A missing or unreadable index is not fatal: an empty map is
/// returned and the CSV `date` column is left empty.
pub fn load_block_dates(
    blocks_index: Option<&Path>,
    chainstate: Option<&Path>,
) -> HashMap<u64, String> {
    let blocks_index: PathBuf = match blocks_index {
        Some(path) => path.to_path_buf(),
        None => match chainstate.and_then(default_blocks_index) {
            Some(path) => path,
            None => return HashMap::new(),
        },
    };

    if !is_leveldb_dir(&blocks_index) {
        return HashMap::new();
    }

    match read_dates(&blocks_index) {
        Ok(dates) => dates,
        Err(e) => {
            eprintln!(
                "could not open block index {}: {}",
                blocks_index.display(),
                e
            );
            HashMap::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_dates() {
        assert_eq!(format_utc_date(0), "1970-01-01");
        assert_eq!(format_utc_date(86_399), "1970-01-01");
        assert_eq!(format_utc_date(86_400), "1970-01-02");
        assert_eq!(format_utc_date(1_231_006_505), "2009-01-03");
        assert_eq!(format_utc_date(1_231_006_505 + 100 * 600), "2009-01-04");
        assert_eq!(format_utc_date(2_147_483_647), "2038-01-19");
        assert_eq!(format_utc_date(4_294_967_295), "2106-02-07");
    }
}
