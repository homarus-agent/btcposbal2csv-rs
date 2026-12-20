//! Decoding of Bitcoin Core chainstate records and iteration over the UTXO set.
//!
//! Two on-disk serializations are supported:
//!
//! * Bitcoin Core 0.15 and later: key `C | txid (32 bytes LE) | varint(vout)`,
//!   value `varint((height << 1) | coinbase) | varint(compressed amount) |
//!   varint(type) | script data`.
//! * Bitcoin Core 0.08 - 0.14: key `c | txid (32 bytes LE) | varint(vout)`,
//!   value `varint(tx version) | varint(code) | unspentness bitvector |
//!   compressed outputs | varint(height)`.

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::Path;

use rusty_leveldb::{DBIterator, LdbIterator, DB};

use crate::address::{
    full_pubkey_bytes, hash_160_to_btc_address, hex_encode, pubkey_to_btc_address,
    witness_address_from_raw, Network, NetworkParams, WitnessKind,
};
use crate::error::{err, AppError, Result};
use crate::leveldb::{is_leveldb_dir, open_existing};
use crate::varint::{b128_decode_bytes, txout_decompress};

/// The LevelDB key used to store the chainstate obfuscation key.
pub(crate) const OBFUSCATE_KEY: &[u8] = b"\x0e\x00obfuscate_key";

/// One decoded transaction output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedOut {
    /// Output index within the transaction.
    pub index: u64,
    /// Amount in satoshis.
    pub amount: u64,
    /// Bitcoin Core compressor output type code.
    pub out_type: u64,
    /// Raw script data as stored for this type. For P2PK outputs (types
    /// 2-5) this is 33 bytes: a leading type byte followed by the x coordinate.
    pub data: Vec<u8>,
}

/// One decoded chainstate transaction record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedUtxo {
    /// Transaction id in internal byte order (reverse for display).
    pub tx_id: Vec<u8>,
    /// Transaction output index parsed from the key (0 for legacy records
    /// decoded without a key).
    pub index: u64,
    /// Whether the transaction is a coinbase.
    pub coinbase: bool,
    /// Transaction version (legacy format only; 0 for 0.15+ records).
    pub version: u64,
    /// Unspent outputs in ascending output-index order.
    pub outs: Vec<DecodedOut>,
    /// Height of the block that created the transaction.
    pub height: u64,
}

/// Script size encoded by a compressor output type.
fn script_size(out_type: u64) -> Result<usize> {
    let size = match out_type {
        0 | 1 => 20,
        2..=5 => 33,
        _ => out_type - 6,
    };
    usize::try_from(size).map_err(|_| AppError::new(format!("script size out of range: {size}")))
}

fn is_pubkey_type(out_type: u64) -> bool {
    (2..=5).contains(&out_type)
}

/// Reconstruct the canonical scriptPubKey for a decoded output.
///
/// Non-standard types (`>= 6`) store the exact script bytes. Standard legacy
/// types store only their payload (a 20-byte hash or a pubkey record), which is
/// expanded back into the canonical locking script.
pub fn script_pubkey_for(out_type: u64, data: &[u8]) -> Result<Vec<u8>> {
    let mut script = Vec::new();
    match out_type {
        0 => {
            // OP_DUP OP_HASH160 OP_PUSHBYTES_20 <hash160> OP_EQUALVERIFY OP_CHECKSIG
            script.extend_from_slice(&[0x76, 0xa9, 0x14]);
            script.extend_from_slice(data);
            script.extend_from_slice(&[0x88, 0xac]);
        }
        1 => {
            // OP_HASH160 OP_PUSHBYTES_20 <hash160> OP_EQUAL
            script.extend_from_slice(&[0xa9, 0x14]);
            script.extend_from_slice(data);
            script.push(0x87);
        }
        2..=5 => {
            // <pubkey> OP_CHECKSIG (direct push: 33 or 65 bytes)
            let pubkey = full_pubkey_bytes(data)?;
            script.push(pubkey.len() as u8);
            script.extend_from_slice(&pubkey);
            script.push(0xac);
        }
        _ => script.extend_from_slice(data),
    }
    Ok(script)
}

/// Decode a chainstate record.
///
/// `outpoint` is the LevelDB key. For 0.15+ it must start with `C` and contain
/// the 32-byte txid and the output index varint. For legacy records (0.08 to
/// 0.14) it may be empty (txid will then be empty) or a `c`-prefixed key from
/// which the txid and output index are extracted.
pub fn decode_utxo(coin: &[u8], outpoint: &[u8], version: f64) -> Result<DecodedUtxo> {
    if version.is_nan() || version < 0.08 {
        return err("The UTXO decoder only works for version 0.08 onwards.");
    }
    if version < 0.15 {
        return decode_utxo_v08_v014(coin, outpoint);
    }

    if outpoint.first() != Some(&b'C') {
        return err("not a UTXO outpoint (expected prefix 0x43)");
    }
    if outpoint.len() < 34 {
        return err("short UTXO outpoint");
    }
    let tx_id = outpoint[1..33].to_vec();
    let (tx_index, _) = b128_decode_bytes(outpoint, 33)?;

    let (code, mut offset) = b128_decode_bytes(coin, 0)?;
    let height = code >> 1;
    let coinbase = code & 0x01 != 0;

    let (compressed_amount, next) = b128_decode_bytes(coin, offset)?;
    offset = next;
    let amount = u64::try_from(txout_decompress(compressed_amount))
        .map_err(|_| AppError::new("decompressed amount overflows u64"))?;

    let (out_type, next) = b128_decode_bytes(coin, offset)?;
    offset = next;

    let data_size = script_size(out_type)?;
    if is_pubkey_type(out_type) {
        // The pubkey prefix byte is encoded in the output type's final varint
        // byte, so rewind one byte to include it in the script data.
        offset = offset
            .checked_sub(1)
            .ok_or_else(|| AppError::new("invalid public key output type"))?;
    }
    let end = offset
        .checked_add(data_size)
        .ok_or_else(|| AppError::new("script offset overflow"))?;
    if end > coin.len() {
        return err(format!("truncated UTXO script (out_type {out_type})"));
    }
    let data = coin[offset..end].to_vec();

    Ok(DecodedUtxo {
        tx_id,
        index: tx_index,
        coinbase,
        version: 0,
        outs: vec![DecodedOut {
            index: tx_index,
            amount,
            out_type,
            data,
        }],
        height,
    })
}

/// Decode a Bitcoin Core 0.08 - 0.14 chainstate record (`c` prefix).
pub fn decode_utxo_v08_v014(utxo: &[u8], outpoint: &[u8]) -> Result<DecodedUtxo> {
    let (tx_version, mut offset) = b128_decode_bytes(utxo, 0)?;
    let (code, next) = b128_decode_bytes(utxo, offset)?;
    offset = next;
    let coinbase = code & 0x01 != 0;

    // Bits 1 and 2 flag vout[0] and vout[1]. Higher bits encode the number of
    // non-zero bitvector bytes; when neither of the first two outputs is
    // unspent, they encode N-1 because at least one output must be present.
    let mut vout: Vec<u64> = Vec::new();
    if code & 0x02 != 0 {
        vout.push(0);
    }
    if code & 0x04 != 0 {
        vout.push(1);
    }
    let mut n = (code >> 3) + if code & 0x06 == 0 { 1 } else { 0 };
    let mut next_bit_index: u64 = 2;
    while n > 0 {
        if offset >= utxo.len() {
            return err("truncated unspentness bitvector");
        }
        let byte = utxo[offset];
        offset += 1;
        for bit in 0..8u64 {
            if byte & (1 << bit) != 0 {
                vout.push(
                    next_bit_index
                        .checked_add(bit)
                        .ok_or_else(|| AppError::new("output index overflow"))?,
                );
            }
        }
        next_bit_index = next_bit_index
            .checked_add(8)
            .ok_or_else(|| AppError::new("output index overflow"))?;
        if byte != 0 {
            n -= 1;
        }
    }

    let mut outs = Vec::with_capacity(vout.len());
    for index in vout {
        let (compressed_amount, next) = b128_decode_bytes(utxo, offset)?;
        offset = next;
        let amount = u64::try_from(txout_decompress(compressed_amount))
            .map_err(|_| AppError::new("decompressed amount overflows u64"))?;

        let (out_type, next) = b128_decode_bytes(utxo, offset)?;
        offset = next;

        let data_size = script_size(out_type)?;
        if is_pubkey_type(out_type) {
            offset = offset
                .checked_sub(1)
                .ok_or_else(|| AppError::new("invalid public key output type"))?;
        }
        let end = offset
            .checked_add(data_size)
            .ok_or_else(|| AppError::new("script offset overflow"))?;
        if end > utxo.len() {
            return err(format!("truncated UTXO script (out_type {out_type})"));
        }
        let data = utxo[offset..end].to_vec();
        offset = end;
        outs.push(DecodedOut {
            index,
            amount,
            out_type,
            data,
        });
    }

    let (height, end) = b128_decode_bytes(utxo, offset)?;
    if end != utxo.len() {
        return err("trailing bytes in serialized UTXO");
    }

    // Legacy keys are `c | txid | varint(vout index)`. The decoder also
    // accepts an empty key when only the serialized value is available.
    let (tx_id, index) = if outpoint.len() >= 33 && matches!(outpoint[0], b'c' | b'C') {
        let index = if outpoint.len() > 33 {
            b128_decode_bytes(outpoint, 33)
                .map(|(value, _)| value)
                .unwrap_or(0)
        } else {
            0
        };
        (outpoint[1..33].to_vec(), index)
    } else {
        (Vec::new(), 0)
    };

    Ok(DecodedUtxo {
        tx_id,
        index,
        coinbase,
        version: tx_version,
        outs,
        height,
    })
}

/// Output-type selection from the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeFilter {
    pub p2pkh: bool,
    pub p2sh: bool,
    pub p2pk: bool,
    pub p2wpkh: bool,
    pub p2wsh: bool,
    pub p2tr: bool,
    pub other_witness: bool,
}

impl Default for TypeFilter {
    fn default() -> Self {
        Self {
            p2pkh: true,
            p2sh: true,
            p2pk: false,
            p2wpkh: true,
            p2wsh: true,
            p2tr: true,
            other_witness: false,
        }
    }
}

impl TypeFilter {
    pub fn allows_legacy(&self, out_type: u64) -> bool {
        match out_type {
            0 => self.p2pkh,
            1 => self.p2sh,
            2..=5 => self.p2pk,
            _ => false,
        }
    }

    pub fn allows_witness(&self, kind: WitnessKind) -> bool {
        match kind {
            WitnessKind::P2wpkh => self.p2wpkh,
            WitnessKind::P2wsh => self.p2wsh,
            WitnessKind::P2tr => self.p2tr,
            WitnessKind::WitnessV(_) => self.other_witness,
        }
    }
}

/// One CSV row, as produced by the original Python utility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtxoRow {
    pub height: u64,
    pub date: String,
    pub address: String,
    pub txid: String,
    /// Output index within the transaction (`txid:vout` identifies the UTXO).
    pub vout: u64,
    pub value: u64,
    pub script_type: String,
    /// Locking script in lowercase hex.
    pub script_pubkey: String,
}

/// Counters printed at the end of a scan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanStats {
    /// Number of outputs processed (the progress counter counts outputs).
    pub parsed_transactions: u64,
    /// Outputs that could not be decoded to an address (also emitted as
    /// `unknown` rows) or witness outputs excluded by type filters.
    pub not_decoded_count: u64,
    /// Total value in satoshis of the skipped outputs above.
    pub not_decoded_value: u128,
}

/// XOR a LevelDB value with the repeated chainstate obfuscation key.
pub fn deobfuscate_bytes(obfuscation_key: &[u8], value: &[u8]) -> Vec<u8> {
    if obfuscation_key.is_empty() {
        return value.to_vec();
    }
    value
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ obfuscation_key[i % obfuscation_key.len()])
        .collect()
}

/// Validate the version and chainstate path without opening/creating anything.
pub fn validate_chainstate(chainstate: &Path, version: f64) -> Result<()> {
    if version.is_nan() || version < 0.08 {
        return err("The UTXO decoder only works for version 0.08 onwards.");
    }
    if !is_leveldb_dir(chainstate) {
        return err(format!(
            "not a chainstate LevelDB: {}",
            chainstate.display()
        ));
    }
    Ok(())
}

/// Streaming iterator over the UTXO rows in a chainstate LevelDB.
///
/// The iterator yields zero-value outputs as well; the CSV exporter filters
/// them out (matching the Python utility).
pub struct ChainstateScanner<'a> {
    _db: DB,
    iter: DBIterator,
    prefix: u8,
    version: f64,
    filter: TypeFilter,
    params: NetworkParams,
    o_key: Vec<u8>,
    block_dates: &'a HashMap<u64, String>,
    show_progress: bool,
    stats: ScanStats,
    current_outs: std::vec::IntoIter<DecodedOut>,
    current_txid: String,
    current_height: u64,
    current_date: String,
    done: bool,
}

/// Open a chainstate LevelDB and return an iterator over its UTXO rows.
///
/// Rows are produced in LevelDB key order. `show_progress` enables the
/// `parsed transactions` progress line on stderr.
pub fn parse_ldb<'a>(
    fin_name: &Path,
    version: f64,
    types: TypeFilter,
    block_dates: &'a HashMap<u64, String>,
    network: Network,
    show_progress: bool,
) -> Result<ChainstateScanner<'a>> {
    validate_chainstate(fin_name, version)?;
    let legacy = version < 0.15;
    let prefix = if legacy { b'c' } else { b'C' };

    let mut db = open_existing(fin_name)?;
    let o_key = match db.get(OBFUSCATE_KEY) {
        Some(record) if record.len() > 1 => record[1..].to_vec(),
        _ => Vec::new(),
    };

    let mut iter = db.new_iter()?;
    iter.seek(&[prefix]);

    Ok(ChainstateScanner {
        _db: db,
        iter,
        prefix,
        version,
        filter: types,
        params: network.params(),
        o_key,
        block_dates,
        show_progress,
        stats: ScanStats::default(),
        current_outs: Vec::new().into_iter(),
        current_txid: String::new(),
        current_height: 0,
        current_date: String::new(),
        done: false,
    })
}

impl ChainstateScanner<'_> {
    pub fn stats(&self) -> ScanStats {
        self.stats
    }

    fn load_next_tx(&mut self) -> Result<bool> {
        if !self.iter.valid() {
            return Ok(false);
        }
        let (key, obfuscated) = match self.iter.current() {
            Some(pair) => pair,
            None => return Ok(false),
        };
        if key.first() != Some(&self.prefix) {
            return Ok(false);
        }

        let key = key.to_vec();
        let value = deobfuscate_bytes(&self.o_key, obfuscated.as_ref());
        let decoded = decode_utxo(&value, &key, self.version)?;

        let mut display_txid = decoded.tx_id;
        display_txid.reverse();
        self.current_txid = hex_encode(&display_txid);
        self.current_height = decoded.height;
        self.current_date = self
            .block_dates
            .get(&decoded.height)
            .cloned()
            .unwrap_or_default();
        self.current_outs = decoded.outs.into_iter();

        // Advance now; pending outputs are still drained by next().
        self.iter.advance();
        Ok(true)
    }

    fn process_out(&mut self, out: &DecodedOut) -> Result<Option<UtxoRow>> {
        self.stats.parsed_transactions += 1;
        if self.show_progress && self.stats.parsed_transactions.is_multiple_of(100_000) {
            eprint!("\rparsed transactions: {}", self.stats.parsed_transactions);
            let _ = io::stderr().flush();
        }

        let script_type: String;
        let address: String;

        match out.out_type {
            0 => {
                if !self.filter.p2pkh {
                    return Ok(None);
                }
                address = hash_160_to_btc_address(&out.data, self.params.p2pkh)?;
                script_type = "p2pkh".to_string();
            }
            1 => {
                if !self.filter.p2sh {
                    return Ok(None);
                }
                address = hash_160_to_btc_address(&out.data, self.params.p2sh)?;
                script_type = "p2sh".to_string();
            }
            2..=5 => {
                if !self.filter.p2pk {
                    return Ok(None);
                }
                address = pubkey_to_btc_address(&out.data, self.params.p2pkh)?;
                script_type = "p2pk".to_string();
            }
            _ => {
                let Some((kind, addr)) = witness_address_from_raw(&out.data, self.params.hrp)
                else {
                    // Keep unknown/non-standard scripts visible with their raw
                    // scriptPubKey so they can be classified externally.
                    self.stats.not_decoded_count += 1;
                    self.stats.not_decoded_value += out.amount as u128;
                    return Ok(Some(UtxoRow {
                        height: self.current_height,
                        date: self.current_date.clone(),
                        address: String::new(),
                        txid: self.current_txid.clone(),
                        vout: out.index,
                        value: out.amount,
                        script_type: "unknown".to_string(),
                        script_pubkey: hex_encode(&out.data),
                    }));
                };
                if !self.filter.allows_witness(kind) {
                    self.stats.not_decoded_count += 1;
                    self.stats.not_decoded_value += out.amount as u128;
                    return Ok(None);
                }
                address = addr;
                script_type = kind.label();
            }
        }

        Ok(Some(UtxoRow {
            height: self.current_height,
            date: self.current_date.clone(),
            address,
            txid: self.current_txid.clone(),
            vout: out.index,
            value: out.amount,
            script_type,
            script_pubkey: hex_encode(&script_pubkey_for(out.out_type, &out.data)?),
        }))
    }
}

impl Iterator for ChainstateScanner<'_> {
    type Item = Result<UtxoRow>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(out) = self.current_outs.next() {
                match self.process_out(&out) {
                    Ok(Some(row)) => return Some(Ok(row)),
                    Ok(None) => continue,
                    Err(e) => {
                        self.done = true;
                        return Some(Err(e));
                    }
                }
            }
            if self.done {
                return None;
            }
            match self.load_next_tx() {
                Ok(true) => continue,
                Ok(false) => {
                    self.done = true;
                    return None;
                }
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            }
        }
    }
}
