//! Command-line interface and CSV export for `btcposbal2csv`.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use clap::{ArgAction, Parser};
use csv::{Terminator, Writer, WriterBuilder};
use rusqlite::Connection;
use tempfile::{Builder as TempBuilder, TempPath};

use crate::address::Network;
use crate::block_index::load_block_dates;
use crate::chainstate::{parse_ldb, validate_chainstate, ScanStats, TypeFilter, UtxoRow};
use crate::error::{err, AppError, Result};

pub const CSV_HEADER: [&str; 8] = [
    "height",
    "date",
    "address",
    "txid",
    "value_satoshi",
    "type",
    "vout",
    "script_pubkey",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortOrder {
    Asc,
    Desc,
}

/// Parse the permissive boolean syntax accepted by the Python utility.
///
/// `1`, `true`, `yes`, `y` and `t` (case-insensitive, surrounding whitespace
/// ignored) are true; every other value is false.
pub fn str2bool(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "y" | "t"
    )
}

fn parse_bool_arg(value: &str) -> std::result::Result<bool, String> {
    Ok(str2bool(value))
}

fn parse_sort_arg(value: &str) -> std::result::Result<SortOrder, String> {
    match value {
        "ASC" => Ok(SortOrder::Asc),
        "DESC" => Ok(SortOrder::Desc),
        _ => Err("--sort can be only \"ASC\" or \"DESC\"".to_string()),
    }
}

fn parse_bitcoin_version(value: &str) -> std::result::Result<f64, String> {
    let parsed: f64 = value
        .parse()
        .map_err(|_| format!("invalid bitcoin version: {value:?}"))?;
    if !parsed.is_finite() || parsed < 0.08 {
        return Err("bitcoin version must be a number >= 0.08".to_string());
    }
    Ok(parsed)
}

/// Dump Bitcoin unspent outputs with a positive balance from a Bitcoin Core
/// chainstate to a CSV file.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "btcposbal2csv",
    version,
    about = "Process UTXO set from chainstate and write one row per unspent output to csv"
)]
pub struct Args {
    /// Path to bitcoin chainstate directory (usually in full node data dir)
    #[arg(value_name = "PATH_TO_CHAINSTATE_DIR")]
    pub chainstate: PathBuf,

    /// Version of the bitcoin node that created the chainstate (0.08 or newer, default 0.15)
    #[arg(
        long = "bitcoin_version",
        value_name = "VERSION",
        default_value = "0.15",
        value_parser = parse_bitcoin_version
    )]
    pub bitcoin_version: f64,

    /// Output file in .csv
    #[arg(value_name = "OUTFILE")]
    pub out: PathBuf,

    /// Keep the staging sqlite database at this path (requires --lowmem)
    #[arg(
        long = "keep_sqlite",
        value_name = "PATH_TO_SQLITE_FILE",
        requires = "lowmem"
    )]
    pub keep_sqlite: Option<PathBuf>,

    /// Use a temporary sqlite database instead of holding all rows in memory
    #[arg(long = "lowmem")]
    pub lowmem: bool,

    /// Include P2PKH outputs, default 1
    #[arg(
        long = "P2PKH",
        value_name = "BOOL",
        default_value = "true",
        action = ArgAction::Set,
        value_parser = parse_bool_arg
    )]
    pub p2pkh: bool,

    /// Include P2SH outputs, default 1
    #[arg(
        long = "P2SH",
        value_name = "BOOL",
        default_value = "true",
        action = ArgAction::Set,
        value_parser = parse_bool_arg
    )]
    pub p2sh: bool,

    /// Include P2PK outputs, default 0 (the address is derived from the public key hashed as P2PKH)
    #[arg(
        long = "P2PK",
        value_name = "BOOL",
        default_value = "false",
        action = ArgAction::Set,
        value_parser = parse_bool_arg
    )]
    pub p2pk: bool,

    /// Include native segwit v0 P2WPKH outputs (bech32), default 1
    #[arg(
        long = "P2WPKH",
        value_name = "BOOL",
        default_value = "true",
        action = ArgAction::Set,
        value_parser = parse_bool_arg
    )]
    pub p2wpkh: bool,

    /// Include native segwit v0 P2WSH outputs (bech32), default 1
    #[arg(
        long = "P2WSH",
        value_name = "BOOL",
        default_value = "true",
        action = ArgAction::Set,
        value_parser = parse_bool_arg
    )]
    pub p2wsh: bool,

    /// Include taproot / segwit v1 outputs (bech32m), default 1
    #[arg(
        long = "P2TR",
        value_name = "BOOL",
        default_value = "true",
        action = ArgAction::Set,
        value_parser = parse_bool_arg
    )]
    pub p2tr: bool,

    /// Include witness versions 2-16 (bech32m), default 0
    #[arg(
        long = "other_witness",
        value_name = "BOOL",
        default_value = "false",
        action = ArgAction::Set,
        value_parser = parse_bool_arg
    )]
    pub other_witness: bool,

    /// Sort outputs by amount: ASC or DESC (unsorted if omitted)
    #[arg(long = "sort", value_name = "ASC/DESC", value_parser = parse_sort_arg)]
    pub sort: Option<SortOrder>,

    /// Path to bitcoin core blocks/index LevelDB used to resolve block dates
    /// (default: <datadir>/blocks/index next to chainstate)
    #[arg(long = "blocks_index", value_name = "PATH_TO_BLOCKS_INDEX_DIR")]
    pub blocks_index: Option<PathBuf>,

    /// Network the chainstate belongs to, selects address prefixes
    #[arg(
        long = "network",
        value_name = "NETWORK",
        value_enum,
        default_value = "main"
    )]
    pub network: Network,
}

/// Build the output-type filter from the boolean command-line options.
pub fn get_types(args: &Args) -> TypeFilter {
    TypeFilter {
        p2pkh: args.p2pkh,
        p2sh: args.p2sh,
        p2pk: args.p2pk,
        p2wpkh: args.p2wpkh,
        p2wsh: args.p2wsh,
        p2tr: args.p2tr,
        other_witness: args.other_witness,
    }
}

fn create_writer(path: &Path) -> Result<Writer<BufWriter<File>>> {
    let file = File::create(path)
        .map_err(|e| AppError::new(format!("could not create {}: {}", path.display(), e)))?;
    Ok(WriterBuilder::new()
        .terminator(Terminator::Any(b'\n'))
        .from_writer(BufWriter::new(file)))
}

fn write_header(writer: &mut Writer<BufWriter<File>>) -> Result<()> {
    writer.write_record(CSV_HEADER)?;
    Ok(())
}

fn write_utxo_row(writer: &mut Writer<BufWriter<File>>, row: &UtxoRow) -> Result<()> {
    let height = row.height.to_string();
    let value = row.value.to_string();
    let vout = row.vout.to_string();
    writer.write_record([
        height.as_str(),
        row.date.as_str(),
        row.address.as_str(),
        row.txid.as_str(),
        value.as_str(),
        row.script_type.as_str(),
        vout.as_str(),
        row.script_pubkey.as_str(),
    ])?;
    Ok(())
}

fn finish_writer(mut writer: Writer<BufWriter<File>>) -> Result<()> {
    writer.flush()?;
    Ok(())
}

fn print_unable(stats: ScanStats) {
    eprintln!(
        "\nunable to decode {} transactions",
        stats.not_decoded_count
    );
    eprintln!("totaling {} satoshi", stats.not_decoded_value);
}

/// Run the main export with the parsed command-line arguments.
pub fn run(args: Args) -> Result<()> {
    eprintln!("reading block index for block dates");
    let block_dates = load_block_dates(args.blocks_index.as_deref(), Some(&args.chainstate));
    eprintln!("found dates for {} blocks", block_dates.len());

    // Fail before creating or truncating the output file.
    validate_chainstate(&args.chainstate, args.bitcoin_version)?;
    eprintln!("reading chainstate database");

    let filter = get_types(&args);
    if args.lowmem {
        run_lowmem(&args, filter, &block_dates)
    } else if args.sort.is_some() {
        eprintln!("buffering all rows in memory for --sort");
        run_in_memory_sort(&args, filter, &block_dates)
    } else {
        run_stream(&args, filter, &block_dates)
    }
}

fn run_stream(
    args: &Args,
    filter: TypeFilter,
    block_dates: &std::collections::HashMap<u64, String>,
) -> Result<()> {
    let mut writer = create_writer(&args.out)?;
    write_header(&mut writer)?;

    let mut scanner = parse_ldb(
        &args.chainstate,
        args.bitcoin_version,
        filter,
        block_dates,
        args.network,
        true,
    )?;

    let mut written: u64 = 0;
    for row in scanner.by_ref() {
        let row = row?;
        if row.value == 0 {
            continue;
        }
        write_utxo_row(&mut writer, &row)?;
        written += 1;
        if written.is_multiple_of(1_000_000) {
            eprint!("\rwritten rows: {written}");
            let _ = io::stderr().flush();
        }
    }

    let stats = scanner.stats();
    drop(scanner);
    finish_writer(writer)?;
    print_unable(stats);
    eprintln!("\nwritten {} rows to {}", written, args.out.display());
    Ok(())
}

fn run_in_memory_sort(
    args: &Args,
    filter: TypeFilter,
    block_dates: &std::collections::HashMap<u64, String>,
) -> Result<()> {
    let mut scanner = parse_ldb(
        &args.chainstate,
        args.bitcoin_version,
        filter,
        block_dates,
        args.network,
        true,
    )?;

    let mut rows: Vec<UtxoRow> = Vec::new();
    for row in scanner.by_ref() {
        let row = row?;
        if row.value == 0 {
            continue;
        }
        rows.push(row);
    }
    let stats = scanner.stats();
    drop(scanner);

    match args.sort {
        Some(SortOrder::Asc) => rows.sort_by_key(|a| a.value),
        Some(SortOrder::Desc) => rows.sort_by_key(|a| std::cmp::Reverse(a.value)),
        None => {}
    }

    let mut writer = create_writer(&args.out)?;
    write_header(&mut writer)?;
    let mut written: u64 = 0;
    for row in &rows {
        write_utxo_row(&mut writer, row)?;
        written += 1;
        if written.is_multiple_of(1_000_000) {
            eprint!("\rwritten rows: {written}");
            let _ = io::stderr().flush();
        }
    }
    finish_writer(writer)?;

    print_unable(stats);
    eprintln!("\nwritten {} rows to {}", written, args.out.display());
    Ok(())
}

fn run_lowmem(
    args: &Args,
    filter: TypeFilter,
    block_dates: &std::collections::HashMap<u64, String>,
) -> Result<()> {
    let (db_path, _temp_guard): (PathBuf, Option<TempPath>) = match &args.keep_sqlite {
        Some(path) => (path.clone(), None),
        None => {
            let temp = TempBuilder::new()
                .prefix("btcposbal2csv-")
                .suffix(".sqlite")
                .tempfile()?;
            let guard = temp.into_temp_path();
            let path = guard.to_path_buf();
            (path, Some(guard))
        }
    };

    let mut conn = Connection::open(&db_path).map_err(|e| {
        AppError::new(format!(
            "could not open sqlite database {}: {}",
            db_path.display(),
            e
        ))
    })?;

    conn.execute_batch(
        "DROP TABLE IF EXISTS balance;
         CREATE TABLE balance (
             height BIGINT NOT NULL,
             date TEXT NOT NULL,
             address TEXT NOT NULL,
             txid TEXT NOT NULL,
             amount BIGINT NOT NULL,
             script_type TEXT NOT NULL,
             vout BIGINT NOT NULL,
             script_pubkey TEXT NOT NULL
         );",
    )?;

    let mut scanner = parse_ldb(
        &args.chainstate,
        args.bitcoin_version,
        filter,
        block_dates,
        args.network,
        true,
    )?;

    {
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO balance (height, date, address, txid, amount, script_type, vout, script_pubkey) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for row in scanner.by_ref() {
                let row = row?;
                if row.value == 0 {
                    continue;
                }
                let height = i64::try_from(row.height)
                    .map_err(|_| AppError::new("height does not fit sqlite INTEGER"))?;
                let amount = i64::try_from(row.value)
                    .map_err(|_| AppError::new("amount does not fit sqlite INTEGER"))?;
                let vout = i64::try_from(row.vout)
                    .map_err(|_| AppError::new("vout does not fit sqlite INTEGER"))?;
                stmt.execute(rusqlite::params![
                    height,
                    row.date,
                    row.address,
                    row.txid,
                    amount,
                    row.script_type,
                    vout,
                    row.script_pubkey
                ])?;
            }
        }
        tx.commit()?;
    }
    let stats = scanner.stats();
    drop(scanner);

    let order = match args.sort {
        None => "",
        Some(SortOrder::Asc) => " ORDER BY amount ASC, rowid ASC",
        Some(SortOrder::Desc) => " ORDER BY amount DESC, rowid ASC",
    };
    let sql = format!(
        "SELECT height, date, address, txid, amount, script_type, vout, script_pubkey \
         FROM balance{order}"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut db_rows = stmt.query([])?;

    let mut writer = create_writer(&args.out)?;
    write_header(&mut writer)?;
    let mut written: u64 = 0;
    while let Some(row) = db_rows.next()? {
        let height: i64 = row.get(0)?;
        let date: String = row.get(1)?;
        let address: String = row.get(2)?;
        let txid: String = row.get(3)?;
        let amount: i64 = row.get(4)?;
        let script_type: String = row.get(5)?;
        let vout: i64 = row.get(6)?;
        let script_pubkey: String = row.get(7)?;
        let out_row = UtxoRow {
            height: height as u64,
            date,
            address,
            txid,
            vout: vout as u64,
            value: amount as u64,
            script_type,
            script_pubkey,
        };
        write_utxo_row(&mut writer, &out_row)?;
        written += 1;
        if written.is_multiple_of(1_000_000) {
            eprint!("\rwritten rows: {written}");
            let _ = io::stderr().flush();
        }
    }
    drop(db_rows);
    drop(stmt);
    drop(conn);

    finish_writer(writer)?;
    print_unable(stats);
    eprintln!("\nwritten {} rows to {}", written, args.out.display());
    Ok(())
}

/// Helper for external callers that want to validate a sort string before
/// constructing [`Args`].
pub fn parse_sort(value: &str) -> Result<SortOrder> {
    match parse_sort_arg(value) {
        Ok(order) => Ok(order),
        Err(message) => err(message),
    }
}
