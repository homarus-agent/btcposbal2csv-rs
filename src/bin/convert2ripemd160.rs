use std::fs::File;
use std::io::{self, BufReader, BufWriter, Write};
use std::path::PathBuf;

use clap::Parser;

use btcposbal2csv::convert::convert_csv;

/// Read a CSV file with a BTC address column, append its RIPEMD-160 /
/// witness-program hex representation as a new `ripemd` column, and write the
/// result to stdout.
#[derive(Debug, Parser)]
#[command(
    name = "convert2ripemd160",
    version,
    about = "Read csv file with btc address and append its hash160 / witness program as hex"
)]
struct ConvertArgs {
    /// Path to csv file with btc address (usually output of btcposbal2csv)
    #[arg(value_name = "csv file")]
    csvin: PathBuf,
}

fn main() {
    let args = ConvertArgs::parse();
    let file = match File::open(&args.csvin) {
        Ok(file) => file,
        Err(e) => {
            eprintln!("error: could not open {}: {e}", args.csvin.display());
            std::process::exit(1);
        }
    };

    let stdout = io::stdout();
    let stderr = io::stderr();
    let result = convert_csv(
        BufReader::new(file),
        BufWriter::new(stdout.lock()),
        stderr.lock(),
    );
    if let Err(e) = result {
        let _ = writeln!(io::stderr(), "error: {e}");
        std::process::exit(1);
    }
}
