//! Opening Bitcoin Core LevelDB directories with the pure-Rust `rusty-leveldb`.

use std::path::Path;

use rusty_leveldb::{Options, DB};

use crate::error::{err, Result};

/// Return true when `path` looks like an existing LevelDB directory.
///
/// Checking for `CURRENT` before opening prevents `rusty-leveldb` (or any
/// other implementation) from silently creating a new empty database at a
/// mistyped path.
pub fn is_leveldb_dir(path: &Path) -> bool {
    path.is_dir() && path.join("CURRENT").is_file()
}

/// Open an existing LevelDB directory, never creating a new database.
///
/// The database is opened read-write because the LevelDB format requires
/// recovery of log files and lock handling. Stop Bitcoin Core before running
/// this utility against a live chainstate. `rusty-leveldb` may recover L0
/// tables or rewrite metadata, just like opening with `plyvel` can.
pub fn open_existing(path: &Path) -> Result<DB> {
    if !is_leveldb_dir(path) {
        return err(format!("not a chainstate LevelDB: {}", path.display()));
    }
    let opt = Options {
        create_if_missing: false,
        ..Default::default()
    };
    DB::open(path, opt).map_err(|e| {
        crate::error::AppError::new(format!("could not open LevelDB {}: {}", path.display(), e))
    })
}
