//! Argument parsing tests, ported from the Python CLI tests.

use btcposbal2csv::address::Network;
use btcposbal2csv::cli::{get_types, str2bool, Args, SortOrder};
use btcposbal2csv::TypeFilter;
use clap::Parser;

fn parse(args: &[&str]) -> Result<Args, clap::Error> {
    Args::try_parse_from(std::iter::once("prog").chain(args.iter().copied()))
}

#[test]
fn bool_parsing_is_permissive() {
    for value in ["1", "true", "YES", " y ", "t"] {
        assert!(str2bool(value), "{value:?}");
    }
    for value in ["0", "false", "no", "n", "random", ""] {
        assert!(!str2bool(value), "{value:?}");
    }
}

#[test]
fn defaults() {
    let args = parse(&["chainstate", "out.csv"]).unwrap();
    assert_eq!(args.network, Network::Main);
    assert_eq!(args.bitcoin_version, 0.15);
    assert_eq!(args.sort, None);
    assert!(!args.lowmem);
    assert_eq!(args.keep_sqlite, None);
    assert_eq!(args.blocks_index, None);
    assert_eq!(get_types(&args), TypeFilter::default());
    assert!(get_types(&args).p2pkh);
    assert!(get_types(&args).p2sh);
    assert!(!get_types(&args).p2pk);
    assert!(get_types(&args).p2wpkh);
    assert!(get_types(&args).p2wsh);
    assert!(get_types(&args).p2tr);
    assert!(!get_types(&args).other_witness);
}

#[test]
fn explicit_type_flags() {
    let args = parse(&[
        "chainstate",
        "out.csv",
        "--P2PKH",
        "0",
        "--P2PK",
        "True",
        "--other_witness",
        "yes",
        "--P2WPKH",
        "no",
    ])
    .unwrap();
    let types = get_types(&args);
    assert!(!types.p2pkh);
    assert!(types.p2pk);
    assert!(types.other_witness);
    assert!(!types.p2wpkh);
    assert!(types.p2wsh);
    assert!(types.p2tr);
}

#[test]
fn sort_and_sqlite_options() {
    let args = parse(&[
        "chainstate",
        "out.csv",
        "--sort",
        "DESC",
        "--lowmem",
        "--keep_sqlite",
        "db.sqlite",
    ])
    .unwrap();
    assert_eq!(args.sort, Some(SortOrder::Desc));
    assert!(args.lowmem);
    assert_eq!(
        args.keep_sqlite.as_deref(),
        Some(std::path::Path::new("db.sqlite"))
    );

    let args = parse(&["chainstate", "out.csv", "--sort", "ASC"]).unwrap();
    assert_eq!(args.sort, Some(SortOrder::Asc));
}

#[test]
fn bad_sort_is_rejected() {
    let err = parse(&["chainstate", "out.csv", "--sort", "up"]).unwrap_err();
    assert_eq!(err.exit_code(), 2);
    let err = parse(&["chainstate", "out.csv", "--sort", "asc"]).unwrap_err();
    assert_eq!(err.exit_code(), 2);
}

#[test]
fn keep_sqlite_requires_lowmem() {
    let err = parse(&["chainstate", "out.csv", "--keep_sqlite", "db.sqlite"]).unwrap_err();
    assert_eq!(err.exit_code(), 2);
}

#[test]
fn network_choices() {
    assert_eq!(
        parse(&["chainstate", "out.csv", "--network", "test"])
            .unwrap()
            .network,
        Network::Test
    );
    assert_eq!(
        parse(&["chainstate", "out.csv", "--network", "regtest"])
            .unwrap()
            .network,
        Network::Regtest
    );
    let err = parse(&["chainstate", "out.csv", "--network", "bogus"]).unwrap_err();
    assert_eq!(err.exit_code(), 2);
}

#[test]
fn bitcoin_version_validation() {
    assert_eq!(
        parse(&["chainstate", "out.csv", "--bitcoin_version", "0.14"])
            .unwrap()
            .bitcoin_version,
        0.14
    );
    assert_eq!(
        parse(&["chainstate", "out.csv", "--bitcoin_version", "0.08"])
            .unwrap()
            .bitcoin_version,
        0.08
    );
    for bad in ["0.07", "abc", "nan", "inf"] {
        let err = parse(&["chainstate", "out.csv", "--bitcoin_version", bad]).unwrap_err();
        assert_eq!(err.exit_code(), 2, "{bad}");
    }
}
