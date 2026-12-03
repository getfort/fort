//! `cargo xtask check-query-metadata`'s live checker (SPA-484, ARC-010). xtask inventories the
//! store's query macros and runs the ignored [`live`] test with the inventory on stdin; every
//! problem it finds is printed on a line starting `query-metadata: ` and fails the test. The
//! checker's own tests run with the store's.

#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "describes inventoried literal SQL on fresh in-memory databases (ARC-010 tests allowance)"
)]

use std::io::Read as _;
use std::path::PathBuf;

#[path = "query_metadata/compare.rs"]
mod compare;
#[path = "query_metadata/inventory.rs"]
mod inventory;
#[path = "query_metadata/tests.rs"]
mod tests;

/// The checkout to check and where review candidates go, set by xtask.
const ROOT: &str = "FORT_QUERY_METADATA_ROOT";
const OUT: &str = "FORT_QUERY_METADATA_OUT";
/// `1` for `cargo xtask check-query-metadata --bootstrap` ([`compare::Mode::Bootstrap`]).
const BOOTSTRAP: &str = "FORT_QUERY_METADATA_BOOTSTRAP";

/// The live check of the checkout at `$FORT_QUERY_METADATA_ROOT`, the inventory on stdin.
#[tokio::test(flavor = "current_thread")]
#[ignore = "run by `cargo xtask check-query-metadata`, which supplies the inventory"]
async fn live() {
    let errors = match (std::env::var_os(ROOT), std::env::var_os(OUT)) {
        (Some(root), Some(out)) if PathBuf::from(&root).is_absolute() => {
            let mut text = String::new();
            match std::io::stdin().read_to_string(&mut text) {
                Ok(_) => {
                    let mode = if std::env::var_os(BOOTSTRAP).is_some_and(|v| v == "1") {
                        compare::Mode::Bootstrap
                    } else {
                        compare::Mode::Check
                    };
                    compare::check(&PathBuf::from(root), &text, &PathBuf::from(out), mode).await
                }
                Err(e) => vec![format!("reading the inventory: {e}")],
            }
        }
        _ => vec![format!("set {ROOT} (an absolute checkout) and {OUT}")],
    };
    for error in &errors {
        eprintln!("query-metadata: {error}");
    }
    assert!(
        errors.is_empty(),
        "{} query metadata problem(s)",
        errors.len()
    );
}
