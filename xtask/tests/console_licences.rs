//! The npm licence allowlist of `cargo xtask console check` (design/17 §2.5, the npm
//! equivalent of `deny.toml`).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::strings;
use xtask::console::licences::{check_licences, licence_allowed};

#[test]
fn licence_expressions() {
    for ok in [
        "MIT",
        "Apache-2.0",
        "ISC",
        "BSD-3-Clause",
        "(MIT OR GPL-3.0)",
        "MIT OR GPL-3.0-only",
        "0BSD",
        "(Apache-2.0 AND BSD-3-Clause)",
        "MIT AND ISC",
    ] {
        assert!(licence_allowed(ok), "{ok}");
    }
    for bad in [
        "GPL-3.0",
        "MIT AND GPL-3.0",
        "MIT AND (ISC OR GPL-3.0)",
        "Apache-2.0 WITH LLVM-exception",
        "UNLICENSED",
        "Unknown",
        "",
        "SEE LICENSE IN x",
        "(GPL-2.0 OR AGPL-3.0)",
    ] {
        assert!(!licence_allowed(bad), "{bad}");
    }
}

#[test]
fn licence_report_from_pnpm_json() {
    let json = r#"{
      "MIT": [{"name": "react", "versions": ["19.3.1"], "license": "MIT"}],
      "GPL-3.0": [{"name": "bad-pkg", "versions": ["1.0.0", "1.0.1"], "license": "GPL-3.0"}],
      "Unknown": [{"name": "mystery", "versions": ["0.1.0"], "license": "Unknown"}]
    }"#;
    assert_eq!(
        strings(&check_licences(json).unwrap()),
        [
            "CONSOLE: bad-pkg@1.0.0, 1.0.1: licence GPL-3.0 is not on the allowlist (xtask/src/console/licences.rs)",
            "CONSOLE: mystery@0.1.0: licence Unknown is not on the allowlist (xtask/src/console/licences.rs)",
        ]
    );
    assert!(check_licences("not json").is_err());
    // An empty report fails closed: the console always has runtime packages.
    assert!(check_licences("{}").is_err());
    assert!(check_licences(r#"{"MIT": []}"#).is_err());
}
