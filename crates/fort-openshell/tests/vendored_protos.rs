//! The vendored protos are exactly OpenShell v0.1.9's (commit ce58cf8, `third_party/openshell/NOTICE`):
//! every file in `proto/` must match `third_party/openshell/SHA256SUMS`, taken from upstream.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};

#[test]
fn vendored_protos_match_upstream_v0_1_9() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/openshell");
    let sums = fs::read_to_string(root.join("SHA256SUMS")).unwrap();
    let mut pinned: Vec<(&str, &str)> = sums
        .lines()
        .map(|l| l.split_once("  ").map(|(sum, name)| (name, sum)).unwrap())
        .collect();
    pinned.sort_unstable();
    let mut found: Vec<String> = fs::read_dir(root.join("proto"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    found.sort();
    assert_eq!(found, pinned.iter().map(|(n, _)| *n).collect::<Vec<_>>());
    for (name, want) in pinned {
        let digest = Sha256::digest(fs::read(root.join("proto").join(name)).unwrap());
        let got = digest.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
        assert_eq!(got, want, "{name} differs from upstream");
    }
}
