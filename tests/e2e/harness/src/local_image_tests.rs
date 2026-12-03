#![allow(clippy::unwrap_used)]

use std::str::FromStr;

use fort_core::policy_ir::ImageRef;

use super::*;

const DIGEST: &str = "sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70";

#[test]
fn pinned_local_references_parse_as_image_refs() {
    // Every image a suite builds, pinned the way staging pins it, is a valid ImageRef (the
    // release manifest and bundle validation both use it; `fort-e2e/<name>@…` alone is refused).
    for name in ["probe", "driver", "tool", "agent"] {
        let pinned = pinned(name, DIGEST);
        let parsed = ImageRef::from_str(&pinned).unwrap();
        assert_eq!(parsed.reference(), format!("localhost/fort-e2e/{name}"));
    }
    assert!(ImageRef::from_str(&format!("fort-e2e/probe@{DIGEST}")).is_err());
    assert_eq!(tag("probe"), "localhost/fort-e2e/probe:local");
}
