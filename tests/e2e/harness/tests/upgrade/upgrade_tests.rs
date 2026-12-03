//! The upgrade suite's pure helpers, run by plain `cargo test` (no machine needed).

use std::collections::BTreeMap;

use crate::steps::{Link, chain_breaks, generation, heads, parse_link, pinned_supervisor};

fn link(stream: &str, seq: u64, prev: &str, hash: &str) -> Link {
    Link {
        stream: stream.to_owned(),
        seq,
        prev_hash: prev.to_owned(),
        hash: hash.to_owned(),
    }
}

#[test]
fn upgrade_parses_export_lines() {
    let line =
        r#"{"entry":{"stream_id":"agent:a","seq":3,"prev_hash":"p2","kind":"x"},"hash":"h3"}"#;
    assert_eq!(parse_link(line).unwrap(), link("agent:a", 3, "p2", "h3"));
    assert!(parse_link(r#"{"entry":{"seq":3},"hash":"h"}"#).is_err());
}

#[test]
fn upgrade_heads_are_each_streams_last_entry() {
    let links = [
        link("s", 1, "g", "h1"),
        link("s", 2, "h1", "h2"),
        link("t", 1, "g", "t1"),
    ];
    let want = BTreeMap::from([
        ("s".to_owned(), (2, "h2".to_owned())),
        ("t".to_owned(), (1, "t1".to_owned())),
    ]);
    assert_eq!(heads(&links), want);
}

#[test]
fn upgrade_chain_breaks_found() {
    let before = BTreeMap::from([("s".to_owned(), (2, "h2".to_owned()))]);
    let grow = ["s".to_owned()];
    let kept = [link("s", 2, "h1", "h2"), link("s", 3, "h2", "h3")];
    assert!(chain_breaks(&before, &kept, &grow).is_empty());
    // A stream that gained nothing is fine unless it had to.
    assert!(chain_breaks(&before, &kept[..1], &[]).is_empty());
    assert_eq!(chain_breaks(&before, &kept[..1], &grow).len(), 1);
    let unchained = [link("s", 2, "h1", "h2"), link("s", 3, "other", "h3")];
    assert_eq!(chain_breaks(&before, &unchained, &grow).len(), 1);
    let rewritten = [link("s", 2, "h1", "x"), link("s", 3, "x", "h3")];
    assert_eq!(chain_breaks(&before, &rewritten, &grow).len(), 2);
    assert_eq!(chain_breaks(&before, &[], &[]).len(), 1, "a lost head");
}

#[test]
fn upgrade_reads_the_pinned_supervisor() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let text = std::fs::read_to_string(root.join("crates/fort-config/src/manifest.rs")).unwrap();
    let pin = pinned_supervisor(&text).unwrap();
    assert!(pin.contains("/supervisor@sha256:"), "{pin}");
    assert_eq!(pin.rsplit_once("@sha256:").unwrap().1.len(), 64);
}

#[test]
fn upgrade_reads_the_nested_generation() {
    // `fort agent get --json` nests the agent; the generation is a number or a string.
    let nested = serde_json::json!({"agent": {"name": "a", "generation": 3}});
    assert_eq!(generation(&nested).unwrap(), 3);
    let text = serde_json::json!({"agent": {"generation": "4"}});
    assert_eq!(generation(&text).unwrap(), 4);
    assert!(generation(&serde_json::json!({"agent": {}})).is_err());
}
