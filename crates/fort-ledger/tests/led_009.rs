//! LED-009: only the exact canonical bytes of a valid entry are accepted. `jcs::is_canonical`
//! judges the byte form; `seal::open` also judges the entry schema (`EntryCore::from_jcs`).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use fort_ledger::{jcs, seal};

fn e1() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/led_001.json");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["e1"]["jcs"].as_str().unwrap().to_owned()
}

#[test]
fn led_009_non_canonical_rejected() {
    // contract: LED-009
    let e1 = e1();
    assert!(jcs::is_canonical(e1.as_bytes()));
    assert!(seal::open(e1.as_bytes()).is_ok());

    // Byte form: refused by both.
    let spaced = e1.replacen("{\"actor\"", "{ \"actor\"", 1);
    let body = e1.strip_suffix(",\"v\":1}").unwrap();
    let reordered = format!("{{\"v\":1,{}}}", &body[1..]);
    for bad in [&spaced, &reordered] {
        assert_ne!(bad, &e1);
        assert!(!jcs::is_canonical(bad.as_bytes()), "{bad}");
        assert!(seal::open(bad.as_bytes()).is_err(), "{bad}");
    }

    // Entry schema: canonical JSON, but not an entry. `null` members are never written
    // (design/04 §2.1) and `taint` is a reserved member rejected in format v1.
    let null_decision = e1.replacen(
        "\"actor\":{\"kind\":\"system\"},",
        "\"actor\":{\"kind\":\"system\"},\"decision\":null,",
        1,
    );
    let unknown_member = e1.replacen(",\"ts\":", ",\"taint\":{},\"ts\":", 1);
    for bad in [&null_decision, &unknown_member] {
        assert_ne!(bad, &e1);
        assert!(jcs::is_canonical(bad.as_bytes()), "{bad}");
        assert!(seal::open(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn led_009_numbers_canonical_and_in_range() {
    // contract: LED-009
    // Floats are allowed (a recorded call's arguments may carry them) when written canonically
    // and within 2^53 - 1 in magnitude.
    assert!(jcs::is_canonical(b"{\"n\":1.5}"));
    assert!(!jcs::is_canonical(b"{\"n\":1e300}"));
    assert!(jcs::is_canonical(b"{\"n\":9007199254740991}"));
    assert!(!jcs::is_canonical(b"{\"n\":9007199254740992}"));
    assert!(!jcs::is_canonical(b"{\"n\":1.0}"));
    assert!(!jcs::is_canonical(b"{\"a\":1,\"a\":1}"));
    assert!(!jcs::is_canonical(b"\xff"));
}

#[test]
fn tool_secret_v1_entry_still_verifies() {
    // contract: LED-009 (a version 1 tool-secret draft left in the outbox by an older binary
    // seals at version 1 and still verifies; the version 2 entry after it seals at version 2 and
    // links to it)
    use fort_core::ledger::{LedgerDraft, LedgerId};
    use serde_json::json;
    let actor =
        json!({"kind": "principal", "principal_id": "01JB2K70000000000000000008", "via": "api"});
    let by = "principal:01JB2K70000000000000000008";
    let draft = |payload: serde_json::Value| -> LedgerDraft {
        let d = json!({"stream_id": "system", "ts": "2026-10-22T09:00:05.250Z", "actor": actor,
                       "kind": "tool_secret_set", "payload": payload});
        serde_json::from_value(d).unwrap()
    };
    let old = draft(json!({"name": "kube-token", "version": 1, "by": by}));
    let new = draft(
        json!({"project_id": "01JB2K70000000000000000P01", "name": "kube-token",
                           "version": 2, "by": by}),
    );
    let id = LedgerId::parse_upper("01JB2K00000000000000000000").unwrap();
    let mut heads = seal::StreamHeads::new(id, 1);
    let (first, _) = seal::seal(&mut heads, old.into_record(None)).unwrap();
    let (second, _) = seal::seal(&mut heads, new.into_record(None)).unwrap();
    for (entry, version) in [(&first, 1), (&second, 2)] {
        let opened = seal::open(&entry.jcs).unwrap();
        assert_eq!(
            (opened.core.payload_version, opened.hash),
            (version, entry.hash)
        );
    }
    assert_eq!(second.core.prev_hash, first.hash);
}
