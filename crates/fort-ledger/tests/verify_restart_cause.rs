//! SPA-640: `sandbox_restart_after_gateway` gained the cause `supervisor_exited` (row 17d). An
//! agent stream holding entries with the two older causes and the new one still verifies, and
//! an unknown cause is still refused.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::indexing_slicing, dead_code)]

#[path = "support/export.rs"]
mod export;
#[path = "support/files.rs"]
mod files;

use export::{AGENT, TestLedger, public_key};
use fort_ledger::verify::verify_tar_bytes;
use serde_json::{Value, json};

const BUNDLE: &str = "aa9f93d00149377b6d1ec8d2e35cb6b67f13751e52f9cbccc0109972efa4bcc0";

fn restart(cause: &str) -> Value {
    json!({
        "actor": {"kind": "system"},
        "kind": "sandbox_restart_after_gateway",
        "payload": {
            "generation": 1,
            "bundle_hash": BUNDLE,
            "intent_hash": BUNDLE,
            "sandbox_id": "sbx-7f3a",
            "cause": cause,
        },
    })
}

fn ledger(causes: &[&str]) -> TestLedger {
    let mut l = TestLedger::earlier(1);
    for c in causes {
        l.push(AGENT, restart(c));
    }
    l.checkpoint(AGENT);
    l
}

// contract: LED-009 (the new cause is additive: older entries still parse, the chain verifies)
#[test]
fn led_009_restart_causes_old_and_new_verify() {
    let l = ledger(&[
        "gateway_restart",
        "gateway_extension_auth",
        "supervisor_exited",
    ]);
    let r = verify_tar_bytes(&l.export().tar().0, &[public_key()], None).unwrap();
    assert!(r.is_valid(), "{r:?}");
}

// contract: LED-009 (a cause outside the list is still refused)
#[test]
fn led_009_unknown_restart_cause_is_refused() {
    let mut l = TestLedger::earlier(1);
    l.push_raw(AGENT, restart("clock_step"));
    l.checkpoint(AGENT);
    let r = verify_tar_bytes(&l.export().tar().0, &[public_key()], None).unwrap();
    assert!(!r.is_valid(), "{r:?}");
}
