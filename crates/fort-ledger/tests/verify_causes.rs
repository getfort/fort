//! The offline verifier over every `redeploy_requested` cause (M26a; LED-009): the cause
//! `runtime_upgraded` is additive, so entries written with the older causes still parse and a
//! chain mixing them verifies (coordinator decision on #442, comment 7193278865).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "support/export.rs"]
#[allow(dead_code, reason = "shared support; this binary uses part of it")]
mod export;
#[path = "support/files.rs"]
#[allow(dead_code, reason = "shared support; this binary uses part of it")]
mod files;

use export::{AGENT, Export, TestLedger, public_key};
use fort_ledger::verify::{Severity, VerifyReport, verify_tar_bytes};
use serde_json::json;

fn run(e: &Export) -> VerifyReport {
    verify_tar_bytes(&e.tar().0, &[public_key()], None).unwrap()
}

fn errors(r: &VerifyReport) -> Vec<String> {
    r.findings()
        .iter()
        .filter(|f| f.severity() <= Severity::Error)
        .map(|f| f.code.clone())
        .collect()
}

fn redeploy(cause: &str) -> serde_json::Value {
    json!({
        "actor": {"kind": "system"},
        "kind": "redeploy_requested",
        "payload": {"generation": 3,
            "bundle_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "intent_hash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "op_id": "0f8fad5b-d9cb-469f-a165-70867728950e",
            "sandbox_id": "sbx-7f3a", "cause": cause},
    })
}

#[test]
fn verify_accepts_every_redeploy_cause() {
    // contract: LED-009
    let mut l = TestLedger::earlier(1);
    for cause in [
        "static_changed",
        "providers_drift",
        "image_drift",
        "restart_recreate",
        "runtime_upgraded",
    ] {
        l.push(AGENT, redeploy(cause));
    }
    l.checkpoint(AGENT);
    let r = run(&l.export());
    assert!(r.is_valid(), "{:?}", errors(&r));
    assert!(errors(&r).is_empty());
    // An unknown cause is not a v1 entry.
    let mut bad = TestLedger::earlier(1);
    bad.push_raw(AGENT, redeploy("runtime_changed"));
    bad.checkpoint(AGENT);
    assert!(!errors(&run(&bad.export())).is_empty());
}
