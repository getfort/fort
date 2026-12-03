//! `bundle_applied` at payload versions 1 and 2 (SPA-545): the shape is chosen by the entry's
//! `payload_version`, in a sealed entry and in an outbox draft (LED-009).

use serde_json::{Value, json};

use crate::ledger::{EntryCore, LedgerDraft};
use crate::ledger_payload::{BundleAppliedBody, EntryBody};

const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn v1_payload() -> Value {
    json!({
        "bundle_hash": HASH,
        "schema_version": 1,
        "engine_id": "cedar@4.14.0",
        "diff": {"projects_added": [], "projects_removed": [], "agents_added": [],
                 "agents_changed": [], "agents_removed": [], "tools_added": [],
                 "tools_changed": [], "tools_removed": []},
    })
}

fn authorised_by() -> Value {
    json!({
        "kind": "preapproval",
        "principal": "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH",
        "method": "oidc_device",
        "idp_iss": "https://idp.example",
        "auth_time": "2026-10-22T09:00:00.000Z",
        "step_up_ref": "oidc:01JB8Z5Q3W4X6Y7Z8A9BCDEFGH:0123456789abcdef",
    })
}

fn v2_payload(with: bool) -> Value {
    let mut p = v1_payload();
    if with {
        p["authorised_by"] = authorised_by();
    }
    p
}

fn entry(version: u16, payload: &Value) -> Vec<u8> {
    serde_jcs::to_vec(&json!({
        "v": 1,
        "payload_version": version,
        "stream_id": "system",
        "seq": 1,
        "ts": "2026-10-22T09:00:05.300Z",
        "prev_hash": "0".repeat(64),
        "actor": {"kind": "break_glass", "uid": 0},
        "kind": "bundle_applied",
        "payload": payload,
    }))
    .unwrap()
}

fn draft(payload: &Value) -> String {
    json!({
        "stream_id": "system",
        "ts": "2026-10-22T09:00:05.300Z",
        "actor": {"kind": "break_glass", "uid": 0},
        "kind": "bundle_applied",
        "payload": payload,
    })
    .to_string()
}

fn version_of(core: &EntryCore) -> u16 {
    core.body.payload_version()
}

// contract: LED-009
#[test]
fn led_009_bundle_applied_old_version_still_parses() {
    // A version-1 entry as every install has written them to date: it parses as version 1,
    // reports version 1 and reproduces byte for byte (so it keeps verifying).
    let bytes = entry(1, &v1_payload());
    let core = EntryCore::from_jcs(&bytes).unwrap();
    assert_eq!(version_of(&core), 1);
    assert_eq!(core.payload_version, 1);
    assert!(matches!(
        core.body,
        EntryBody::BundleApplied(BundleAppliedBody::V1(_))
    ));
    assert_eq!(serde_jcs::to_vec(&core).unwrap(), bytes);
}

// contract: LED-009
#[test]
fn led_009_bundle_applied_v2_with_and_without_authorised_by() {
    for with in [false, true] {
        let bytes = entry(2, &v2_payload(with));
        let core = EntryCore::from_jcs(&bytes).unwrap();
        assert_eq!(version_of(&core), 2, "with = {with}");
        assert_eq!(serde_jcs::to_vec(&core).unwrap(), bytes, "with = {with}");
        let EntryBody::BundleApplied(body) = &core.body else {
            panic!("kind");
        };
        assert_eq!(body.authorised_by().is_some(), with);
    }
}

// contract: LED-009
#[test]
fn led_009_bundle_applied_version_and_body_mismatch_is_refused() {
    // Version 1 admits only the old fields.
    assert!(EntryCore::from_jcs(&entry(1, &v2_payload(true))).is_err());
    // Other versions are refused whatever the body.
    assert!(EntryCore::from_jcs(&entry(0, &v1_payload())).is_err());
    assert!(EntryCore::from_jcs(&entry(3, &v2_payload(false))).is_err());
    // A body that does not parse at its version is refused.
    let mut broken = v2_payload(true);
    broken["authorised_by"]["kind"] = json!("nobody");
    assert!(EntryCore::from_jcs(&entry(2, &broken)).is_err());
    let mut extra = v2_payload(false);
    extra["unknown"] = json!(1);
    assert!(EntryCore::from_jcs(&entry(2, &extra)).is_err());
}

// contract: LED-009
#[test]
fn led_009_bundle_applied_draft_decodes_by_the_stored_version() {
    // A version-1 draft written before the upgrade keeps version 1 …
    let old = LedgerDraft::from_stored(&draft(&v1_payload()), 1).unwrap();
    assert_eq!(old.body().payload_version(), 1);
    // … a new one is version 2, with or without `authorised_by` …
    for with in [false, true] {
        let new = LedgerDraft::from_stored(&draft(&v2_payload(with)), 2).unwrap();
        assert_eq!(new.body().payload_version(), 2, "with = {with}");
    }
    // … a stored version that does not fit the body, or is unknown, is refused …
    assert!(LedgerDraft::from_stored(&draft(&v2_payload(true)), 1).is_err());
    assert!(LedgerDraft::from_stored(&draft(&v1_payload()), 3).is_err());
    // … and the plain decode (no version known) reads the V2 shape, which holds V1's.
    let plain: LedgerDraft = serde_json::from_str(&draft(&v1_payload())).unwrap();
    assert_eq!(plain.body().payload_version(), 2);
}

// contract: LED-009
#[test]
fn led_009_other_kinds_follow_their_own_version() {
    let recompiled = json!({
        "stream_id": "system",
        "ts": "2026-10-22T09:00:05.300Z",
        "actor": {"kind": "system"},
        "kind": "bundle_recompiled",
        "payload": {"bundle_hash": HASH, "old_ir_hash": "1".repeat(64),
                    "new_ir_hash": "2".repeat(64), "compiler_version": "fort-warden-policy@0.1.0"},
    })
    .to_string();
    assert!(LedgerDraft::from_stored(&recompiled, 1).is_ok());
    assert!(LedgerDraft::from_stored(&recompiled, 2).is_err());
}
