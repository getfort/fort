use super::runtime_stop_codec::*;
use crate::types::*;
use fort_core::runtime::{OpId, SandboxName, SandboxRef, WorkspaceRef};
use fort_core::{AgentId, Generation, SandboxId};
use serde_json::Value;

pub(super) fn context() -> StopContextV1 {
    StopContextV1 {
        lifetime: OpId::from_random([1; 16]),
        target: StopTargetIdentity {
            agent: AgentId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            generation: Generation::FIRST,
            sandbox: SandboxRef {
                workspace: WorkspaceRef::new("proj").unwrap(),
                name: SandboxName::new("aaaaaaaaaaaaaaaaaaa").unwrap(),
                id: Some(SandboxId::new("original").unwrap()),
            },
            origin: StopOrigin::Discovered,
            probe: None,
            agent_row: false,
        },
        owner: StopOwner::Restriction {
            episode: u64::MAX,
            observation: u64::MAX,
            cause: RestrictionStopCause::Switch { stop: None },
        },
        evidence: None,
    }
}

#[test]
fn rtm_011_strict_context_roundtrip_preserves_all_epoch_bits() {
    // contract: RTM-011
    let c = context();
    let raw = encode_context(&c).unwrap();
    assert_eq!(decode_context(&raw), Ok(c));
}

#[test]
fn enf_011_context_rejects_unknown_missing_and_duplicate_fields() {
    // contract: ENF-011
    let raw = encode_context(&context()).unwrap();
    let original: Value = serde_json::from_str(&raw).unwrap();
    let mut mutations = Vec::new();
    let mut v = original.clone();
    v["version"] = 2.into();
    mutations.push(v);
    let mut v = original.clone();
    v["unexpected"] = true.into();
    mutations.push(v);
    let mut v = original.clone();
    v["target"]["id"] = Value::Null;
    mutations.push(v);
    let mut v = original.clone();
    v["owner"]["kind"] = "new_owner".into();
    mutations.push(v);
    let mut v = original;
    v["target"]["origin"]["kind"] = "unknown".into();
    mutations.push(v);
    for v in mutations {
        let raw = serde_jcs::to_string(&v).unwrap();
        assert!(decode_context(&raw).is_err());
    }
    let duplicate = raw.replacen('{', "{\"version\":1,", 1);
    assert!(decode_context(&duplicate).is_err());
}

#[test]
fn rtm_011_settlement_never_labels_cancellation_a_returned_answer() {
    // contract: RTM-011
    let mut s = StopSettlementV1 {
        outcome: OpOutcome::Failed("answer_lost".to_owned()),
        basis: StopSettlementBasis::CallInterrupted,
        returned: None,
        return_pending: false,
    };
    assert_eq!(
        decode_settlement(&encode_settlement(&s).unwrap()),
        Ok(s.clone())
    );
    s.returned = Some(OpOutcome::Succeeded);
    assert!(encode_settlement(&s).is_err());
    s.basis = StopSettlementBasis::RpcReturned;
    assert!(encode_settlement(&s).is_err());
    s.outcome = OpOutcome::Succeeded;
    s.return_pending = true;
    assert!(encode_settlement(&s).is_err());
}

#[test]
fn rtm_011_non_worker_owner_roundtrips_each_purpose_and_rejects_unknown_ones() {
    // contract: RTM-011
    let run = fort_core::runtime::ApplyId::from_ulid(ulid::Ulid::from_parts(9, 9));
    for purpose in [
        NonWorkerStopPurpose::OrphanQuarantine,
        NonWorkerStopPurpose::ProbeAbsentRun { run },
    ] {
        for predecessor in [None, Some(OpId::from_random([7; 16]))] {
            let c = StopContextV1 {
                owner: StopOwner::NonWorker {
                    purpose,
                    predecessor,
                },
                ..context()
            };
            let raw = encode_context(&c).unwrap();
            assert_eq!(decode_context(&raw), Ok(c));
        }
    }
    let c = StopContextV1 {
        owner: StopOwner::NonWorker {
            purpose: NonWorkerStopPurpose::OrphanQuarantine,
            predecessor: None,
        },
        ..context()
    };
    let raw = encode_context(&c).unwrap();
    let mut v: Value = serde_json::from_str(&raw).unwrap();
    v["owner"]["purpose"] = Value::String("something_else".into());
    let tampered = serde_jcs::to_string(&v).unwrap();
    assert_eq!(decode_context(&tampered), Err(crate::StoreError::Corrupt));
    v["owner"]["purpose"] = Value::String("orphan_quarantine".into());
    v["owner"]["extra"] = Value::Null;
    let tampered = serde_jcs::to_string(&v).unwrap();
    assert_eq!(decode_context(&tampered), Err(crate::StoreError::Corrupt));
}

#[test]
fn rtm_011_every_worker_purpose_roundtrips_including_the_drift_hold() {
    // contract: RTM-011
    for purpose in [
        WorkerStopPurpose::PlannerStop,
        WorkerStopPurpose::StopBeforeStart,
        WorkerStopPurpose::Removal,
        WorkerStopPurpose::BindCleanup,
        WorkerStopPurpose::ConfirmStopped,
        WorkerStopPurpose::DriftHold,
        WorkerStopPurpose::RuntimeUpgrade,
    ] {
        let c = StopContextV1 {
            owner: StopOwner::Worker {
                purpose,
                predecessor: None,
            },
            ..context()
        };
        let raw = encode_context(&c).unwrap();
        assert_eq!(decode_context(&raw), Ok(c));
    }
}

fn unnamed() -> StopContextV2 {
    StopContextV2 {
        lifetime: OpId::from_random([1; 16]),
        target: UnnamedStopTarget {
            sandbox: SandboxRef {
                workspace: WorkspaceRef::new("proj").unwrap(),
                name: SandboxName::new("aaaaaaaaaaaaaaaaaaa").unwrap(),
                id: Some(SandboxId::new("original").unwrap()),
            },
            labels_digest: [9; 32],
            probe: None,
        },
        owner: StopOwner::NonWorker {
            purpose: NonWorkerStopPurpose::OrphanQuarantine,
            predecessor: Some(OpId::from_random([2; 16])),
        },
    }
}

#[test]
fn rtm_011_version_two_context_roundtrips_and_only_the_context_decoder_reads_it() {
    // contract: RTM-011
    let c = unnamed();
    let raw = encode_context_v2(&c).unwrap();
    assert!(matches!(decode_stored(&raw), Ok(Stored::Unnamed(got)) if got == c));
    // A version-one row still reads through the same decoder, byte for byte.
    let v1 = context();
    let raw1 = encode_context(&v1).unwrap();
    assert!(matches!(decode_stored(&raw1), Ok(Stored::Named(got)) if got == v1));
    // The strict version-one decoders never read a version-two envelope.
    assert_eq!(decode_context(&raw), Err(crate::StoreError::Corrupt));
    assert!(decode_settlement(&raw).is_err());
}

#[test]
fn rtm_011_version_two_rejects_a_wrong_owner_unknown_versions_and_stray_fields() {
    // contract: RTM-011
    let raw = encode_context_v2(&unnamed()).unwrap();
    let mut v: Value = serde_json::from_str(&raw).unwrap();
    let canon = |v: &Value| serde_jcs::to_string(v).unwrap();
    v["version"] = Value::from(3);
    assert!(decode_stored(&canon(&v)).is_err(), "an unknown version");
    v["version"] = Value::from(2);
    v["owner"] = serde_json::json!({"kind":"worker","purpose":"removal","predecessor":null});
    assert!(
        decode_stored(&canon(&v)).is_err(),
        "a v2 context owned by a worker"
    );
    let mut v: Value = serde_json::from_str(&raw).unwrap();
    v["target"]["agent"] = Value::Null;
    assert!(decode_stored(&canon(&v)).is_err(), "a stray field");
    let mut bad = unnamed();
    bad.owner = StopOwner::Worker {
        purpose: WorkerStopPurpose::Removal,
        predecessor: None,
    };
    assert!(
        encode_context_v2(&bad).is_err(),
        "never written with another owner"
    );
}
