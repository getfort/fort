//! A recovery-only envelope cannot decode as owned dispatch context.
use super::runtime_stop_codec::{
    decode_target, done, map, optional, parsed, read, take, target_value, text, uint, write,
};
use crate::StoreError;
use crate::types::{
    LegacyStopObservationV1, LegacyStopPostcondition, OpKind, OpState, RuntimeOp,
    StopEvidenceIdentity, TimestampMs,
};
use fort_core::{Generation, ledger::Hash32};
use serde_json::{Value, json};
type Res<T> = Result<T, StoreError>;

pub(super) fn encode(o: &LegacyStopObservationV1) -> Res<String> {
    let r = &o.original;
    let (kind, at) = match o.postcondition {
        LegacyStopPostcondition::ObservedStopped { at } => ("stopped", at),
        LegacyStopPostcondition::ObservedAbsent { at } => ("absent", at),
    };
    write(
        &json!({"version":1,"original":{"id":r.id,"org":r.org_id,"kind":r.kind.as_str(),
        "agent":r.agent_id,"project":r.project_id,"generation":r.generation,"target":r.target,
        "digest":Hash32::from_bytes(r.payload_digest),"state":r.state.as_str(),"attempts":r.attempts,
        "last_error":r.last_error,"created":r.created_at.as_millis(),"updated":r.updated_at.as_millis()},
        "target":target_value(&o.target),"mapping_created":o.mapping_created_at.as_millis(),
        "evidence":{"bundle":o.evidence.bundle_hash,"intent":o.evidence.intent_hash},
        "postcondition":{"kind":kind,"at":at.as_millis()}}),
    )
}
fn timestamp(v: &Value) -> Res<TimestampMs> {
    v.as_i64()
        .map(TimestampMs::from_millis)
        .ok_or(StoreError::Corrupt)
}
pub(super) fn decode(raw: &str) -> Res<LegacyStopObservationV1> {
    let mut m = read(raw)?;
    let original = decode_original(take(&mut m, "original")?)?;
    let target = decode_target(take(&mut m, "target")?)?;
    let mapping_created_at = timestamp(&take(&mut m, "mapping_created")?)?;
    let mut e = map(take(&mut m, "evidence")?)?;
    let evidence = StopEvidenceIdentity {
        bundle_hash: parsed(take(&mut e, "bundle")?)?,
        intent_hash: parsed(take(&mut e, "intent")?)?,
    };
    done(&e)?;
    let mut p = map(take(&mut m, "postcondition")?)?;
    let kind = text(take(&mut p, "kind")?)?;
    let at = timestamp(&take(&mut p, "at")?)?;
    let postcondition = match kind.as_str() {
        "stopped" => LegacyStopPostcondition::ObservedStopped { at },
        "absent" => LegacyStopPostcondition::ObservedAbsent { at },
        _ => return Err(StoreError::Corrupt),
    };
    done(&p)?;
    done(&m)?;
    let result = LegacyStopObservationV1 {
        original,
        target,
        mapping_created_at,
        evidence,
        postcondition,
    };
    if !super::runtime_stop_legacy::valid(&result.original, &result) {
        return Err(StoreError::Corrupt);
    }
    Ok(result)
}

fn decode_original(value: Value) -> Res<RuntimeOp> {
    let mut r = map(value)?;
    let id = parsed(take(&mut r, "id")?)?;
    let org_id = parsed(take(&mut r, "org")?)?;
    let kind = OpKind::parse(&text(take(&mut r, "kind")?)?).ok_or(StoreError::Corrupt)?;
    let agent_id = optional(take(&mut r, "agent")?)?;
    let project_id = optional(take(&mut r, "project")?)?;
    let generation = match take(&mut r, "generation")? {
        Value::Null => None,
        v => Some(Generation::new(uint(&v)?).map_err(|_| StoreError::Corrupt)?),
    };
    let target = text(take(&mut r, "target")?)?;
    let digest: Hash32 = parsed(take(&mut r, "digest")?)?;
    let state = OpState::parse(&text(take(&mut r, "state")?)?).ok_or(StoreError::Corrupt)?;
    let attempts =
        u32::try_from(uint(&take(&mut r, "attempts")?)?).map_err(|_| StoreError::Corrupt)?;
    let last_error = text(take(&mut r, "last_error")?)?;
    let created_at = timestamp(&take(&mut r, "created")?)?;
    let updated_at = timestamp(&take(&mut r, "updated")?)?;
    done(&r)?;
    let original = RuntimeOp {
        id,
        org_id,
        kind,
        agent_id,
        project_id,
        generation,
        target,
        payload_digest: *digest.as_bytes(),
        state,
        attempts,
        last_error,
        created_at,
        updated_at,
    };
    Ok(original)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::StopOrigin;
    use fort_core::OrgId;
    use sha2::{Digest, Sha256};
    #[test]
    fn rtm_011_legacy_codec_preserves_history_and_rejects_authority_or_unknown_version() {
        // contract: RTM-011
        let mut target = super::super::runtime_stop_codec_tests::context().target;
        target.origin = StopOrigin::Mapped;
        target.agent_row = true;
        let mut digest = Sha256::new();
        for v in [
            "fort/runtime-op/v1",
            "stop_sandbox",
            target.sandbox.workspace.as_str(),
            target.sandbox.name.as_str(),
        ] {
            digest.update(u64::try_from(v.len()).unwrap().to_be_bytes());
            digest.update(v.as_bytes());
        }
        let original = RuntimeOp {
            id: fort_core::runtime::OpId::from_random([1; 16]),
            org_id: OrgId::default(),
            kind: OpKind::StopSandbox,
            agent_id: Some(target.agent),
            project_id: None,
            generation: Some(target.generation),
            target: target.sandbox.name.as_str().into(),
            payload_digest: digest.finalize().into(),
            state: OpState::Failed,
            attempts: 2,
            last_error: "timeout".into(),
            created_at: TimestampMs::from_millis(1),
            updated_at: TimestampMs::from_millis(2),
        };
        let o = LegacyStopObservationV1 {
            original,
            target,
            mapping_created_at: TimestampMs::from_millis(0),
            evidence: StopEvidenceIdentity {
                bundle_hash: fort_core::BundleHash::from_bytes([1; 32]),
                intent_hash: Hash32::from_bytes([2; 32]),
            },
            postcondition: LegacyStopPostcondition::ObservedAbsent {
                at: TimestampMs::from_millis(3),
            },
        };
        let raw = encode(&o).unwrap();
        assert_eq!(decode(&raw), Ok(o));
        let v: Value = serde_json::from_str(&raw).unwrap();
        for (key, value) in [
            ("version", json!(2)),
            ("owner", json!({"kind":"worker"})),
            ("lifetime", json!("invented")),
        ] {
            let mut bad = v.clone();
            bad[key] = value;
            assert!(decode(&serde_jcs::to_string(&bad).unwrap()).is_err());
        }
    }
}
