//! Exact old-row observation CAS; no owner, service lifetime or executable grant.
use super::{
    approvals::rows::{begin, commit, db_error},
    runtime_stop, runtime_stop_legacy_codec as codec, runtime_stop_state,
    shells::SqliteStore,
};
use crate::StoreError;
use crate::types::{
    LegacyStopObservationV1, OpKind, OpState, RuntimeOp, StopJournal, StopOrigin, TimestampMs,
};
use sha2::{Digest, Sha256};

pub(super) fn valid(r: &RuntimeOp, o: &LegacyStopObservationV1) -> bool {
    let t = &o.target;
    let eligible = r.state == OpState::Issued
        || r.state == OpState::Abandoned
        || (r.state == OpState::Failed
            && matches!(
                r.last_error.as_str(),
                "timeout" | "unavailable" | "answer_lost" | "runtime_failed"
            ));
    let digest = t.stop_payload_digest();
    r == &o.original
        && r.kind == OpKind::StopSandbox
        && r.attempts > 0
        && eligible
        && r.agent_id == Some(t.agent)
        && r.generation == Some(t.generation)
        && r.target == t.sandbox.name.as_str()
        && r.payload_digest == digest
        && t.sandbox.id.is_some()
        && t.agent_row
        && t.origin == StopOrigin::Mapped
        && t.probe.is_none()
        && t.sandbox.workspace.as_str() != "fort-probe"
        && o.mapping_created_at <= r.created_at
}
pub(super) async fn observe(
    s: &SqliteStore,
    expected: RuntimeOp,
    o: LegacyStopObservationV1,
    now: TimestampMs,
) -> Result<StopJournal, StoreError> {
    let encoded = codec::encode(&o)?;
    let mut tx = begin(&s.state).await?;
    let row = runtime_stop::journal(&mut tx, expected.id)
        .await?
        .ok_or(StoreError::NotFound)?;
    if row.legacy_observation.as_ref() == Some(&o) && o.original == expected {
        commit(tx).await?;
        return Ok(row);
    }
    if row.op != expected
        || row.context.is_some()
        || row.settlement.is_some()
        || row.legacy_observation.is_some()
    {
        return Err(StoreError::Conflict);
    }
    if !valid(&expected, &o) {
        return Err(StoreError::Constraint("legacy_stop_binding"));
    }
    validate_binding(&mut tx, &expected, &o).await?;
    let key = expected.id.to_string();
    let at = now.as_millis();
    sqlx::query!(
        "UPDATE runtime_ops SET state='succeeded', last_error='', updated_at=?2,
        stop_legacy_observation=?3 WHERE id=?1",
        key,
        at,
        encoded
    )
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    let result = runtime_stop::journal(&mut tx, expected.id)
        .await?
        .ok_or(StoreError::Corrupt)?;
    commit(tx).await?;
    Ok(result)
}
async fn validate_binding(
    tx: &mut sqlx::SqliteConnection,
    expected: &RuntimeOp,
    o: &LegacyStopObservationV1,
) -> Result<(), StoreError> {
    let id = o
        .target
        .sandbox
        .id
        .as_ref()
        .ok_or(StoreError::Constraint("legacy_stop_binding"))?
        .as_str();
    let binding = sqlx::query!(
        "SELECT org_id, agent_id, generation, sandbox_name, workspace, created_at,
        bundle_hash, intent_static_hash, intent_network_hash FROM sandboxes WHERE sandbox_id = ?1",
        id
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?
    .ok_or(StoreError::Constraint("legacy_stop_binding"))?;
    let intent: [u8; 32] = Sha256::new()
        .chain_update(&binding.intent_static_hash)
        .chain_update(&binding.intent_network_hash)
        .finalize()
        .into();
    if binding.org_id != expected.org_id.as_str()
        || binding.agent_id != o.target.agent.to_string()
        || u64::try_from(binding.generation).ok() != Some(o.target.generation.get())
        || binding.sandbox_name != o.target.sandbox.name.as_str()
        || binding.workspace != o.target.sandbox.workspace.as_str()
        || binding.created_at != o.mapping_created_at.as_millis()
        || binding.bundle_hash.as_slice() != o.evidence.bundle_hash.as_bytes()
        || &intent != o.evidence.intent_hash.as_bytes()
    {
        return Err(StoreError::Constraint("legacy_stop_binding"));
    }
    Ok(())
}
/// Readback validates immutable request identity without consulting today's mutable metadata.
pub(super) fn readback(row: &RuntimeOp, o: &LegacyStopObservationV1) -> bool {
    row.state == OpState::Succeeded
        && row.last_error.is_empty()
        && runtime_stop_state::same_legacy(row, &o.original)
        && valid(&o.original, o)
}
