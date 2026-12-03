use super::*;
pub(super) fn check_intent(r: &Rig, i: &RuntimeWriteRequested, journal: &StopJournal) -> Result {
    let expected = fort_store::types::StopEvidenceIdentity {
        bundle_hash: r.mapped.bundle_hash,
        intent_hash: fort_core::ledger::Hash32::from_bytes(r.mapped.hashes.intent_hash),
    };
    check(
        journal.context.as_ref().and_then(|c| c.evidence.as_ref()) == Some(&expected),
        "stored original/fresh context has complete mapped evidence",
    )?;
    check(
        i.op_id == journal.op.id
            && i.write == RuntimeWrite::Stop
            && i.target == r.mapped.name.as_str()
            && i.generation == Some(r.mapped.generation)
            && i.bundle_hash == Some(r.mapped.bundle_hash)
            && i.intent_hash
                == Some(fort_core::ledger::Hash32::from_bytes(
                    r.mapped.hashes.intent_hash,
                )),
        "exact typed Stop intent/op/target/generation/bundle/intent hash",
    )
}
pub(super) async fn check_start_zero(r: &Rig, start: &RuntimeOp) -> Result {
    check(
        r.x.w.deps.ops.get(start.id).await? == Some(start.clone()),
        "exact original Start0 retained at held attempt boundary",
    )?;
    check(r.x.ledger.records().iter().any(|rec| matches!(rec.body(), EntryBody::RuntimeWriteRequested(i) if i.write == RuntimeWrite::Start && i.op_id == start.id && i.target == start.target && i.generation == start.generation && i.bundle_hash == Some(r.mapped.bundle_hash) && i.intent_hash == Some(fort_core::ledger::Hash32::from_bytes(r.mapped.hashes.intent_hash)))), "original Start has bound durable intent before execution")?;
    check(
        !r.x.w
            .deps
            .ops
            .open_ops()
            .await?
            .iter()
            .any(|op| op.kind == OpKind::StartSandbox && op.id != start.id),
        "no duplicate Start row before execution",
    )?;
    Ok(())
}
pub(super) async fn check_start_answer(r: &Rig, original: &RuntimeOp) -> Result {
    let actual = ids(&r.x, M::Start);
    if actual == [original.id] {
        return Ok(());
    }
    let [fresh] = actual.as_slice() else {
        return Err(format!("one actual Start required: {actual:?}").into());
    };
    let old =
        r.x.w
            .deps
            .ops
            .get(original.id)
            .await?
            .ok_or("missing original Start")?;
    let mut expected = original.clone();
    expected.state = OpState::Abandoned;
    expected.attempts = 1;
    // The observed failure class does not identify which final admission check refused.
    expected.last_error.clone_from(&old.last_error);
    check(
        old == expected && *fresh != original.id,
        &format!(
            "counted uncalled original must remain exact: original={original:?}; final={old:?}; raw={actual:?}"
        ),
    )?;
    let row =
        r.x.w
            .deps
            .ops
            .get(*fresh)
            .await?
            .ok_or("missing actual retry Start")?;
    check(
        row.state == OpState::Succeeded
            && row.id == *fresh
            && row.kind == original.kind
            && row.agent_id == original.agent_id
            && row.project_id == original.project_id
            && row.org_id == original.org_id
            && row.generation == original.generation
            && row.target == original.target
            && row.payload_digest == original.payload_digest,
        "one successful fresh Start retains exact current identity and payload",
    )?;
    check(r.x.ledger.records().iter().any(|rec| matches!(rec.body(), EntryBody::RuntimeWriteRequested(i) if i.write == RuntimeWrite::Start && i.op_id == *fresh && i.cause == "start_retry" && i.target == row.target && i.generation == row.generation && i.bundle_hash == Some(r.mapped.bundle_hash) && i.intent_hash == Some(fort_core::ledger::Hash32::from_bytes(r.mapped.hashes.intent_hash)))), "actual fresh Start has exact bound durable start_retry intent")
}
pub(super) async fn check_start_attempt(r: &Rig, fresh: OpId, start: &RuntimeOp) -> Result {
    check_start_zero(r, start).await?;
    check(
        ids(&r.x, M::Stop) == [fresh]
            && ids(&r.x, M::Start).is_empty()
            && r.x.status(r.agent).await == S::Restarting
            && r.x.row(r.agent).await.restart_request.is_none(),
        "only original Start0 reaches attempt after fresh Stop and consumed request",
    )
}
