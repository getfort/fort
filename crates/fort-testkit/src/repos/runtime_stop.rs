//! Stop journal parity. Every mutation runs inside `FakeStore`'s rollback-copy write.
use fort_core::runtime::OpId;
use fort_store::StoreError;
use fort_store::types::{
    NewRuntimeOp, NonWorkerStopPurpose, OpKind, OpOutcome, OpState, RuntimeOp, StopContextV1,
    StopContextV2, StopJournal, StopOwner, StopSettlementBasis as Basis, StopSettlementV1,
    TimestampMs,
};

use super::State;

fn op_state(outcome: &OpOutcome) -> OpState {
    match outcome {
        OpOutcome::Succeeded => OpState::Succeeded,
        OpOutcome::Failed(_) => OpState::Failed,
        OpOutcome::Abandoned => OpState::Abandoned,
    }
}
fn observed(s: &StopSettlementV1) -> bool {
    matches!(
        s.basis,
        Basis::ObservedStopped { .. } | Basis::ObservedAbsent { .. }
    )
}
fn uncertain(o: &OpOutcome) -> bool {
    matches!(o, OpOutcome::Failed(code) if !matches!(code.as_str(), "denied" | "not_found"))
}
fn owed(s: &StopSettlementV1) -> bool {
    s.return_pending
        || matches!(s.basis, Basis::CallInterrupted)
        || (matches!(s.basis, Basis::RpcReturned) && uncertain(&s.outcome))
}
fn valid(s: &StopSettlementV1) -> bool {
    let valid_code = |o: &OpOutcome| match o {
        OpOutcome::Failed(code) => {
            !code.is_empty()
                && code.len() <= 64
                && code
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        }
        _ => true,
    };
    if !valid_code(&s.outcome) || s.returned.as_ref().is_some_and(|r| !valid_code(r)) {
        return false;
    }
    if s.returned
        .as_ref()
        .is_some_and(|o| *o == OpOutcome::Abandoned)
        || (s.returned.is_some() && s.return_pending)
    {
        return false;
    }
    match s.basis {
        Basis::RpcReturned => s.returned.as_ref() == Some(&s.outcome) && !s.return_pending,
        Basis::ObservedStopped { .. } | Basis::ObservedAbsent { .. } => {
            s.outcome == OpOutcome::Succeeded
        }
        Basis::CallInterrupted => {
            s.outcome == OpOutcome::Failed("answer_lost".to_owned())
                && s.returned.is_none()
                && !s.return_pending
        }
        Basis::NotIssued { .. } => {
            s.outcome == OpOutcome::Abandoned && s.returned.is_none() && !s.return_pending
        }
    }
}

impl State {
    pub(super) fn observe_legacy_stop(
        &mut self,
        expected: &RuntimeOp,
        o: fort_store::types::LegacyStopObservationV1,
        now: TimestampMs,
    ) -> Result<StopJournal, StoreError> {
        let row = self
            .stop_journal(expected.id)?
            .ok_or(StoreError::NotFound)?;
        if row.legacy_observation.as_ref() == Some(&o) && o.original == *expected {
            return Ok(row);
        }
        if row.op != *expected
            || row.context.is_some()
            || row.settlement.is_some()
            || row.legacy_observation.is_some()
        {
            return Err(StoreError::Conflict);
        }
        self.validate_legacy_binding(expected, &o)?;
        let row = self.ops.get_mut(&expected.id).ok_or(StoreError::NotFound)?;
        row.state = OpState::Succeeded;
        row.last_error.clear();
        row.updated_at = now;
        self.stop_legacy.insert(expected.id, o);
        self.stop_journal(expected.id)?.ok_or(StoreError::Corrupt)
    }

    fn validate_legacy_binding(
        &self,
        expected: &RuntimeOp,
        o: &fort_store::types::LegacyStopObservationV1,
    ) -> Result<(), StoreError> {
        use fort_store::types::StopOrigin;
        let t = &o.target;
        let eligible = expected.state == OpState::Issued
            || expected.state == OpState::Abandoned
            || (expected.state == OpState::Failed
                && matches!(
                    expected.last_error.as_str(),
                    "timeout" | "unavailable" | "answer_lost" | "runtime_failed"
                ));
        let digest = t.stop_payload_digest();
        let mapped = t
            .sandbox
            .id
            .as_ref()
            .and_then(|id| self.sandboxes.get(id))
            .ok_or(StoreError::Constraint("legacy_stop_binding"))?;
        if o.original != *expected
            || expected.kind != OpKind::StopSandbox
            || expected.attempts == 0
            || !eligible
            || expected.agent_id != Some(t.agent)
            || expected.generation != Some(t.generation)
            || expected.target != t.sandbox.name.as_str()
            || expected.payload_digest != digest
            || !t.agent_row
            || t.origin != StopOrigin::Mapped
            || t.probe.is_some()
            || t.sandbox.workspace.as_str() == "fort-probe"
            || o.mapping_created_at > expected.created_at
            || mapped.org_id != expected.org_id
            || mapped.agent_id != t.agent
            || mapped.generation != t.generation
            || mapped.workspace != t.sandbox.workspace
            || mapped.name != t.sandbox.name
            || mapped.created_at != o.mapping_created_at
            || mapped.bundle_hash != o.evidence.bundle_hash
            || &mapped.hashes.intent_hash != o.evidence.intent_hash.as_bytes()
        {
            return Err(StoreError::Constraint("legacy_stop_binding"));
        }
        Ok(())
    }

    pub(super) fn issue_stop(
        &mut self,
        op: NewRuntimeOp,
        c: StopContextV1,
    ) -> Result<RuntimeOp, StoreError> {
        if op.kind != OpKind::StopSandbox
            || op.target != c.target.sandbox.name.as_str()
            || op.generation != Some(c.target.generation)
            || op.payload_digest != c.target.stop_payload_digest()
            || c.target.sandbox.id.is_none()
            || c.target.agent_row != op.agent_id.is_some()
            || op.agent_id.is_some_and(|a| a != c.target.agent)
            || (c.target.agent_row && c.evidence.is_none())
        {
            return Err(StoreError::Constraint("stop_context"));
        }
        let org = self.op_org(&op);
        let row = self.issue_op(op, org)?;
        self.stop_contexts.insert(row.id, c);
        Ok(row)
    }

    pub(super) fn issue_unnamed_stop(
        &mut self,
        op: NewRuntimeOp,
        c: StopContextV2,
    ) -> Result<RuntimeOp, StoreError> {
        if op.kind != OpKind::StopSandbox
            || op.target != c.target.sandbox.name.as_str()
            || op.generation.is_some()
            || op.agent_id.is_some()
            || c.target.sandbox.id.is_none()
            || !matches!(
                c.owner,
                StopOwner::NonWorker {
                    purpose: NonWorkerStopPurpose::OrphanQuarantine,
                    ..
                }
            )
        {
            return Err(StoreError::Constraint("stop_context"));
        }
        let org = self.op_org(&op);
        let row = self.issue_op(op, org)?;
        self.stop_unnamed.insert(row.id, c);
        Ok(row)
    }

    pub(super) fn stop_journal(&self, id: OpId) -> Result<Option<StopJournal>, StoreError> {
        let Some(op) = self.ops.get(&id) else {
            return Ok(None);
        };
        if op.kind != OpKind::StopSandbox {
            return Err(StoreError::Constraint("stop_kind"));
        }
        Ok(Some(StopJournal {
            op: op.clone(),
            context: self.stop_contexts.get(&id).cloned(),
            unnamed: self.stop_unnamed.get(&id).cloned(),
            context_raw: None,
            settlement: self.stop_settlements.get(&id).cloned(),
            legacy_observation: self.stop_legacy.get(&id).cloned(),
        }))
    }

    pub(super) fn finish_stop(
        &mut self,
        id: OpId,
        expected: Option<&StopSettlementV1>,
        next: StopSettlementV1,
        now: TimestampMs,
    ) -> Result<StopJournal, StoreError> {
        if !valid(&next) {
            return Err(StoreError::Constraint("stop_settlement"));
        }
        let row = self.stop_journal(id)?.ok_or(StoreError::NotFound)?;
        if row.context.is_none() == row.unnamed.is_none() {
            return Err(StoreError::Constraint("owned_stop_context"));
        }
        if row.settlement.as_ref() == Some(&next) && row.op.state == op_state(&next.outcome) {
            return Ok(row);
        }
        if row.settlement.as_ref() != expected {
            return Err(StoreError::Conflict);
        }
        let allowed = match row.settlement.as_ref() {
            None => row.op.state == OpState::Issued,
            Some(old) => {
                if old
                    .returned
                    .as_ref()
                    .is_some_and(|r| next.returned.as_ref() != Some(r))
                {
                    return Err(StoreError::Conflict);
                }
                if observed(old) {
                    old.basis == next.basis
                        && old.outcome == next.outcome
                        && (!next.return_pending || old.return_pending)
                        && (old.return_pending || next.returned.is_some())
                } else if matches!(old.basis, Basis::CallInterrupted) {
                    observed(&next) || matches!(next.basis, Basis::RpcReturned)
                } else {
                    matches!(old.basis, Basis::RpcReturned)
                        && uncertain(&old.outcome)
                        && observed(&next)
                }
            }
        };
        if !allowed {
            return Err(StoreError::Conflict);
        }
        let op = self.ops.get_mut(&id).ok_or(StoreError::NotFound)?;
        op.state = op_state(&next.outcome);
        if let OpOutcome::Failed(code) = &next.outcome {
            op.last_error.clone_from(code);
        }
        op.updated_at = now;
        self.stop_settlements.insert(id, next);
        self.stop_journal(id)?.ok_or(StoreError::Corrupt)
    }

    pub(super) fn abandon_stop(
        &mut self,
        expected: &RuntimeOp,
        now: TimestampMs,
    ) -> Result<RuntimeOp, StoreError> {
        if expected.kind != OpKind::StopSandbox
            || expected.state != OpState::Issued
            || expected.attempts != 0
        {
            return Err(StoreError::Conflict);
        }
        let row = self
            .stop_journal(expected.id)?
            .ok_or(StoreError::NotFound)?;
        if row.context.is_some() {
            return Err(StoreError::Conflict);
        }
        if row.op.state == OpState::Abandoned
            && row.op.attempts == 0
            && row.op.last_error == "legacy_never_issued"
        {
            let mut original = row.op.clone();
            original.state = expected.state;
            original.updated_at = expected.updated_at;
            original.last_error.clone_from(&expected.last_error);
            if original == *expected {
                return Ok(row.op);
            }
        }
        if row.op != *expected {
            return Err(StoreError::Conflict);
        }
        let op = self.ops.get_mut(&expected.id).ok_or(StoreError::NotFound)?;
        op.state = OpState::Abandoned;
        "legacy_never_issued".clone_into(&mut op.last_error);
        op.updated_at = now;
        Ok(op.clone())
    }

    pub(super) fn stop_owed(&self, op: &RuntimeOp) -> bool {
        (self.stop_contexts.contains_key(&op.id) || self.stop_unnamed.contains_key(&op.id))
            && self.stop_settlements.get(&op.id).is_none_or(owed)
    }

    pub(super) fn stop_purgeable(&self, op: &RuntimeOp) -> bool {
        if op.state == OpState::Issued {
            return false;
        }
        if self.stop_contexts.contains_key(&op.id) || self.stop_unnamed.contains_key(&op.id) {
            return self.stop_settlements.get(&op.id).is_some_and(|s| !owed(s));
        }
        op.attempts == 0
            || op.state == OpState::Succeeded
            || (op.state == OpState::Failed
                && matches!(op.last_error.as_str(), "denied" | "not_found"))
    }
}
