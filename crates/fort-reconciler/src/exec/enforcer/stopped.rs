//! A switch Stop's `agent_stopped` result entry (design/04 §2.3, design/06 row 20).
//! Only this op's own exact `Stopped` observation owes it. A returned answer is
//! finished whatever the target shows; it is bookkeeping, never Start permission.
use super::{Enforcer, READ_BUDGET, identity::Identity};
use crate::ReconcileError;
use crate::control::lock;
use crate::exec::{evidence, ledger_events};
use fort_core::TimestampMs;
use fort_core::ledger::{LedgerRecord, StreamRef};
use fort_core::runtime::{OpId, SandboxPhase};
use fort_store::StoreError;
use fort_store::types::StopSettlementBasis as Basis;

/// One bounded read of the exact original target.
pub(super) enum Seen {
    Stopped(TimestampMs),
    Absent(TimestampMs),
    /// Up, `Stopping`, `Completed`, `Error`, `Deleting`, a mismatch or no answer.
    Other,
}
impl Seen {
    /// Observation-only settlement evidence: only exact `Stopped` or absence.
    pub(super) fn basis(&self) -> Option<Basis> {
        match *self {
            Self::Stopped(at) => Some(Basis::ObservedStopped { at }),
            Self::Absent(at) => Some(Basis::ObservedAbsent { at }),
            Self::Other => None,
        }
    }
    /// The frozen result-entry state this observation implies.
    pub(super) fn entry(&self) -> Entry {
        match *self {
            Self::Stopped(at) => Entry::Stopped(at),
            Self::Absent(_) | Self::Other => Entry::Settled,
        }
    }
}

/// The result entry of one op's persist loop. Once classified it is never re-read.
pub(super) enum Entry {
    /// Not yet classified by this op's own bounded read.
    Unclassified,
    /// Exact `Stopped` was seen at this time; its record is owed before finishing.
    Stopped(TimestampMs),
    /// The frozen original-op record, owed before finishing.
    Owed(Box<LedgerRecord>),
    /// Nothing more is owed: not seen `Stopped`, or durably acknowledged.
    Settled,
}

/// `replaced_is_absent`: a different sandbox id under the same workspace and name means the
/// original is gone (A9). Only a Stop whose owner has nothing else to stop by that name may say
/// so: a drift hold's or a non-worker's, never a restriction's or a planner's.
pub(super) async fn observe(
    e: &Enforcer,
    sandbox: &fort_core::runtime::SandboxRef,
    proves: &(dyn Fn(&fort_core::runtime::SandboxObservation) -> bool + Sync),
    replaced_is_absent: bool,
) -> Seen {
    let read = tokio::time::timeout(
        READ_BUDGET,
        crate::beat::within(e.deps.runtime.get_agent(sandbox)),
    )
    .await;
    let Ok(Ok(observed)) = read else {
        return Seen::Other;
    };
    let at = e.deps.clock.now();
    match observed {
        None => Seen::Absent(at),
        Some(o) if proves(&o) && o.phase == SandboxPhase::Stopped => Seen::Stopped(at),
        Some(o)
            if replaced_is_absent
                && sandbox.id.is_some()
                && o.sandbox.id.is_some()
                && o.sandbox.id != sandbox.id
                && o.sandbox.workspace == sandbox.workspace
                && o.sandbox.name == sandbox.name =>
        {
            Seen::Absent(at)
        }
        Some(_) => Seen::Other,
    }
}

/// Classifies at most once, freezes the exact record, and settles only on its
/// durable acknowledgment. A retry after any error reuses the frozen state.
pub(super) async fn settle(
    e: &Enforcer,
    identity: &Identity,
    op: OpId,
    entry: &mut Entry,
) -> Result<(), ReconcileError> {
    if matches!(entry, Entry::Unclassified) {
        *entry = observe(e, &identity.sandbox, &|o| identity.proves(o), false)
            .await
            .entry();
    }
    if let Entry::Stopped(at) = *entry {
        let common = identity.common.ok_or(StoreError::Corrupt)?;
        let id = identity.sandbox.id.clone().ok_or(StoreError::Corrupt)?;
        let body = ledger_events::agent_stopped(common, op, id);
        let record = evidence::record(StreamRef::Agent(identity.agent), at, body)?;
        *entry = Entry::Owed(Box::new(record));
    }
    if let Entry::Owed(record) = entry {
        evidence::durable_record(&e.deps, record).await?;
        reported(e, identity, op);
        *entry = Entry::Settled;
    }
    Ok(())
}

/// Only an actual durable `agent_stopped` marks the exact current receipt reported.
fn reported(e: &Enforcer, identity: &Identity, op: OpId) {
    let mut registry = lock(&e.registry);
    if let Some(target) = registry.targets.get_mut(&identity.key()) {
        let key = target.verification_key();
        if let Some(receipt) = target.receipt.as_mut()
            && receipt.op == op
            && receipt.owner.key == key
        {
            receipt.reported = true;
        }
    }
}
