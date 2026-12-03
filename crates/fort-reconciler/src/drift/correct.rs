//! `drift_corrected` (design/06 §3.9): written when the correction took effect, durable before
//! the op that made it ends, so a crash or a failed append leaves the op open and the next pass
//! writes it. Which drift it corrects is read back from the ledger (`lookup`), so it does not
//! depend on anything that lived in memory.

use fort_core::SandboxId;
use fort_core::ledger::payload::{DriftAction, DriftCorrected, DriftKind, EntryBody, EntryKind};
use fort_core::ledger::{Actor, LedgerDraft, LedgerError, StreamRef};
use fort_core::runtime::OpId;
use fort_core::{AgentId, TimestampMs};
use fort_store::types::{EntryQuery, MAX_ENTRY_PAGE, RuntimeOp};

use super::lookup::{Correctable, Resolved, resolve};
use crate::exec::ledger_events::{self, Common};
use crate::{ReconcileError, ReconcilerDeps};

/// More pages than this is an overflow: the check is not decided, the op stays open.
const MAX_PAGES: usize = 20;
/// Outbox rows read per check; a full page may hide one, so it is an error (fail closed).
const OUTBOX_SCAN: u32 = 256;

pub(super) fn unrecorded() -> ReconcileError {
    ReconcileError::Ledger(LedgerError::Timeout)
}

/// How long a pass waits for the drainer to land a record it has kept in the outbox. fortd's
/// ledger writer drains it on a 250 ms poll, so kept but not yet landed is the normal case and
/// a wait, never an error; still waiting past this, the ledger is in trouble and the pass fails.
pub(super) const LANDING: std::time::Duration = std::time::Duration::from_secs(1);
/// How often that wait looks again.
pub(super) const LANDING_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// The first entry of `kind` that `pick` takes on the agent's stream since `since`.
async fn on_stream<T>(
    deps: &ReconcilerDeps,
    (agent, since): (AgentId, TimestampMs),
    kind: EntryKind,
    pick: impl Fn(&EntryBody) -> Option<T>,
) -> Result<Option<T>, ReconcileError> {
    let mut query = EntryQuery {
        streams: Some(vec![StreamRef::Agent(agent).id()]),
        kinds: vec![kind],
        from: Some(since),
        limit: MAX_ENTRY_PAGE,
        ..EntryQuery::default()
    };
    for _ in 0..MAX_PAGES {
        let page = deps
            .ledger_read
            .query(&query)
            .await
            .map_err(|_| unrecorded())?;
        if let Some(found) = page.entries.iter().find_map(|e| pick(&e.core.body)) {
            return Ok(Some(found));
        }
        match page.next {
            Some(next) => query.after = Some(next),
            None => return Ok(None),
        }
    }
    Err(unrecorded())
}

/// Whether a `drift_corrected` of this very op for this sandbox is on the agent's stream: a
/// crash between its append and the op's end must not write it twice.
async fn recorded(
    deps: &ReconcilerDeps,
    agent: AgentId,
    sandbox: &SandboxId,
    since: TimestampMs,
    op: OpId,
) -> Result<bool, ReconcileError> {
    let hit = on_stream(deps, (agent, since), EntryKind::DriftCorrected, |b| {
        matches!(b, EntryBody::DriftCorrected(c) if c.op_id == op && &c.sandbox_id == sandbox)
            .then_some(())
    })
    .await?;
    Ok(hit.is_some())
}

/// Update `op`'s durable `policy_updated` for this sandbox, as the generation, bundle and intent
/// it completed under, and whether the drainer has landed it yet (`false`: still in the outbox).
/// The update completed (its revision loaded), so a later revision or a gone sandbox must not
/// abandon it, and its correction carries that identity, never a later apply's. Unreadable is
/// an error: the op stays open.
pub(crate) async fn update_completed(
    deps: &ReconcilerDeps,
    agent: AgentId,
    sandbox: &SandboxId,
    op: &RuntimeOp,
) -> Result<Option<(Common, bool)>, ReconcileError> {
    let pick = |b: &EntryBody| match b {
        EntryBody::PolicyUpdated(p) if p.op_id == op.id && &p.sandbox_id == sandbox => {
            Some(Common {
                generation: p.generation,
                bundle_hash: p.bundle_hash,
                intent_hash: p.intent_hash,
            })
        }
        _ => None,
    };
    // The outbox first, then the ledger: a row drained between the two reads is on the ledger.
    let rows = deps.outbox.pending(OUTBOX_SCAN).await?;
    if rows.len() >= usize::try_from(OUTBOX_SCAN).unwrap_or(usize::MAX) {
        return Err(unrecorded());
    }
    let stream = StreamRef::Agent(agent).id();
    if let Some(c) = rows
        .iter()
        .filter(|r| r.draft.stream_id() == &stream)
        .find_map(|r| pick(r.draft.body()))
    {
        return Ok(Some((c, false)));
    }
    let landed = on_stream(deps, (agent, op.created_at), EntryKind::PolicyUpdated, pick).await?;
    Ok(landed.map(|c| (c, true)))
}

/// Keeps update `op`'s `policy_updated` in the `state.db` outbox, the moment its revision is
/// seen loaded and before anything else can fail: the completion survives a failed later step,
/// a newer revision, a removal and a restart, and the drainer lands it exactly once. Already
/// kept or landed: nothing more (RTM-010, LED-017).
pub(crate) async fn keep_updated(
    deps: &ReconcilerDeps,
    (agent, sandbox, op): (AgentId, &SandboxId, OpId),
    body: EntryBody,
) -> Result<(), ReconcileError> {
    let Some(row) = deps.ops.get(op).await? else {
        return Err(unrecorded());
    };
    if update_completed(deps, agent, sandbox, &row)
        .await?
        .is_some()
    {
        return Ok(());
    }
    let stream = StreamRef::Agent(agent).id();
    let draft = LedgerDraft::new(stream, deps.clock.now(), Actor::System {}, None, body)?;
    deps.outbox.enqueue(draft).await?;
    Ok(())
}

/// The record of a correction of `kind` by `op`, unless it is already there.
pub(super) async fn append(
    deps: &ReconcilerDeps,
    common: Common,
    (agent, sandbox, since): (AgentId, &SandboxId, TimestampMs),
    (op, drift, action): (OpId, DriftKind, DriftAction),
) -> Result<(), ReconcileError> {
    if recorded(deps, agent, sandbox, since, op).await? {
        return Ok(());
    }
    let body = EntryBody::DriftCorrected(DriftCorrected {
        generation: common.generation,
        bundle_hash: common.bundle_hash,
        intent_hash: common.intent_hash,
        op_id: op,
        sandbox_id: sandbox.clone(),
        drift,
        action,
    });
    ledger_events::observed(deps, StreamRef::Agent(agent), body).await
}

/// An update `op` completed on `sandbox`: if it corrected drift, `drift_corrected` is durable
/// before it ends. No candidate in the window is no correction (an ordinary update); an
/// unreadable, overflowed or ambiguous one keeps the op open (an error: the pass retries).
pub(crate) async fn correct_update(
    deps: &ReconcilerDeps,
    common: Common,
    agent: AgentId,
    sandbox: &SandboxId,
    op: OpId,
) -> Result<(), ReconcileError> {
    let Some(row) = deps.ops.get(op).await? else {
        return Ok(());
    };
    // The identity the update completed under: an apply since then must not relabel it. Its
    // `policy_updated` lands first: the correction and the op's end wait for the drainer.
    let deadline = tokio::time::Instant::now() + LANDING;
    let completed = loop {
        let completed = update_completed(deps, agent, sandbox, &row).await?;
        if completed.as_ref().is_none_or(|(_, landed)| *landed) {
            break completed;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(unrecorded());
        }
        tokio::time::sleep(LANDING_POLL).await;
    };
    let common = completed.map_or(common, |(c, _)| c);
    match resolve(deps, agent, sandbox, row.created_at, Correctable::Update).await {
        Resolved::NotACorrection => Ok(()),
        Resolved::Unresolved | Resolved::Unreadable => Err(unrecorded()),
        Resolved::Kind(drift) => {
            append(
                deps,
                common,
                (agent, sandbox, row.created_at),
                (op, drift, DriftAction::UpdatePolicy),
            )
            .await
        }
    }
}
