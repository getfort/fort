//! A probe run's Deletes (M08e2c): the delete of one probe sandbox, its observation of absence
//! after `Accepted`, the settlement of open Deletes by the probe flow itself (the executor's
//! settlement retries by name, so it is not used for them) and the finish of a Delete whose
//! mapping already ended (SPA-457). Every Delete is identified first: only the mapped sandbox
//! carrying this run's identity is ever sent one ([`super::probe_identity`]).
//!
//! [`send_delete`] is a second copy of `settle_delete::send_delete`, not a call to it (see the
//! header of [`super::probe_run`]): the identity is read again after the attempt write, an
//! unreadable or foreign answer closes the never-sent op as `abandoned` (the executor's `unproven`
//! keeps it open for the next pass, which a probe flow does not have), and a `FAILED_PRECONDITION`
//! refusal is a deletion in progress. The identity read itself ([`identify`]) is bounded by
//! the executor's `OBSERVE_BUDGET`.

use std::time::Duration;

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{EntryBody, EntryKind, RuntimeWrite, SandboxDeleteOutcome};
use fort_core::runtime::{ApplyId, DeleteOutcome, OpId, RuntimeError, SandboxName};
use fort_store::types::{EntryQuery, MAX_ENTRY_PAGE, OpKind, OpOutcome, OpState, SandboxRecord};

use super::calls::Answer;
use super::classify::{self, Failed};
use super::ledger_events;
use super::ops::{self, OpSpec};
use super::probe_identity::{Expected, Seen, identify};
use super::probe_run::{ProbeAgent, refused};
use super::{Exec, Run, agent, results, settle_observe};
use crate::{ReconcileError, ReconcilerDeps};

/// How long the observation of an `Accepted` delete waits between reads.
const ABSENT_POLL: Duration = Duration::from_millis(100);

fn not_ours() -> ReconcileError {
    refused("a probe sandbox is not this run's: it is not deleted")
}

/// One probe sandbox's delete: a create that was linked but never recorded its policy first
/// writes `deploy_failed {removed_before_ready}` (durable), then the delete op and its intent.
/// The sandbox is identified by a fresh read right before the call (and once before the op):
/// only the mapped sandbox carrying this run's identity is ever sent a Delete. Gone ends it;
/// another sandbox under the name settles the old mapping as gone, sends nothing and fails, so
/// the run stays registered and its rows stay. Completed or already absent ends it; `Accepted`
/// keeps the mapping, the gate binding and the open op until the sandbox is seen gone, before
/// `deadline`. Anything else leaves the op open and fails.
pub(crate) async fn delete(
    x: &Exec<'_>,
    agent: &ProbeAgent,
    run_id: ApplyId,
    deadline: tokio::time::Instant,
) -> Result<(), ReconcileError> {
    let deps = x.deps;
    let run = Run::for_probe(x, agent);
    let sbx = agent
        .sandbox()
        .ok_or_else(|| refused("no live sandbox to delete"))?;
    let expected = Expected::of(run_id, sbx);
    if matches!(identify(deps, &expected, sbx).await?, Seen::Mislabelled) {
        return Err(not_ours());
    }
    // Once per create op: a round or retry of the same removal finds the result already on the
    // stream (it is written before the delete op, so a Delete that was abandoned, never opened
    // or has ended leaves it there too).
    if !(sbx.policy_hash.is_empty() && result_written(deps, sbx).await?) {
        results::removed_before_ready(deps, &agent.plan, &agent.o, run.f.common).await?;
    }
    let spec = OpSpec::sandbox(OpKind::DeleteSandbox, sbx, run.f.d.record.agent.project_id);
    let op = ops::issue(deps, &spec).await?;
    run.write_requested(op, RuntimeWrite::Delete, sbx.name.as_str(), "probe_removed")
        .await?;
    // Right before the call: the intent was an await, and the name is all OpenShell reads.
    match identify(deps, &expected, sbx).await? {
        Seen::Ours => {}
        Seen::Absent => {
            let outcome = SandboxDeleteOutcome::AlreadyAbsent;
            return settle_observe::sandbox_gone(&run, sbx, op, outcome).await;
        }
        Seen::Replaced => {
            return replaced(&run, sbx, op, SandboxDeleteOutcome::AlreadyAbsent).await;
        }
        Seen::Mislabelled => {
            ops::finish(deps, op, OpOutcome::Abandoned).await?;
            return Err(not_ours());
        }
    }
    if matches!(
        send_delete(&run, sbx, op, &expected).await?,
        Dispatched::Settled
    ) {
        return Ok(());
    }
    let open = |state: OpState| state == OpState::Issued;
    let row = deps.ops.get(op).await?;
    if !row.is_some_and(|r| open(r.state)) {
        return Ok(());
    }
    if run.x.stops.ops.answer(op) != Some(Answer::Accepted) {
        return Err(refused("the probe sandbox delete did not complete"));
    }
    await_absent(&run, &expected, sbx, op, deadline).await
}

/// Pages of `deploy_failed` entries looked through for the create's result; past them the result
/// is taken as not written (a duplicate entry is harmless, a removal that cannot go on is not).
const RESULT_PAGES: usize = 5;

/// Whether the agent's stream already holds `deploy_failed` for `sbx`'s create op. A failed read
/// fails the removal (nothing is sent).
async fn result_written(
    deps: &ReconcilerDeps,
    sbx: &SandboxRecord,
) -> Result<bool, ReconcileError> {
    let mut query = EntryQuery {
        streams: Some(vec![StreamRef::Agent(sbx.agent_id).id()]),
        kinds: vec![EntryKind::DeployFailed],
        descending: true,
        limit: MAX_ENTRY_PAGE,
        ..EntryQuery::default()
    };
    for _ in 0..RESULT_PAGES {
        let page = deps.ledger_read.query(&query).await?;
        let found = page.entries.iter().any(
            |e| matches!(&e.core.body, EntryBody::DeployFailed(d) if d.op_id == sbx.last_op_id),
        );
        if found {
            return Ok(true);
        }
        match page.next {
            Some(next) => query.after = Some(next),
            None => return Ok(false),
        }
    }
    Ok(false)
}

/// After an `Accepted` delete: the sandbox is read until it is gone (the mapping then ends as
/// `accepted_gone`) or another sandbox holds its name (the old mapping ends, the replacement is
/// untouched, the removal fails), before `deadline`. A sandbox without this run's identity, or
/// the deadline, fails the removal with the op left open.
async fn await_absent(
    run: &Run<'_>,
    expected: &Expected,
    sbx: &SandboxRecord,
    op: OpId,
    deadline: tokio::time::Instant,
) -> Result<(), ReconcileError> {
    loop {
        // A read that outlasts the deadline ends the wait at the deadline, not up to a read
        // budget later (the loop's own check below then fails the removal).
        let seen = tokio::time::timeout_at(deadline, identify(run.deps(), expected, sbx))
            .await
            .unwrap_or(Err(ReconcileError::Deadline));
        match seen {
            Ok(Seen::Absent) => {
                let outcome = SandboxDeleteOutcome::AcceptedGone;
                return settle_observe::sandbox_gone(run, sbx, op, outcome).await;
            }
            Ok(Seen::Replaced) => {
                return replaced(run, sbx, op, SandboxDeleteOutcome::AcceptedGone).await;
            }
            Ok(Seen::Mislabelled) => return Err(not_ours()),
            Ok(Seen::Ours) | Err(_) => {}
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(ReconcileError::Deadline);
        }
        tokio::time::sleep(ABSENT_POLL).await;
    }
}

/// What [`send_delete`] did with a probe sandbox's Delete.
enum Dispatched {
    /// The runtime was called; its answer is acted on as the executor's `send_delete` does.
    Sent,
    /// The sandbox was found gone: its mapping and op are settled and nothing was sent.
    Settled,
}

/// The executor's `settle_observe::send_delete` for a probe sandbox, with the identity read once
/// more AFTER the attempt write. That write is an await between the caller's identity check and
/// the name-only runtime call, so a stall there leaves a window for a same-name replacement;
/// the fresh read here comes right before the call, with nothing awaited between its answer and
/// the call but the call itself. A mismatch or an unreadable answer sends nothing: a replaced
/// sandbox settles the old mapping as [`replaced`] does, anything else closes the attempted but
/// never-sent op as `abandoned`, so no op is left looking sent. `OpenShell`'s Delete is
/// name-only, so the window between the read and the call cannot be fully closed.
async fn send_delete(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    op: OpId,
    expected: &Expected,
) -> Result<Dispatched, ReconcileError> {
    let deps = run.deps();
    ops::attempt(deps, op).await?;
    match identify(deps, expected, sbx).await {
        Ok(Seen::Ours) => {}
        Ok(Seen::Absent) => {
            let outcome = SandboxDeleteOutcome::AlreadyAbsent;
            settle_observe::sandbox_gone(run, sbx, op, outcome).await?;
            return Ok(Dispatched::Settled);
        }
        Ok(Seen::Replaced) => {
            let outcome = SandboxDeleteOutcome::AlreadyAbsent;
            return replaced(run, sbx, op, outcome)
                .await
                .map(|()| Dispatched::Settled);
        }
        Ok(Seen::Mislabelled) => {
            ops::finish(deps, op, OpOutcome::Abandoned).await?;
            return Err(not_ours());
        }
        Err(e) => {
            ops::finish(deps, op, OpOutcome::Abandoned).await?;
            return Err(e);
        }
    }
    let call = run.x.stops.ops.call(op, deps.clock.now());
    let r = crate::beat::within(deps.runtime.delete(&Run::sandbox_ref(sbx), op)).await;
    match r {
        Ok(DeleteOutcome::Accepted) => call.answer(Answer::Accepted),
        Ok(answer) => {
            call.answer(Answer::Ok);
            let outcome = match answer {
                DeleteOutcome::AlreadyAbsent => SandboxDeleteOutcome::AlreadyAbsent,
                _ => SandboxDeleteOutcome::Completed,
            };
            settle_observe::sandbox_gone(run, sbx, op, outcome).await?;
        }
        // The gateway refuses a Delete of a name whose earlier Delete is still running, or an id it
        // has seen (a Delete of a running sandbox blocks for the container's whole stop grace). It
        // is a deletion in progress, not a failure: observed until the sandbox is gone, and a
        // sandbox that stays is the removal's deadline.
        // An uncertain answer (`Timeout`, SPA-620) is the same: the Delete was admitted.
        Err(e) if in_progress(&e) => call.answer(Answer::Accepted),
        Err(e) => {
            call.answer(Answer::failed(&e));
            let failed = Failed {
                op,
                kind: OpKind::DeleteSandbox,
                target: sbx.name.as_str(),
                replay: false,
            };
            classify::failed(run, failed, Some(sbx), e).await?;
        }
    }
    Ok(Dispatched::Sent)
}

/// A Delete the gateway is still carrying out: a `FAILED_PRECONDITION` refusal, or an uncertain
/// answer (SPA-620).
fn in_progress(e: &RuntimeError) -> bool {
    match e {
        RuntimeError::Timeout => true,
        RuntimeError::Rejected { reason } => reason.code == classify::FAILED_PRECONDITION,
        _ => false,
    }
}

/// Another sandbox holds the name of a mapped probe sandbox that is gone: the old mapping ends as
/// gone (the row, the index, the gate's end, its result and its op), the replacement is left
/// exactly as it is, and the removal fails so the run stays registered and its rows stay.
async fn replaced(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    op: OpId,
    outcome: SandboxDeleteOutcome,
) -> Result<(), ReconcileError> {
    settle_observe::sandbox_gone(run, sbx, op, outcome).await?;
    Err(refused(
        "another sandbox holds a probe sandbox's name; it is not deleted",
    ))
}

/// A probe run's own settlement of its open Deletes (the executor's settlement is not used for
/// them: it retries by name). Read fresh by name, the mapped sandbox is: gone, so the first open
/// Delete ends it as the executor's settlement does (`accepted_gone` for a delete the runtime
/// accepted, else `completed`), and the op's duplicates end with it; another sandbox holding the
/// name, so the old mapping ends as gone, nothing is sent and the removal fails; a sandbox that
/// does not carry this run's identity, so the removal fails; or still ours, so the Delete stays
/// open and [`delete`] sends its own, identified again right before the call.
pub(crate) async fn guard_open_deletes(
    x: &Exec<'_>,
    agent: &ProbeAgent,
    run_id: ApplyId,
) -> Result<(), ReconcileError> {
    let deps = x.deps;
    let Some(sbx) = agent.sandbox() else {
        return Ok(());
    };
    let run = Run::for_probe(x, agent);
    let open = deps.ops.open_ops().await?;
    let first = open.into_iter().find(|o| {
        o.kind == OpKind::DeleteSandbox
            && o.agent_id == Some(sbx.agent_id)
            && o.target == sbx.name.as_str()
    });
    let Some(first) = first else {
        return Ok(());
    };
    match identify(deps, &Expected::of(run_id, sbx), sbx).await? {
        Seen::Ours => Ok(()),
        Seen::Mislabelled => Err(not_ours()),
        Seen::Absent => {
            let accepted = x.stops.ops.answer(first.id) == Some(Answer::Accepted);
            let outcome = if accepted {
                SandboxDeleteOutcome::AcceptedGone
            } else {
                SandboxDeleteOutcome::Completed
            };
            settle_observe::sandbox_gone(&run, sbx, first.id, outcome).await
        }
        Seen::Replaced => {
            let outcome = SandboxDeleteOutcome::AlreadyAbsent;
            settle_observe::sandbox_gone(&run, sbx, first.id, outcome).await?;
            Err(refused(
                "another sandbox holds a probe sandbox's name; it is not deleted",
            ))
        }
    }
}

/// SPA-457: a delete op still open for a sandbox whose mapping already ended (its result append
/// failed, or the process stopped before it) is finished from that fact: `sandbox_deleted
/// {already_absent}` written durably first, then the op `succeeded`. Nothing is sent again. A
/// failed append leaves the op open and returns the error, so the run keeps its rows and a later
/// attempt writes it.
pub(crate) async fn finish_deletes(x: &Exec<'_>, agent: &ProbeAgent) -> Result<(), ReconcileError> {
    let deps = x.deps;
    let run = Run::for_probe(x, agent);
    let id = run.agent();
    let open = deps.ops.open_ops().await?;
    let mut deletes = open
        .into_iter()
        .filter(|o| o.kind == OpKind::DeleteSandbox && o.agent_id == Some(id))
        .peekable();
    if deletes.peek().is_none() {
        return Ok(());
    }
    let ws = agent::workspace(&run).await?;
    for op in deletes {
        let Ok(name) = SandboxName::new(&op.target) else {
            continue;
        };
        let Some(sbx) = deps
            .sandboxes
            .by_name(&ws, &name)
            .await?
            .filter(|s| s.ended_at.is_some())
        else {
            continue;
        };
        let outcome = SandboxDeleteOutcome::AlreadyAbsent;
        let body = ledger_events::sandbox_deleted(run.f.common, op.id, sbx.sandbox_id, outcome);
        ledger_events::observed(deps, run.stream(), body).await?;
        classify::end(deps, op.id, OpOutcome::Succeeded).await?;
    }
    Ok(())
}
