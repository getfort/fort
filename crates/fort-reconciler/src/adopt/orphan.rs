//! Orphans (RTM-014, design/06 §3.10): `sandbox_orphaned` once, a quarantine Stop through the
//! enforcer's non-worker route, and with an active bundle a journalled Delete. The discovery
//! stays unacknowledged until the sandbox is down (and deleted, with a bundle), so a Stop that
//! did not take effect is retried, and the agent's creates stay held meanwhile (RTM-008).

use std::sync::Arc;

use fort_core::{OrgId, SandboxId};
use std::collections::BTreeMap;

use fort_core::ledger::payload::{EntryBody, OrphanAction, RuntimeWrite, SandboxOrphaned};
use fort_core::ledger::{Hash32, LedgerError, StreamRef};
use fort_core::runtime::{
    AdoptedSandbox, DeleteOutcome, RuntimeError, SandboxObservation, SandboxPhase, SandboxRef,
};
use fort_store::types::{NonWorkerStopPurpose, OpKind, OpOutcome, RuntimeOp};
use tokio_util::sync::CancellationToken;

use super::{Adoption, Done, classify, link::lock};
use crate::control::stop_call::StopCallCompletion;
use crate::exec::enforcer::Enforcer;
use crate::exec::enforcer::discovery::{self, DiscoveryId};
use crate::exec::enforcer::non_worker::{NonWorkerStopRequest, Standing};
use crate::exec::{evidence, ledger_events, ops};
use crate::{ReconcileError, ReconcilerDeps};

/// What is there now is published as its own discovery first, held until it is classified: no
/// window opens in which neither holds the agent's creates. Then this stale discovery ends once
/// its own Delete ops are settled; another id under the name proves this one gone, a relabel
/// does not.
async fn stale(
    deps: &ReconcilerDeps,
    e: &Enforcer,
    sandbox: &SandboxRef,
    now: SandboxObservation,
) -> Result<Done, ReconcileError> {
    let gone = now.sandbox.id != sandbox.id;
    if let Some(fresh) = discovery::listing(now) {
        e.publish_discovery(fresh);
    }
    settle_deletes(deps, sandbox, gone)
        .await
        .map(|()| Done::Obsolete)
}

/// One pass over an orphan: report, quarantine, delete. `Done::Ack` only once nothing is left.
/// `refused`: adoption was tried in this pass and refused, so a sandbox whose agent wants it is
/// still an orphan; otherwise one that becomes adoptable is left for adoption (RTM-003).
pub(super) async fn run(
    a: &Adoption,
    deps: &ReconcilerDeps,
    e: &Arc<Enforcer>,
    (s, refused): (&AdoptedSandbox, bool),
) -> Result<Done, ReconcileError> {
    let obs = &s.observation;
    let Some(id) = obs.sandbox.id.clone() else {
        return Ok(Done::Retry);
    };
    // An unreadable bundle stops the orphan; its Delete waits for a readable active one.
    let has_bundle = deps
        .bundles
        .active(&OrgId::default())
        .await
        .is_ok_and(|b| b.is_some());
    let first = lock(&a.reported).insert((id.clone(), has_bundle));
    if first {
        let action = if has_bundle {
            OrphanAction::StoppedDeleted
        } else {
            OrphanAction::Stopped
        };
        if !report(deps, obs, action).await {
            lock(&a.reported).remove(&(id, has_bundle));
            return Ok(Done::Retry);
        }
    }
    let sandbox = &obs.sandbox;
    // Gone, replaced or relabelled: acknowledged only once this name's Delete ops are settled
    // (a Delete that went through but whose finish failed), else retried.
    match crate::beat::within(deps.runtime.get_agent(sandbox)).await? {
        None => {
            return settle_deletes(deps, sandbox, true)
                .await
                .map(|()| Done::Ack);
        }
        // Another sandbox now holds the name, or this one was relabelled: this discovery is
        // stale, the next listing carries what is there now, and nothing here may be sent to it.
        Some(now) if !same_identity(&now, obs) => return stale(deps, e, sandbox, now).await,
        Some(now) if now.phase == SandboxPhase::Deleting => return Ok(Done::Retry),
        Some(_) => {}
    }
    let last = lock(&a.stops)
        .get(&id)
        .map(|b| b.counted(DiscoveryId::of(obs).as_ref(), e.incarnation(sandbox)));
    match e.stop_standing(sandbox, last) {
        Standing::Clear => {}
        Standing::Attached(_) | Standing::Wait => return Ok(Done::Retry),
        Standing::Resend(predecessor) => {
            let cancel = deps.cancel.child_token();
            let progressed = send(a, deps, e, (s, refused), predecessor, cancel).await?;
            return Ok(if progressed {
                Done::Progress
            } else {
                Done::Backoff
            });
        }
    }
    // Down. With no active bundle (fresh or lost state.db, or a failed read) orphans stay
    // stopped (RTM-014), and stay unacknowledged: a later bundle still deletes them.
    if has_bundle {
        // A failed, refused or merely accepted Delete waits out a growing backoff, so one that
        // keeps failing, or is accepted and never completes, writes a bounded number of journal
        // rows (RTM-014). A completed one is seen gone on the next pass.
        return Ok(match delete(deps, (s, refused)).await? {
            Deleted::Done => Done::Retry,
            Deleted::Accepted | Deleted::Failed => Done::Backoff,
        });
    }
    Ok(Done::Retry)
}

/// How one orphan Delete ended.
enum Deleted {
    /// Gone (or already absent).
    Done,
    /// Accepted: pending until the sandbox is seen gone.
    Accepted,
    /// The call failed, or the last check refused it: nothing was deleted.
    Failed,
}

/// One quarantine Stop: issued, its intent durable, its call through the invoker. The op and the
/// reads seen after its answer are remembered, so a retry waits for a later read that finds the
/// sandbox running.
async fn send(
    a: &Adoption,
    deps: &ReconcilerDeps,
    e: &Arc<Enforcer>,
    (s, refused): (&AdoptedSandbox, bool),
    predecessor: Option<fort_core::runtime::OpId>,
    cancel: CancellationToken,
) -> Result<bool, ReconcileError> {
    let sandbox = s.observation.sandbox.clone();
    let wanted = {
        let (deps, s) = (deps.clone(), s.clone());
        move || {
            let (deps, s) = (deps.clone(), s.clone());
            Box::pin(async move { still_this_orphan(&deps, &s, refused).await })
                as std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>
        }
    };
    let request = NonWorkerStopRequest {
        sandbox: sandbox.clone(),
        purpose: NonWorkerStopPurpose::OrphanQuarantine,
        predecessor,
        cancel,
        still_wanted: Arc::new(wanted),
    };
    let offer = e.issue_non_worker(&request).await?;
    let op = offer.op;
    let id = sandbox.id.clone();
    let done = e.submit_non_worker_stop(offer).await;
    if let (Some(id), Some(found)) = (id, DiscoveryId::of(&s.observation)) {
        let baseline = super::StopBaseline {
            found,
            incarnation: e.incarnation(&sandbox),
            op,
            reads: e.up_reads(&sandbox),
        };
        lock(&a.stops).insert(id, baseline);
    }
    // Only an answered Stop is progress: a refusal or a failed call waits, and backs off.
    Ok(matches!(done?, StopCallCompletion::Returned(Ok(()))))
}

/// The payload digest of an orphan's Delete op: the exact target, its workspace, name and
/// sandbox id, so two same-named orphans in different workspaces (or one name's successive
/// sandboxes) never share an op's recovery.
pub(super) fn orphan_digest(kind: OpKind, s: &SandboxRef) -> [u8; 32] {
    ops::PayloadDigest::new(kind, s.workspace.as_str(), s.name.as_str())
        .text("orphan")
        .text(s.id.as_ref().map_or("", SandboxId::as_str))
        .finish()
}

/// This route's own open Delete op: no agent, no project and no generation, which nothing else
/// issues, so nothing else resumes it.
fn orphan_delete(op: &RuntimeOp) -> bool {
    op.kind == OpKind::DeleteSandbox
        && op.agent_id.is_none()
        && op.project_id.is_none()
        && op.generation.is_none()
}

/// This exact target's own open orphan Delete op.
fn own_delete(op: &RuntimeOp, s: &SandboxRef) -> bool {
    orphan_delete(op)
        && op.target == s.name.as_str()
        && op.payload_digest == orphan_digest(OpKind::DeleteSandbox, s)
}

/// The open Delete ops this route left behind in an earlier lifetime (a finish that failed after
/// the call), read once before this lifetime's driver issues any: only these are ever ended.
pub(super) async fn leftovers(
    deps: &ReconcilerDeps,
) -> Result<Vec<fort_core::runtime::OpId>, ReconcileError> {
    let open = deps.ops.open_ops().await?;
    Ok(open
        .iter()
        .filter(|op| orphan_delete(op))
        .map(|op| op.id)
        .collect())
}

/// Ends the earlier lifetime's `leftovers`: a Delete is idempotent and the next pass over a
/// sandbox that is still there sends a fresh one, so nothing waits on them. One already ended
/// (by the driver's own settlement) is skipped; a Delete this lifetime issued is never touched.
pub(super) async fn end_leftovers(
    deps: &ReconcilerDeps,
    leftovers: &[fort_core::runtime::OpId],
) -> Result<(), ReconcileError> {
    let open = deps.ops.open_ops().await?;
    for op in open.iter().filter(|op| leftovers.contains(&op.id)) {
        ops::finish(deps, op.id, OpOutcome::Abandoned).await?;
    }
    Ok(())
}

/// Ends this exact sandbox's own open orphan Delete ops (never another sandbox's under the name):
/// `succeeded` for one whose call was attempted once the sandbox is `gone` (its postcondition
/// holds), `abandoned` for one never sent or when the sandbox is still there (relabelled).
pub(super) async fn settle_deletes(
    deps: &ReconcilerDeps,
    s: &SandboxRef,
    gone: bool,
) -> Result<(), ReconcileError> {
    for op in deps
        .ops
        .open_ops()
        .await?
        .iter()
        .filter(|op| own_delete(op, s))
    {
        let outcome = if gone && op.attempts > 0 {
            OpOutcome::Succeeded
        } else {
            OpOutcome::Abandoned
        };
        ops::finish(deps, op.id, outcome).await?;
    }
    Ok(())
}

/// One journalled Delete of an orphan: leftovers of an earlier attempt (a crash, or a failed
/// finish after the call) are ended first, then its own op, `runtime_write_requested`
/// `{cause: "orphan"}` awaited durable, a last check that the name still holds this exact orphan
/// (the adapter deletes by name), the call, and the op's outcome. An accepted delete stays
/// pending until the sandbox is seen gone.
async fn delete(
    deps: &ReconcilerDeps,
    (found, refused): (&AdoptedSandbox, bool),
) -> Result<Deleted, ReconcileError> {
    let s = &found.observation.sandbox;
    let kind = OpKind::DeleteSandbox;
    let digest = orphan_digest(kind, s);
    for op in deps
        .ops
        .open_ops()
        .await?
        .iter()
        .filter(|op| own_delete(op, s))
    {
        ops::finish(deps, op.id, OpOutcome::Abandoned).await?;
    }
    let spec = ops::OpSpec {
        kind,
        agent: None,
        project: None,
        generation: None,
        target: s.name.as_str().to_owned(),
        digest,
    };
    let op = ops::issue(deps, &spec).await?;
    let body =
        ledger_events::write_requested(None, op, RuntimeWrite::Delete, s.name.as_str(), "orphan");
    if let Err(error) = ledger_events::intent(deps, StreamRef::System, body).await {
        let _ = ops::finish(deps, op, OpOutcome::Abandoned).await;
        return Err(error);
    }
    if let Err(error) = ops::attempt(deps, op).await {
        let _ = ops::finish(deps, op, OpOutcome::Abandoned).await;
        return Err(error);
    }
    // The journal awaits leave time for another sandbox to take the name, or for this one to be
    // linked: changed or unreadable, nothing is deleted (A6, ENF-011).
    if !still_this_orphan(deps, found, refused).await {
        ops::finish(deps, op, OpOutcome::Abandoned).await?;
        return Ok(Deleted::Failed);
    }
    let result = crate::beat::within(deps.runtime.delete(s, op)).await;
    let (outcome, done) = match result {
        Ok(DeleteOutcome::Accepted) => (OpOutcome::Succeeded, Deleted::Accepted),
        Ok(_) | Err(RuntimeError::NotFound) => (OpOutcome::Succeeded, Deleted::Done),
        Err(_) => (
            OpOutcome::Failed("orphan_write_failed".to_owned()),
            Deleted::Failed,
        ),
    };
    ops::finish(deps, op, outcome).await?;
    Ok(done)
}

/// The name still holds this exact sandbox with the labels it was discovered with, not deleting,
/// and that fresh observation still classifies as an orphan. Unreadable, relabelled (a lost
/// managed-by, a live probe run's label) or replaced: `false`, so nothing is sent (ENF-011).
/// The classification's own store reads leave time for another sandbox to take the name, so
/// the exact sandbox is read again after it: the last await before the caller's by-name call.
pub(super) async fn still_this_orphan(
    deps: &ReconcilerDeps,
    found: &AdoptedSandbox,
    refused: bool,
) -> bool {
    let Some(now) = this_orphan_now(deps, found).await else {
        return false;
    };
    let fresh = AdoptedSandbox {
        observation: now,
        ..found.clone()
    };
    classify::still_orphan(deps, &fresh, refused).await
        && this_orphan_now(deps, found).await.is_some()
}

/// A fresh read of the name, when it still holds exactly the discovered sandbox, not deleting.
async fn this_orphan_now(
    deps: &ReconcilerDeps,
    found: &AdoptedSandbox,
) -> Option<SandboxObservation> {
    let s = &found.observation.sandbox;
    let Ok(Some(now)) = crate::beat::within(deps.runtime.get_agent(s)).await else {
        return None;
    };
    (same_identity(&now, &found.observation) && now.phase != SandboxPhase::Deleting).then_some(now)
}

/// The same sandbox id and the same `fort.io/*` labels: what the discovery was classified on.
fn same_identity(now: &SandboxObservation, then: &SandboxObservation) -> bool {
    DiscoveryId::of(now).is_some_and(|d| Some(d) == DiscoveryId::of(then))
}

/// At most this many `fort.io/*` labels in `sandbox_orphaned`, and these lengths (design/04).
const LABELS_MAX: usize = 32;
const KEY_MAX: usize = 64;
const VALUE_MAX: usize = 128;

/// The `fort.io/*` labels, bounded: a foreign sandbox's labels must never make the record
/// unsealable, and a rejected record must never keep an orphan running.
fn bounded_labels(labels: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let cut = |s: &str, n: usize| s.chars().take(n).collect::<String>();
    labels
        .iter()
        .filter(|(k, _)| k.starts_with("fort.io/"))
        .take(LABELS_MAX)
        .map(|(k, v)| (cut(k, KEY_MAX), cut(v, VALUE_MAX)))
        .collect()
}

/// `sandbox_orphaned`, durable: the bounded record, and, if even that is refused as invalid, one
/// carrying only the digest of the labels. `false` when the ledger is unavailable (retried).
async fn report(deps: &ReconcilerDeps, obs: &SandboxObservation, action: OrphanAction) -> bool {
    let record = |labels| {
        EntryBody::SandboxOrphaned(SandboxOrphaned {
            sandbox_id: obs
                .sandbox
                .id
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default(),
            sandbox_name: obs.sandbox.name.to_string(),
            labels,
            action,
        })
    };
    match evidence::durable(deps, StreamRef::System, record(bounded_labels(&obs.labels))).await {
        Ok(()) => true,
        Err(ReconcileError::Ledger(LedgerError::Invalid(_))) => {
            let digest = crate::exec::enforcer::labels_digest(&obs.labels);
            let only = BTreeMap::from([(
                "fort.io/labels_digest".to_owned(),
                Hash32::from_bytes(digest).to_string(),
            )]);
            evidence::durable(deps, StreamRef::System, record(only))
                .await
                .is_ok()
        }
        Err(_) => false,
    }
}

#[cfg(test)]
#[path = "orphan_tests.rs"]
mod tests;
