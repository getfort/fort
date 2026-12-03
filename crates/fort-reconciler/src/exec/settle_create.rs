//! Settlement of an open create (impl-plan "Settlement and recovery", create): replayed with
//! its own id when the replay rules hold, else settled by name. A create never results in a
//! second sandbox for one `(agent, generation)` (RTM-006): its name is the generation's.
//!
//! - **Found** with our `fort.io/op-id`: linked with the original deployment's identity, never
//!   the current row's. `bundle_hash` comes from `fort.io/bundle-hash` (that bundle must be
//!   stored, else the op is abandoned and the sandbox left as an orphan for M08e2); the hashes
//!   are the row's when the digest matched, else [`sentinel`] ones no desired intent can equal,
//!   so the planner replaces the sandbox under the current bundle (row 13). Then the post-link
//!   step.
//! - **Absent**, or another op's: open for [`CREATE_SETTLE_WINDOW`] from the later of the last
//!   attempt and the moment the op became unreplayable, then `abandoned` with `deploy_failed
//!   {create_lost}`. A create the runtime answered with an unknown outcome (SPA-620) uses
//!   `reconciler.uncertain_settle_window` (60 s) instead. A create held only by the guard is
//!   never abandoned.

use std::time::Duration;

use fort_core::ledger::payload::RuntimeWrite;
use fort_core::runtime::{
    IntentHashes, OpId, SandboxName, SandboxObservation, SandboxRef, WorkspaceRef,
};
use fort_core::{BundleHash, Generation};
use fort_store::types::{AgentRecord, AgentStatus, OpOutcome, RuntimeOp};
use sha2::{Digest as _, Sha256};

use super::classify::{self, Failed};
use super::ops::{self, Created};
use super::settle::{self, Check, Cx, Done, Guard, OBSERVE_BUDGET, Replay};
use super::{Run, agent, ledger_events};
use crate::ReconcileError;

/// How long an absent, unreplayable create stays open before it is given up.
pub(super) const CREATE_SETTLE_WINDOW: Duration = Duration::from_mins(5);

const BUNDLE_HASH: &str = "fort.io/bundle-hash";

/// What a lookup by name found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Found {
    /// Ours: linked, post-link step done.
    Linked,
    /// Ours, but its bundle is not stored: abandoned.
    Abandoned,
    /// Absent, or another op's sandbox.
    Absent,
    /// The read failed or outlasted its budget.
    Unknown,
}

/// Static and network hashes no desired intent can equal, with `intent = sha256(static ‖
/// network)`, the form both stores keep.
pub(super) fn sentinel() -> IntentHashes {
    let (static_hash, network_hash) = ([0; 32], [0; 32]);
    let intent_hash = Sha256::new()
        .chain_update(static_hash)
        .chain_update(network_hash)
        .finalize()
        .into();
    IntentHashes {
        static_hash,
        network_hash,
        intent_hash,
    }
}

/// Settles one open create.
pub(super) async fn settle(cx: &Cx<'_, '_>, op: &RuntimeOp) -> Result<Done, ReconcileError> {
    let run = cx.run;
    let d = run.f.d;
    let Some(generation) = op.generation else {
        return Ok(Done::Open);
    };
    let ws = agent::workspace(run).await?;
    let dep = settle::deployment(run, generation).await?;
    let digest = dep
        .as_ref()
        .is_some_and(|dep| agent::create_digest(&ws, &op.target, dep) == op.payload_digest);
    if run.f.o.sandbox.is_none() && classify::refusal_kept(run, op).await? {
        return Ok(Done::Changed);
    }
    let wanted = d.present
        && d.record.status == AgentStatus::Creating
        && d.record.generation == Some(generation)
        && run.f.o.sandbox.is_none();
    let check = Check {
        digest,
        wanted,
        guard: Guard::Create,
    };
    let replay = settle::replayable(cx, op, check).await;
    if let (Replay::Go, Some(dep)) = (replay, dep) {
        settle::resume_intent(cx, op, RuntimeWrite::Create).await?;
        return match agent::send_create(run, &dep, &ws, op.id).await? {
            Ok(_) => Ok(Done::Changed),
            Err(e) => {
                let w = Failed {
                    op: op.id,
                    kind: op.kind,
                    target: &op.target,
                    replay: op.attempts > 0,
                };
                Ok(Done::of(classify::failed(run, w, None, e).await?))
            }
        };
    }
    // Looked up even while the replay is fenced: a late landing is linked, so a stop finds it.
    match observe(run, op, &ws, digest).await? {
        Found::Linked | Found::Abandoned => Ok(Done::Changed),
        Found::Unknown | Found::Absent if replay == Replay::Fenced => Ok(Done::Fenced),
        Found::Unknown => Ok(Done::Open),
        Found::Absent if matches!(replay, Replay::Held | Replay::Unknown) => Ok(Done::Open),
        Found::Absent => {
            let from = cx.last_call(op).max(unreplayable_since(cx, op));
            // An unknown outcome (SPA-620): the id can never succeed again, so it is given up
            // sooner, `reconciler.uncertain_settle_window` (60 s), and redeployed under a new op.
            let window = if cx.run.x.stops.ops.seen_uncertain(op.id) {
                cx.deps().config.uncertain_settle_window.get()
            } else {
                CREATE_SETTLE_WINDOW
            };
            if cx.since(from) < window {
                return Ok(Done::Open);
            }
            abandon_lost(run, op.id).await?;
            Ok(Done::Changed)
        }
    }
}

/// When the op became unreplayable: the first pass that saw it so, or once it passed
/// `op_resume_window`, whichever is earlier.
fn unreplayable_since(cx: &Cx<'_, '_>, op: &RuntimeOp) -> fort_core::TimestampMs {
    let window = cx.deps().config.op_resume_window.get();
    let aged = op.created_at.saturating_add(window);
    let seen = cx.run.x.stops.ops.seen_unreplayable(op.id);
    seen.map_or(aged, |s| s.min(aged))
}

/// The create's result when it is given up: `deploy_failed {create_lost}`, then `abandoned`.
async fn abandon_lost(run: &Run<'_>, op: OpId) -> Result<(), ReconcileError> {
    let body = ledger_events::deploy_failed(run.f.common, op, "create_lost");
    ledger_events::observed(run.deps(), run.stream(), body).await?;
    classify::end(run.deps(), op, OpOutcome::Abandoned).await
}

/// An `AlreadyExists` create: looked up by name in the same pass; `true` once linked.
pub(super) async fn found(run: &Run<'_>, op: OpId) -> Result<bool, ReconcileError> {
    let Some(op) = run.deps().ops.get(op).await? else {
        return Ok(false);
    };
    let ws = agent::workspace(run).await?;
    Ok(observe(run, &op, &ws, true).await? == Found::Linked)
}

/// Looks the create's sandbox up by its deterministic name and links it when it is ours.
async fn observe(
    run: &Run<'_>,
    op: &RuntimeOp,
    ws: &WorkspaceRef,
    digest: bool,
) -> Result<Found, ReconcileError> {
    let deps = run.deps();
    let (Ok(name), Some(generation)) = (SandboxName::new(&op.target), op.generation) else {
        return Ok(Found::Absent);
    };
    let sref = SandboxRef {
        workspace: ws.clone(),
        name,
        id: None,
    };
    let obs = match crate::beat::within(tokio::time::timeout(
        OBSERVE_BUDGET,
        deps.runtime.get_agent(&sref),
    ))
    .await
    {
        Ok(Ok(Some(obs))) => obs,
        Ok(Ok(None)) => return Ok(Found::Absent),
        Ok(Err(_)) | Err(_) => return Ok(Found::Unknown),
    };
    // Ours only as classification defers to it: this op's id, agent, generation and place.
    // Another sandbox under the name, or this one relabelled, is not ours to link (an orphan).
    let ours = crate::exec::enforcer::discovery::listing(obs.clone())
        .is_some_and(|s| crate::exec::enforcer::discovery::created_by(&s, op, ws));
    if !ours {
        return Ok(Found::Absent);
    }
    let bundle = obs
        .annotations
        .get(BUNDLE_HASH)
        .and_then(|v| v.strip_prefix("sha256:"))
        .and_then(|hex| hex.parse::<BundleHash>().ok());
    let stored = match bundle {
        Some(b) => deps.bundles.get(&b).await?.map(|_| b),
        None => None,
    };
    let Some(bundle) = stored else {
        tracing::warn!(op = %op.id, "a created sandbox names no stored bundle; left for adoption");
        abandon_lost(run, op.id).await?;
        return Ok(Found::Abandoned);
    };
    let r = &run.f.d.record;
    let created = created_for(op, (&obs, ws, generation, bundle), r, digest);
    ops::link_created(deps, run.x.bound, r, created).await?;
    Ok(Found::Linked)
}

/// The link of a create settled by name: the row's hashes when the create's digest matched, the
/// sentinel otherwise, and, for an adoption cut before its own link, the adoption's.
fn created_for<'a>(
    op: &RuntimeOp,
    (obs, ws, generation, bundle): (
        &'a SandboxObservation,
        &'a WorkspaceRef,
        Generation,
        BundleHash,
    ),
    r: &AgentRecord,
    digest: bool,
) -> Created<'a> {
    // An adoption cut before its link: the row's hashes on a matching fingerprint, and an
    // adopted row, whose bookkeeping (`sandbox_adopted`, the revision) is finished from it.
    let adopted = op.payload_digest == crate::adopt::digest(ws.as_str(), &op.target);
    Created {
        obs,
        workspace: ws,
        generation,
        bundle,
        op: op.id,
        hashes: if digest {
            r.hashes
        } else if adopted {
            crate::adopt::hashes_for(obs, &r.hashes)
        } else {
            sentinel()
        },
        // An adoption's status, as the adoption itself links it: a pending agent is creating.
        status: match r.status {
            AgentStatus::Pending if adopted => AgentStatus::Creating,
            other => other,
        },
        adopted,
        // An apply may reset the row while this pass reads the runtime: never overwritten.
        expected: adopted.then_some(r.status),
    }
}
