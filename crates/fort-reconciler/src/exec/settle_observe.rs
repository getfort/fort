//! Settlement by observation (impl-plan "Settlement and recovery"): an update's revision, and
//! sent stop, start and delete ops, which are never replayed with the same id (a replay only
//! returns OpenShell's cached answer, which may no longer reflect the sandbox).
//!
//! **Replacement first** for every fresh-op retry (`stop_retry`, `start_retry`, `delete_retry`):
//! the old op stays open through any backoff; the fresh op is issued and its intent awaited
//! durable; then the old op is `abandoned`; then the call. A crash at any point leaves at least
//! one open op for the sandbox, and duplicates converge.

use fort_core::TimestampMs;
use fort_core::ledger::payload::{RuntimeWrite, SandboxDeleteOutcome};
use fort_core::runtime::{OpId, PolicyLoadStatus, PolicyObservation, SandboxPhase};
use fort_store::StoreError;
use fort_store::types::{AgentRecord, AgentStatus, OpKind, OpOutcome, RuntimeOp, SandboxRecord};

use super::calls::{Answer, sandbox_key};
use super::classify::{self, Failed};
use super::ops::{self, OpSpec};
use super::settle::{self, Check, Cx, Done, Guard, Replay, Seen};
use super::{Outcome, Run, Step, agent, permit, results, settle_delete};
use crate::ReconcileError;

pub(super) use super::settle_delete::{sandbox_gone, send_delete};

const OP_ID: &str = "fort.io/op-id";

/// The op that stored the revision `policy_status` shows (its `fort.io/op-id`).
fn revision_op(p: &PolicyObservation) -> Option<OpId> {
    p.provenance.get(OP_ID).and_then(|v| v.parse().ok())
}

/// The loaded revision's deployment provenance is the current row's: its bundle, its intent
/// (`sha256(static ‖ network)`, so both hashes) and its apply.
pub(super) fn provenance_matches(p: &PolicyObservation, r: &AgentRecord) -> bool {
    let get = |k: &str| p.provenance.get(k).map(String::as_str);
    let intent = r
        .hashes
        .intent_hash
        .iter()
        .fold(String::from("sha256:"), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        });
    get("fort.io/bundle-hash") == Some(r.bundle_hash.prefixed().as_str())
        && get("fort.io/intent-hash") == Some(intent.as_str())
        && r.policy_apply_id == get("fort.io/apply-id").and_then(|v| v.parse().ok())
}

fn failed(op: &RuntimeOp) -> Failed<'_> {
    Failed {
        op: op.id,
        kind: op.kind,
        target: &op.target,
        replay: op.attempts > 0,
    }
}

/// An update: its revision's result whatever the agent's status, else a replay, else lost.
pub(super) async fn update(cx: &Cx<'_, '_>, op: &RuntimeOp) -> Result<Done, ReconcileError> {
    let run = cx.run;
    let Some(sbx) = settle::target(cx, op).await? else {
        return lost(cx, op, None).await;
    };
    let rv = match settle::look(cx, &sbx).await {
        Seen::Up(obs) => obs.resource_version,
        Seen::Absent => return lost(cx, op, Some(&sbx)).await,
        Seen::Unknown => return Ok(Done::Open),
    };
    let pol = match settle::policy(cx, &sbx).await {
        Ok(Some(p)) => p,
        Ok(None) => return lost(cx, op, Some(&sbx)).await,
        Err(()) => return Ok(Done::Open),
    };
    if revision_op(&pol) == Some(op.id) {
        return match &pol.latest.status {
            PolicyLoadStatus::Loaded => {
                let matches = provenance_matches(&pol, &run.f.d.record);
                results::update_loaded(run, &sbx, op.id, &pol.latest, matches).await?;
                Ok(Done::Changed)
            }
            PolicyLoadStatus::Failed { .. } => {
                let code = results::POLICY_LOAD_FAILED;
                results::update_failed(run, &sbx, op.id, op.attempts, code).await?;
                classify::end(run.deps(), op.id, OpOutcome::Succeeded).await?;
                Ok(Done::Changed)
            }
            // Open only for its result once the agent left `updating`: not the planner's.
            PolicyLoadStatus::Pending if run.f.d.record.status != AgentStatus::Updating => {
                Ok(Done::Held)
            }
            PolicyLoadStatus::Pending => Ok(Done::Open),
            PolicyLoadStatus::Superseded => lost(cx, op, Some(&sbx)).await,
        };
    }
    replay_update(cx, op, &sbx, rv).await
}

/// An update with no revision of its own: replayed with its id when every rule holds (a denied
/// one on its doubling backoff), else lost.
async fn replay_update(
    cx: &Cx<'_, '_>,
    op: &RuntimeOp,
    sbx: &SandboxRecord,
    rv: u64,
) -> Result<Done, ReconcileError> {
    let (run, deps) = (cx.run, cx.deps());
    let dep = settle::deployment(run, sbx.generation).await?;
    let digest = dep
        .as_ref()
        .is_some_and(|d| agent::update_digest(sbx, d, rv) == op.payload_digest);
    if classify::refusal_kept(run, op).await? {
        return Ok(Done::Changed);
    }
    let d = run.f.d;
    let wanted = d.present && d.record.status == AgentStatus::Updating;
    let sref = Run::sandbox_ref(sbx);
    let check = Check {
        digest,
        wanted,
        guard: Guard::Sandbox(&sref),
    };
    let dep = match (settle::replayable(cx, op, check).await, dep) {
        (Replay::Go, Some(dep)) => dep,
        (Replay::Fenced, _) => return Ok(Done::Fenced),
        // Unknown knowledge or an admission hold does not make this update unwanted.
        (Replay::Unknown | Replay::Held, _) => return Ok(Done::Open),
        _ => return lost(cx, op, Some(sbx)).await,
    };
    let calls = &run.x.stops.ops;
    let denied = calls.answer(op.id) == Some(Answer::Denied);
    if denied && !cx.retry_due(cx.last_call(op), op.attempts) {
        return Ok(Done::Open);
    }
    settle::resume_intent(cx, op, RuntimeWrite::UpdatePolicy).await?;
    deps.gate
        .stage_deployment(
            &dep.agent,
            sbx.generation,
            dep.bundle_hash,
            Some(sbx.sandbox_id.clone()),
        )
        .await
        .map_err(|e| ops::gate_error(&e))?;
    ops::attempt(deps, op.id).await?;
    let call = calls.call(op.id, cx.now());
    let r = crate::beat::within(deps.runtime.update_policy(&sref, &dep, rv, op.id)).await;
    call.answer(Answer::of(&r));
    match r {
        Ok(_) => Ok(Done::Changed),
        Err(e) => Ok(Done::of(
            classify::failed(run, failed(op), Some(sbx), e).await?,
        )),
    }
}

/// No revision of the update, or no sandbox: `policy_update_failed {update_lost}`, a transition
/// that asks again at once while the row is `updating`, then `abandoned`.
async fn lost(
    cx: &Cx<'_, '_>,
    op: &RuntimeOp,
    sbx: Option<&SandboxRecord>,
) -> Result<Done, ReconcileError> {
    let (run, deps) = (cx.run, cx.deps());
    if let Some(sbx) = sbx {
        // A completed update keeps its completion: a newer revision or a gone sandbox never
        // abandons it (RTM-010).
        if results::completed_update(run, sbx, op).await? {
            return Ok(Done::Changed);
        }
        results::update_failed(run, sbx, op.id, op.attempts, "update_lost").await?;
    }
    if run.f.d.record.status == AgentStatus::Updating {
        let now = cx.now();
        classify::to_status(run, op.id, AgentStatus::Updating, "", |n| {
            n.next_attempt_at = Some(now);
        })
        .await?;
    }
    classify::end(deps, op.id, OpOutcome::Abandoned).await?;
    Ok(Done::Changed)
}

/// A Stop, by what the sandbox shows (an unsent one is sent now).
pub(super) fn stop(cx: &Cx<'_, '_>, op: &RuntimeOp) -> Result<Done, ReconcileError> {
    let enforcer = cx.deps().control.enforcer();
    let actor = enforcer.ok_or(StoreError::NotImplemented)?;
    super::enforcer::journal::recover(&actor, op.id);
    Ok(Done::Open)
}

/// The original restart window, never renewed by zero-attempt recovery.
fn unsent_restart_expired(cx: &Cx<'_, '_>, op: &RuntimeOp, now: TimestampMs) -> bool {
    let row = &cx.run.f.d.record;
    let timeout = cx.deps().config.ready_timeout.get();
    op.attempts == 0
        && row.status == AgentStatus::Restarting
        && row.next_attempt_at.map_or_else(
            || {
                now.duration_since(row.updated_at)
                    .is_some_and(|age| age > timeout)
            },
            |deadline| now > deadline,
        )
}

/// A Start, by what the sandbox shows; an unsent one waits for its Stop and goes out only on
/// a Stopped sandbox.
pub(super) async fn start(cx: &Cx<'_, '_>, op: &RuntimeOp) -> Result<Done, ReconcileError> {
    let Some(sbx) = settle::target(cx, op)
        .await?
        .filter(|s| s.ended_at.is_none())
    else {
        classify::end(cx.deps(), op.id, OpOutcome::Abandoned).await?;
        return Ok(Done::Changed);
    };
    let expired = unsent_restart_expired(cx, op, cx.now());
    let observed = if expired {
        Some(settle::look(cx, &sbx).await)
    } else {
        None
    };
    match &observed {
        Some(Seen::Unknown) => return Ok(Done::Open),
        Some(Seen::Up(obs)) if obs.phase == SandboxPhase::Unknown => return Ok(Done::Open),
        Some(Seen::Up(obs)) if obs.phase == SandboxPhase::Ready => {}
        Some(_) => {
            classify::end(cx.deps(), op.id, OpOutcome::Abandoned).await?;
            return Ok(Done::Changed);
        }
        None => {}
    }
    if op.attempts == 0
        && let Some(done) = resume_or_hold(cx, &sbx, expired).await?
    {
        return Ok(done);
    }
    let obs = match match observed {
        Some(observed) => observed,
        None => settle::look(cx, &sbx).await,
    } {
        Seen::Up(obs) => obs,
        Seen::Absent => {
            classify::end(cx.deps(), op.id, OpOutcome::Abandoned).await?;
            return Ok(Done::Changed);
        }
        Seen::Unknown => return Ok(Done::Open),
    };
    let outcome = match obs.phase {
        SandboxPhase::Ready => OpOutcome::Succeeded,
        SandboxPhase::Stopped => return start_stopped(cx, op, &sbx).await,
        SandboxPhase::Error | SandboxPhase::Completed => OpOutcome::Abandoned,
        _ => {
            // A stop or a removal wins: an unwanted Start no longer holds the agent.
            let wanted = settle::start_wanted(cx.run.f.d, &sbx);
            let timeout = cx.deps().config.ready_timeout.get();
            if wanted && cx.since(cx.last_call(op)) <= timeout {
                return Ok(Done::Open);
            }
            OpOutcome::Abandoned
        }
    };
    classify::end(cx.deps(), op.id, outcome).await?;
    Ok(Done::Changed)
}

/// An unsent Start's Stop first. Past the window, a restart with no Stop debt simply times
/// out in the caller; one whose Stop is still owed (an uncertain answer on a Ready sandbox)
/// keeps fresh restrictive Stop recovery, or that debt would hold the Start open forever.
async fn resume_or_hold(
    cx: &Cx<'_, '_>,
    sbx: &SandboxRecord,
    expired: bool,
) -> Result<Option<Done>, ReconcileError> {
    let stop_debt = start_has_stop_debt(cx, sbx).await?;
    if (!expired || stop_debt)
        && let Some(step) = super::enforcer::worker::resume_start(cx.run, sbx).await?
    {
        return Ok(Some(Done::of(step)));
    }
    // Failed/uncertain Stops also hold this continuation during retry backoff.
    // The original Ready phase cannot be the result of a never-issued Start.
    Ok(stop_debt.then_some(Done::Open))
}

/// The same conservative Stop debt hold applies to every unsent continuation.
async fn start_has_stop_debt(cx: &Cx<'_, '_>, sbx: &SandboxRecord) -> Result<bool, ReconcileError> {
    Ok(open_on(cx, sbx, OpKind::StopSandbox).await?
        || cx
            .deps()
            .control
            .enforcer()
            .is_none_or(|actor| actor.stop_debt(&Run::sandbox_ref(sbx))))
}

/// A Start on a Stopped sandbox: an unsent one goes out under the replay rules; a sent one
/// whose effect is gone gets a fresh op (`start_retry`); one no longer wanted is abandoned.
async fn start_stopped(
    cx: &Cx<'_, '_>,
    op: &RuntimeOp,
    sbx: &SandboxRecord,
) -> Result<Done, ReconcileError> {
    let (run, unsent) = (cx.run, op.attempts == 0);
    if !unsent && run.x.stops.ops.live(op.id) {
        return Ok(Done::Open);
    }
    let digest = !unsent || start_spec(run, sbx).digest == op.payload_digest;
    match start_replay(cx, op, sbx, digest, !unsent).await {
        Replay::Go if unsent => {
            settle::resume_intent(cx, op, RuntimeWrite::Start).await?;
            Ok(Done::of(send_start(run, sbx, op.id, false).await?))
        }
        Replay::Go if denied_waits(cx, op, sbx) => Ok(Done::Open),
        Replay::Go => replace(cx, op, sbx, OpKind::StartSandbox, "start_retry").await,
        Replay::Fenced => Ok(Done::Fenced),
        // A failed governance read decides nothing: a still-wanted Start keeps its op.
        // An unknown read or admission hold does not prove this Start unwanted.
        Replay::Unknown | Replay::Held => Ok(Done::Open),
        Replay::No => {
            classify::end(cx.deps(), op.id, OpOutcome::Abandoned).await?;
            Ok(Done::Changed)
        }
    }
}

/// A denied Start is retried with a fresh op on a doubling backoff: `true` while it waits.
fn denied_waits(cx: &Cx<'_, '_>, op: &RuntimeOp, sbx: &SandboxRecord) -> bool {
    let (calls, key) = (&cx.run.x.stops.ops, sandbox_key(&Run::sandbox_ref(sbx)));
    if calls.answer(op.id) != Some(Answer::Denied) {
        return false;
    }
    if !cx.retry_due(cx.last_call(op), calls.retries(&key).saturating_add(1)) {
        return true;
    }
    calls.retried(&key);
    false
}

/// The rules a Start goes out under: still wanted, the guard, and no degraded extension auth.
/// A `fresh` retry (a sent Start seen Stopped) gets a new op: no replay window applies.
async fn start_replay(
    cx: &Cx<'_, '_>,
    op: &RuntimeOp,
    sbx: &SandboxRecord,
    digest: bool,
    fresh: bool,
) -> Replay {
    let o = cx.run.f.o;
    // A sandbox of another OpenShell never starts again (M26a): a Start journalled before the
    // upgrade is ended, not sent or retried; one whose sandbox is unread waits.
    if o.runtime_stale {
        return Replay::No;
    }
    if o.runtime.is_none() {
        return Replay::Unknown;
    }
    let wanted = settle::start_wanted(cx.run.f.d, sbx) && !o.extension_auth.degraded;
    let sref = Run::sandbox_ref(sbx);
    if fresh {
        let guard = Guard::Sandbox(&sref);
        return if wanted {
            settle::guarded(cx, guard).await
        } else {
            Replay::No
        };
    }
    let check = Check {
        digest,
        wanted,
        guard: Guard::Sandbox(&sref),
    };
    settle::replayable(cx, op, check).await
}

fn start_spec(run: &Run<'_>, sbx: &SandboxRecord) -> OpSpec {
    OpSpec::sandbox(OpKind::StartSandbox, sbx, run.f.d.record.agent.project_id)
}

/// Another open op of `kind` on `sbx` (read fresh).
async fn open_on(
    cx: &Cx<'_, '_>,
    sbx: &SandboxRecord,
    kind: OpKind,
) -> Result<bool, ReconcileError> {
    let open = cx.deps().ops.open_ops().await?;
    Ok(open.iter().any(|op| {
        op.kind == kind && op.agent_id == Some(sbx.agent_id) && op.target == sbx.name.as_str()
    }))
}

/// A delete: absent ends it; present, a failed last call or one older than
/// `delete_wait_timeout` gets a fresh op after a doubling backoff; otherwise it stays open.
pub(super) async fn delete(cx: &Cx<'_, '_>, op: &RuntimeOp) -> Result<Done, ReconcileError> {
    let (run, deps) = (cx.run, cx.deps());
    let Some(sbx) = settle::target(cx, op).await? else {
        classify::end(deps, op.id, OpOutcome::Succeeded).await?;
        return Ok(Done::Changed);
    };
    if op.attempts == 0 && sbx.ended_at.is_none() {
        if let Some(done) = settle_delete::withdrawn(run, op, &sbx).await? {
            return Ok(done);
        }
        settle::resume_intent(cx, op, RuntimeWrite::Delete).await?;
        return Ok(Done::of(send_delete(run, &sbx, op.id, false).await?));
    }
    let calls = &run.x.stops.ops;
    match settle::look(cx, &sbx).await {
        Seen::Unknown => Ok(Done::Open),
        Seen::Absent => {
            let outcome = if calls.answer(op.id) == Some(Answer::Accepted) {
                SandboxDeleteOutcome::AcceptedGone
            } else {
                SandboxDeleteOutcome::Completed
            };
            sandbox_gone(run, &sbx, op.id, outcome).await?;
            Ok(Done::Changed)
        }
        Seen::Up(_) => {
            let last = cx.last_call(op);
            let failed = matches!(calls.answer(op.id), Some(Answer::Failed | Answer::Denied));
            let old = cx.since(last) >= deps.config.delete_wait_timeout.get();
            let key = sandbox_key(&Run::sandbox_ref(&sbx));
            if !(failed || old) || !cx.retry_due(last, calls.retries(&key).saturating_add(1)) {
                return Ok(Done::Open);
            }
            if let Some(done) = settle_delete::withdrawn(run, op, &sbx).await? {
                return Ok(done);
            }
            calls.retried(&key);
            replace(cx, op, &sbx, OpKind::DeleteSandbox, "delete_retry").await
        }
    }
}

/// A fresh op of `kind` for `old`'s sandbox, replacement first.
async fn replace(
    cx: &Cx<'_, '_>,
    old: &RuntimeOp,
    sbx: &SandboxRecord,
    kind: OpKind,
    cause: &str,
) -> Result<Done, ReconcileError> {
    let (run, deps) = (cx.run, cx.deps());
    let write = match kind {
        OpKind::StopSandbox => RuntimeWrite::Stop,
        OpKind::StartSandbox => RuntimeWrite::Start,
        _ => RuntimeWrite::Delete,
    };
    let spec = OpSpec::sandbox(kind, sbx, run.f.d.record.agent.project_id);
    let op = if kind == OpKind::StopSandbox {
        super::enforcer::worker::issue(
            run,
            sbx,
            super::enforcer::worker::purpose(run),
            Some(old.id),
        )
        .await?
    } else {
        ops::issue(deps, &spec).await?
    };
    run.write_requested(op, write, sbx.name.as_str(), cause)
        .await?;
    classify::end(deps, old.id, OpOutcome::Abandoned).await?;
    let step = match kind {
        OpKind::StopSandbox => send_stop(run, sbx, op, false).await?,
        OpKind::StartSandbox => send_start(run, sbx, op, false).await?,
        _ => send_delete(run, sbx, op, false).await?,
    };
    Ok(Done::of(step))
}

/// The attempt, then `Runtime.stop` in its own task; a failed call goes to `classify`.
pub(super) async fn send_stop(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    op: OpId,
    replay: bool,
) -> Result<Step, ReconcileError> {
    ops::attempt(run.deps(), op).await?;
    match run.send_stop(sbx, op).await {
        Ok(()) => Ok(Step::Continue),
        Err(e) => {
            let w = sandbox_failed(op, OpKind::StopSandbox, sbx, replay);
            classify::failed(run, w, Some(sbx), e).await
        }
    }
}

/// The attempt, then `Runtime.start` (earlier Stop calls on the sandbox stop standing).
pub(super) async fn send_start(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    op: OpId,
    replay: bool,
) -> Result<Step, ReconcileError> {
    let deps = run.deps();
    ops::attempt(deps, op).await?;
    let sref = Run::sandbox_ref(sbx);
    // OpenShell starts by name: after the attempt's own await, a fresh read proves the name still
    // holds this sandbox, and the permit judges that read, never the pass's older one. Gone or
    // replaced, nothing is sent (the op settles by observation); unreadable, it fails as an
    // unavailable runtime would.
    let kind = OpKind::StartSandbox;
    let now = match settle_delete::own_or_end(run, sbx, op, kind, replay).await? {
        Ok(now) => now,
        Err(step) => return Ok(step),
    };
    let fresh = crate::model::ObservedAgent {
        runtime: Some(now),
        ..run.f.o.clone()
    };
    if !permit::dispatchable(deps, run.f.d, &fresh, &sref).await {
        return Ok(Step::Halt(Outcome::Again));
    }
    // The permit's own reads leave time for another sandbox to take the name: the exact sandbox
    // is read again, the last await before the by-name call.
    if let Err(step) = settle_delete::own_or_end(run, sbx, op, kind, replay).await? {
        return Ok(step);
    }
    run.x.stops.void_stops_of(&sref);
    let call = run.x.stops.ops.call(op, deps.clock.now());
    let r = crate::beat::within(deps.runtime.start(&sref, op)).await;
    call.answer(Answer::of(&r));
    match r {
        Ok(()) => Ok(Step::Continue),
        Err(e) => {
            let w = sandbox_failed(op, OpKind::StartSandbox, sbx, replay);
            classify::failed(run, w, Some(sbx), e).await
        }
    }
}

pub(super) fn sandbox_failed(
    op: OpId,
    kind: OpKind,
    sbx: &SandboxRecord,
    replay: bool,
) -> Failed<'_> {
    Failed {
        op,
        kind,
        target: sbx.name.as_str(),
        replay,
    }
}
