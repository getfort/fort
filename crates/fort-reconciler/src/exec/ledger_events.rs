//! The executor's ledger entries (design/04 §2.3, impl-plan "Ledger fields"). Every field the
//! planner's `Action::Ledger` does not carry has a named source: `AgentCommon` from the agent
//! row, the rest from the `(DesiredAgent, ObservedAgent)` snapshot the plan was made from, the
//! write's op and its sandbox row. Requested kinds are a write's intent, written once and
//! awaited durable before it (RTM-011); observed kinds get three attempts. An unknown kind is an
//! error, retried and never skipped.

use std::time::Duration;

use fort_core::approval::StopScope;
use fort_core::ledger::payload::{self, EntryBody, RedeployCause, RuntimeWrite, UngovernedCause};
use fort_core::ledger::{Actor, Hash32, LedgerError, LedgerRecord, StreamRef, U53};
use fort_core::runtime::{OpId, SandboxPhase};
use fort_core::{BundleHash, Generation, SandboxId, StopId};
use fort_store::types::{AgentRecord, RestartMode, SandboxRecord};

use crate::model::{DesiredAgent, ObservedAgent};
use crate::plan::AgentPlan;
use crate::{ReconcileError, ReconcilerDeps};

/// How long an entry may take to become durable.
pub(crate) const LEDGER_TIMEOUT: Duration = Duration::from_secs(5);
/// Attempts for an observed entry before the key is requeued (design/06 §3.17).
const OBSERVED_ATTEMPTS: u32 = 3;

/// `AgentCommon`, from the agent row (a row with no generation yet counts as the first, as the
/// stores write `agent_desired`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Common {
    pub generation: Generation,
    pub bundle_hash: BundleHash,
    pub intent_hash: Hash32,
}

impl Common {
    pub(crate) fn of(r: &AgentRecord) -> Self {
        Self {
            generation: r.generation.unwrap_or(Generation::FIRST),
            bundle_hash: r.bundle_hash,
            intent_hash: Hash32::from_bytes(r.hashes.intent_hash),
        }
    }
}

/// Builds an agent-stream payload: `AgentCommon` from `$c`, then the kind's own fields.
macro_rules! agent {
    ($variant:ident, $c:expr, { $($field:ident: $value:expr),* $(,)? }) => {{
        let c: Common = $c;
        EntryBody::$variant(payload::$variant {
            generation: c.generation,
            bundle_hash: c.bundle_hash,
            intent_hash: c.intent_hash,
            $($field: $value,)*
        })
    }};
}

/// What a plan was made from, for the fields its actions do not carry.
pub(crate) struct Facts<'a> {
    pub d: &'a DesiredAgent,
    pub o: &'a ObservedAgent,
    pub plan: &'a AgentPlan,
    pub crash_loop_limit: u32,
    pub common: Common,
}

fn record(
    deps: &ReconcilerDeps,
    stream: StreamRef,
    body: EntryBody,
) -> Result<LedgerRecord, ReconcileError> {
    let now = deps.clock.now();
    Ok(LedgerRecord::new(
        stream,
        now,
        Actor::System {},
        None,
        body,
        None,
    )?)
}

/// A write's intent: one append, awaited durable; an error means no call (RTM-011).
pub(crate) async fn intent(
    deps: &ReconcilerDeps,
    stream: StreamRef,
    body: EntryBody,
) -> Result<(), ReconcileError> {
    let rec = record(deps, stream, body)?;
    deps.ledger.record_durable(rec, LEDGER_TIMEOUT).await?;
    Ok(())
}

/// An observed entry: up to three attempts, then the pass fails and the key is requeued.
pub(crate) async fn observed(
    deps: &ReconcilerDeps,
    stream: StreamRef,
    body: EntryBody,
) -> Result<(), ReconcileError> {
    let rec = record(deps, stream, body)?;
    let mut last = LedgerError::Timeout;
    for _ in 0..OBSERVED_ATTEMPTS {
        match deps
            .ledger
            .record_durable(rec.clone(), LEDGER_TIMEOUT)
            .await
        {
            Ok(_) => return Ok(()),
            Err(e) => last = e,
        }
    }
    Err(last.into())
}

fn unknown_kind() -> ReconcileError {
    ReconcileError::Ledger(LedgerError::Invalid("unknown reconciler ledger kind"))
}

fn u53(n: u64) -> Result<U53, ReconcileError> {
    U53::new(n).map_err(|_| ReconcileError::Ledger(LedgerError::Invalid("value above 2^53")))
}

/// `sha256:<hex>` of the agent's pinned image.
pub(crate) fn image_digest(r: &AgentRecord) -> String {
    format!("sha256:{}", r.image.digest())
}

/// The image digest the observed sandbox runs (`…@sha256:<hex>`), for `deployed`: the sandbox's
/// own image, never the agent's latest desired one, which an apply during the create may have
/// changed. A sandbox with no observation or no pinned digest fails the entry (fail closed).
pub(crate) fn observed_digest(o: &ObservedAgent) -> Result<String, ReconcileError> {
    let image = o
        .runtime
        .as_ref()
        .map(|r| r.image.as_str())
        .unwrap_or_default();
    match image.rsplit_once('@') {
        Some((_, d))
            if d.len() == 71
                && d.starts_with("sha256:")
                && d[7..].bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Ok(d.to_owned())
        }
        _ => Err(ReconcileError::Ledger(LedgerError::Invalid(
            "deployed: the observed sandbox has no pinned image digest",
        ))),
    }
}

/// The op-carrying row kinds the planner puts right before a write: that write's intent.
pub(crate) fn is_requested(kind: &str) -> bool {
    matches!(
        kind,
        "policy_update_requested"
            | "redeploy_requested"
            | "agent_removal_requested"
            | "agent_crash_loop"
            | "agent_stop_requested"
            | "agent_start_requested"
            | "stop_violation_corrected"
            | "runtime_ungoverned_stop"
    )
}

/// `runtime_write_requested`: the intent of a write with no row kind of its own, with
/// `AgentCommon` on an agent stream (`common`) and without it on `system`.
pub(crate) fn write_requested(
    common: Option<Common>,
    op_id: OpId,
    write: RuntimeWrite,
    target: &str,
    cause: &str,
) -> EntryBody {
    EntryBody::RuntimeWriteRequested(payload::RuntimeWriteRequested {
        generation: common.map(|c| c.generation),
        bundle_hash: common.map(|c| c.bundle_hash),
        intent_hash: common.map(|c| c.intent_hash),
        op_id,
        write,
        target: target.to_owned(),
        cause: cause.to_owned(),
    })
}

/// The intent entry a row kind makes for the write `op_id` on `sbx`. `None` only for an
/// `agent_stop_requested` with no known `stop_id` (question 5: the caller writes
/// `runtime_write_requested` instead and never holds the Stop back).
pub(crate) fn requested(
    kind: &str,
    f: &Facts<'_>,
    op_id: OpId,
    sbx: &SandboxRecord,
    stop_id: Option<StopId>,
) -> Result<Option<EntryBody>, ReconcileError> {
    let (c, sandbox_id) = (f.common, sbx.sandbox_id.clone());
    let body = match kind {
        "policy_update_requested" => agent!(PolicyUpdateRequested, c, {
            op_id: op_id, sandbox_id: sandbox_id, from_policy_hash: sbx.policy_hash.clone(),
        }),
        "redeploy_requested" => agent!(RedeployRequested, c, {
            op_id: op_id, sandbox_id: sandbox_id, cause: redeploy_cause(f, sbx),
        }),
        "agent_removal_requested" => agent!(AgentRemovalRequested, c, {
            op_id: op_id, sandbox_id: Some(sandbox_id),
        }),
        "agent_crash_loop" => agent!(AgentCrashLoop, c, {
            op_id: op_id,
            sandbox_id: sandbox_id,
            restart_count: f.o.runtime.as_ref().map_or(0, |rt| rt.restart_count),
            limit: f.crash_loop_limit,
        }),
        "agent_stop_requested" => match stop_id {
            Some(stop_id) => agent_stop_requested(c, op_id, sandbox_id, stop_id),
            None => return Ok(None),
        },
        "agent_start_requested" => agent!(AgentStartRequested, c, {
            op_id: op_id, sandbox_id: sandbox_id,
        }),
        "stop_violation_corrected" => agent!(StopViolationCorrected, c, {
            op_id: op_id,
            sandbox_id: sandbox_id,
            observed_phase: f.o.runtime.as_ref().map_or("unknown", |rt| phase_text(rt.phase)).to_owned(),
        }),
        "runtime_ungoverned_stop" => agent!(RuntimeUngovernedStop, c, {
            op_id: op_id, sandbox_id: sandbox_id, cause: ungoverned_cause(f.o),
        }),
        _ => return Err(unknown_kind()),
    };
    Ok(Some(body))
}

/// A row kind with no op of its own (`agent_deleted`, `sandbox_lost`, `agent_completed`,
/// `agent_restarted`), from the snapshot.
pub(crate) fn plain(kind: &str, f: &Facts<'_>) -> Result<EntryBody, ReconcileError> {
    let c = f.common;
    if kind == "agent_deleted" {
        return Ok(agent!(AgentDeleted, c, {}));
    }
    let sandbox_id =
        f.o.sandbox
            .as_ref()
            .map(|s| s.sandbox_id.clone())
            .ok_or_else(unknown_kind)?;
    let rt = f.o.runtime.as_ref();
    let body = match kind {
        "sandbox_lost" => agent!(SandboxLost, c, {
            sandbox_id: sandbox_id,
            phase: rt.map(|r| phase_text(r.phase).to_owned()),
            failure_count: f.plan.next.as_ref().map_or(f.d.record.failure_count, |n| n.failure_count),
        }),
        "agent_completed" => agent!(AgentCompleted, c, {
            sandbox_id: sandbox_id, exit_code: rt.and_then(|r| r.exit_code),
        }),
        "agent_restarted" => agent!(AgentRestarted, c, {
            sandbox_id: sandbox_id,
            restart_count: rt.map_or(0, |r| r.restart_count),
            exit_code: rt.and_then(|r| r.exit_code),
        }),
        // Rows 17a/17b/17d: the cause is the one the row that chose the restart names on its
        // action, never inferred from an earlier outage's state.
        "sandbox_restart_after_gateway" => agent!(SandboxRestartAfterGateway, c, {
            sandbox_id: sandbox_id,
            cause: match restart_cause(f) {
                Some("gateway_extension_auth") => {
                    payload::RestartAfterGatewayCause::GatewayExtensionAuth
                }
                Some("supervisor_exited") => payload::RestartAfterGatewayCause::SupervisorExited,
                _ => payload::RestartAfterGatewayCause::GatewayRestart,
            },
        }),
        _ => return Err(unknown_kind()),
    };
    Ok(body)
}

/// The `cause` detail of the plan's `sandbox_restart_after_gateway` action, if any.
fn restart_cause<'p>(f: &Facts<'p>) -> Option<&'p str> {
    f.plan.actions.iter().find_map(|a| match a {
        crate::plan::Action::Ledger { kind, detail }
            if *kind == "sandbox_restart_after_gateway" =>
        {
            detail.get("cause").map(String::as_str)
        }
        _ => None,
    })
}

/// `deploy_requested`: the create's intent, from the `begin_generation` target and the image.
pub(crate) fn deploy_requested(
    c: Common,
    op_id: OpId,
    sbx_name: &str,
    r: &AgentRecord,
) -> Result<EntryBody, ReconcileError> {
    let sandbox_name = fort_core::runtime::SandboxName::new(sbx_name)
        .map_err(|_| ReconcileError::Ledger(LedgerError::Invalid("sandbox name")))?;
    Ok(agent!(DeployRequested, c, {
        op_id: op_id, sandbox_name: sandbox_name, image_digest: image_digest(r),
    }))
}

/// `deployed` (row 6): the create op of the linked row and the revision recorded for it.
pub(crate) fn deployed(
    c: Common,
    sbx: &SandboxRecord,
    image_digest: String,
    version: u64,
    policy_hash: &str,
) -> Result<EntryBody, ReconcileError> {
    Ok(agent!(Deployed, c, {
        op_id: sbx.last_op_id,
        sandbox_id: sbx.sandbox_id.clone(),
        sandbox_name: sbx.name.clone(),
        image_digest: image_digest,
        policy_version: u53(version)?,
        policy_hash: policy_hash.to_owned(),
    }))
}

/// `deploy_failed`.
pub(crate) fn deploy_failed(c: Common, op_id: OpId, code: &str) -> EntryBody {
    agent!(DeployFailed, c, { op_id: op_id, error_code: code.to_owned(), detail: None })
}

/// `policy_updated` (row 11).
pub(crate) fn policy_updated(
    c: Common,
    op_id: OpId,
    sandbox_id: SandboxId,
    version: u64,
    policy_hash: &str,
) -> Result<EntryBody, ReconcileError> {
    Ok(agent!(PolicyUpdated, c, {
        op_id: op_id,
        sandbox_id: sandbox_id,
        policy_version: u53(version)?,
        policy_hash: policy_hash.to_owned(),
    }))
}

/// `policy_update_failed` (row 12).
pub(crate) fn policy_update_failed(
    c: Common,
    op_id: OpId,
    sandbox_id: SandboxId,
    attempt: u32,
    code: &str,
) -> EntryBody {
    agent!(PolicyUpdateFailed, c, {
        op_id: op_id,
        sandbox_id: sandbox_id,
        attempt: u8::try_from(attempt).unwrap_or(u8::MAX),
        error_code: code.to_owned(),
    })
}

/// `agent_stop_requested`: a stop-switch Stop's intent, with the stop's id.
pub(crate) fn agent_stop_requested(
    c: Common,
    op_id: OpId,
    sandbox_id: SandboxId,
    stop_id: StopId,
) -> EntryBody {
    agent!(AgentStopRequested, c, { op_id: op_id, sandbox_id: sandbox_id, stop_id: stop_id })
}

/// `agent_stopped`, with the Stop op it reports.
pub(crate) fn agent_stopped(c: Common, op_id: OpId, sandbox_id: SandboxId) -> EntryBody {
    agent!(AgentStopped, c, { op_id: op_id, sandbox_id: sandbox_id })
}

/// `sandbox_deleted`.
pub(crate) fn sandbox_deleted(
    c: Common,
    op_id: OpId,
    sandbox_id: SandboxId,
    outcome: payload::SandboxDeleteOutcome,
) -> EntryBody {
    agent!(SandboxDeleted, c, { op_id: op_id, sandbox_id: sandbox_id, outcome: outcome })
}

/// Row 13's cause, from the snapshot: a sandbox of another OpenShell (M26a), else a RECREATE
/// request, else a static change, else image drift, else provider drift.
fn redeploy_cause(f: &Facts<'_>, sbx: &SandboxRecord) -> RedeployCause {
    let recreate =
        f.d.restart
            .as_ref()
            .is_some_and(|r| r.mode == RestartMode::Recreate);
    let image_drift = f.o.runtime.as_ref().is_some_and(|rt| {
        let want = f.d.record.image.digest().to_string();
        rt.image
            .rsplit_once("@sha256:")
            .is_none_or(|(_, seen)| !seen.eq_ignore_ascii_case(&want))
    });
    if f.o.runtime_stale {
        RedeployCause::RuntimeUpgraded
    } else if recreate {
        RedeployCause::RestartRecreate
    } else if sbx.hashes.static_hash != f.d.record.hashes.static_hash {
        RedeployCause::StaticChanged
    } else if image_drift {
        RedeployCause::ImageDrift
    } else {
        RedeployCause::ProvidersDrift
    }
}

/// Row 29's cause: an active global policy, else a runtime without Fort's extensions.
fn ungoverned_cause(o: &ObservedAgent) -> UngovernedCause {
    if o.policy.as_ref().is_some_and(|p| p.source_global) {
        UngovernedCause::GlobalPolicyActive
    } else {
        UngovernedCause::RuntimeNotGoverned
    }
}

/// A phase as design/06 writes it.
pub(crate) fn phase_text(p: SandboxPhase) -> &'static str {
    match p {
        SandboxPhase::Provisioning => "provisioning",
        SandboxPhase::Starting => "starting",
        SandboxPhase::Ready => "ready",
        SandboxPhase::Stopping => "stopping",
        SandboxPhase::Stopped => "stopped",
        SandboxPhase::Completed => "completed",
        SandboxPhase::Error => "error",
        SandboxPhase::Deleting => "deleting",
        SandboxPhase::Unknown => "unknown",
    }
}

/// How long the optional persisted `stop_id` lookup may take before a Stop goes out without it
/// (STP-006's 5 s leaves room for the intent and the call).
const STOP_ID_BUDGET: std::time::Duration = std::time::Duration::from_secs(1);

/// The read's value, or `None` when it fails or outlasts [`STOP_ID_BUDGET`].
pub(crate) async fn within_stop_id_budget<T, E>(
    read: impl std::future::Future<Output = Result<T, E>>,
) -> Option<T> {
    tokio::time::timeout(STOP_ID_BUDGET, read).await.ok()?.ok()
}

/// The `stop_id` of the newest active persisted stop covering `agent` (question 5, decided
/// (a)); `None` when none is found, the read fails or it takes longer than [`STOP_ID_BUDGET`],
/// so the Stop is never held back (its intent is then `runtime_write_requested`).
pub(crate) async fn stop_id(deps: &ReconcilerDeps, agent: fort_core::AgentId) -> Option<StopId> {
    let stops = within_stop_id_budget(deps.stop_records.load_active()).await?;
    stops
        .into_iter()
        .filter(|s| s.released_at.is_none())
        .filter(|s| s.scope == StopScope::All || s.scope == StopScope::Agent(agent))
        .max_by_key(|s| s.stopped_at)
        .map(|s| s.id)
}
