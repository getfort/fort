//! The commit side of `ApplyBundle` (design/06 §3.13 steps 10–13): the stored bundle, the rows
//! and the `bundle_applied` entry `commit_apply` writes, the busy retries, the post-commit steps
//! (decision F1's refresh, the forbidden set, the gate load with decision A), and the start-up
//! re-hash.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use fort_config::DaemonConfig;
use fort_core::approval::{StopReason, StopTarget, StopVia};
use fort_core::gate::AgentIds;
use fort_core::ledger::payload::{AuthorisedBy, BundleApplied, EntryBody};
use fort_core::ledger::{Actor, LedgerDraft, StreamId, Via};
use fort_core::policy_ir::PolicyIr;
use fort_core::provider::ProviderStatus;
use fort_core::runtime::ApplyId;
use fort_core::{ActorRef, BundleHash};
use fort_store::StoreError;
use fort_store::repos::AgentRepo;
use fort_store::types::{CommitApply, Desired, StoredBundle};
use fort_warden_policy::diff;
use fort_warden_policy::ir::hash::intent_hashes;
use fort_warden_policy::ir::runtime::runtime_intents;

use super::project_ids;
use crate::error::ApiError;
use crate::services::apply_changes::{ApplyChanges, compare, empty_ir};
use crate::services::apply_desired::{bundle_diff, desired};
use crate::services::apply_env::landlock;
use crate::services::apply_proof::{Needs, StepUpRefusal};
use crate::services::apply_removal;
use crate::services::apply_tools::{self, PreCommit};
use crate::services::policy::blocking;
use crate::services::state::Services;

/// The busy-store retries of `commit_apply` (design/06 §3.13 step 11).
const COMMIT_RETRIES: [Duration; 3] = [
    Duration::from_millis(100),
    Duration::from_millis(300),
    Duration::from_millis(900),
];

/// `applied_by` as the `bundle_applied` actor.
fn ledger_actor(by: &ActorRef) -> Actor {
    if let Some(principal_id) = by.principal_id() {
        return Actor::Principal {
            principal_id,
            via: Via::Api,
            display: None,
        };
    }
    match by.as_str().strip_prefix("break-glass:").map(str::parse) {
        Some(Ok(uid)) => Actor::BreakGlass { uid },
        _ => Actor::System {},
    }
}

/// The re-add-before-removal answer (design/06 §2.5).
pub(crate) fn removal_pending() -> ApiError {
    ApiError::Precondition {
        reason: "removal_pending",
        message: "a removed object with this name is still being deleted; retry later",
    }
}

/// Aborts a staged apply; a failure leaves it staged for recovery, logged without detail.
pub(crate) async fn abort(s: &Services, id: ApplyId, reason: &str) {
    if s.deps
        .bundles
        .abort_apply(id, reason, s.clock.now())
        .await
        .is_err()
    {
        tracing::warn!(apply = %id, "abort_apply failed; the apply stays staged");
    }
}

/// `commit_apply`, retried 3 times while the store is busy.
pub(super) async fn commit_retrying(
    s: &Services,
    commit: CommitApply,
) -> Result<AgentIds, StoreError> {
    for delay in COMMIT_RETRIES {
        match s.deps.bundles.commit_apply(commit.clone()).await {
            Err(StoreError::Busy) => tokio::time::sleep(delay).await,
            other => return other.map(|(_, ids)| ids),
        }
    }
    s.deps
        .bundles
        .commit_apply(commit)
        .await
        .map(|(_, ids)| ids)
}

/// The full stored bundle: the engine's artefacts (a load failure changes nothing) and the IR
/// in JCS.
pub(super) async fn stored_bundle(
    s: &Services,
    tar: Vec<u8>,
    ir: &PolicyIr,
    by: &ActorRef,
) -> Result<StoredBundle, ApiError> {
    let engine = s.deps.engine.clone();
    let owned = ir.clone();
    let artefacts = blocking(move || engine.load(&owned).map(|l| engine.export(&l)))
        .await?
        .map_err(|_| ApiError::Internal)?;
    let file = |n: &str| artefacts.files.get(n).cloned().unwrap_or_default();
    Ok(StoredBundle {
        hash: ir.bundle_hash,
        ir_hash: ir.ir_hash,
        schema_version: ir.source_schema_version,
        ir_version: ir.ir_version,
        compiler_version: ir.compiler_version.clone(),
        engine_id: s.deps.engine.id(),
        source_tar: tar,
        ir_json: serde_jcs::to_string(ir).map_err(|_| ApiError::Internal)?,
        cedar_schema: file("schema.cedarschema"),
        cedar_policies: file("policies.cedar"),
        created_at: s.clock.now(),
        created_by: by.clone(),
    })
}

/// The commit-time provider answer (M10c gate 2 round 3).
pub(crate) fn provider_unavailable() -> ApiError {
    ApiError::Precondition {
        reason: "provider_unavailable",
        message: "a provider an agent declares is being created, deleted or is orphaned",
    }
}

/// Every provider an agent of `ir` declares is still `ready` or `degraded` now, under the apply
/// mutex: a delete (or a failed registration) between the compile and the commit refuses it.
async fn providers_registered(s: &Services, ir: &PolicyIr) -> Result<(), ApiError> {
    for (key, intent) in runtime_intents(ir) {
        if intent.providers.is_empty() {
            continue;
        }
        let project = s
            .deps
            .projects
            .resolve(&s.deps.org, key.project.as_str())
            .await?;
        let Some(project) = project else {
            return Err(provider_unavailable());
        };
        for p in &intent.providers {
            let row = s.deps.providers.get_by_name(&project.id, p).await?;
            let usable = row.is_some_and(|r| {
                matches!(
                    r.record.status,
                    ProviderStatus::Ready {} | ProviderStatus::Degraded { .. }
                )
            });
            if !usable {
                return Err(provider_unavailable());
            }
        }
    }
    Ok(())
}

/// What [`commit_rows`] builds the rows of.
pub(crate) struct Candidate<'a> {
    pub(crate) apply_id: ApplyId,
    /// The active bundle's IR; `None` for a first apply.
    pub(crate) active: Option<&'a PolicyIr>,
    pub(crate) ir: &'a PolicyIr,
    pub(crate) bundle: &'a StoredBundle,
    pub(crate) by: &'a ActorRef,
    /// The request's (or the stored row's) `allow_removals` (API-012).
    pub(crate) allow_removals: bool,
    /// How a widening apply was authorised (O1, API-013): the proof's evidence, from the request
    /// or from the stored envelope. A diff that widens commits only with it.
    pub(crate) authorised_by: Option<AuthorisedBy>,
}

/// `commit_apply`'s input for `ir` over `active`: the desired rows from the complete
/// comparison (tool-server placeholders per decision F1) and the `bundle_applied` entry,
/// once every declared provider is still registered and `allow_removals` covers every project
/// the comparison removes (API-012: every commit path builds its rows here).
pub(crate) async fn commit_rows(s: &Services, c: Candidate<'_>) -> Result<CommitApply, ApiError> {
    let Candidate {
        apply_id,
        active,
        ir,
        bundle,
        by,
        allow_removals,
        authorised_by,
    } = c;
    // No proof, no commit, on every path (a new apply, a replay finishing a staged row, start-up
    // recovery): a widening diff is committed only with the evidence of its proof.
    let from = active.map_or_else(|| empty_ir(ir), Clone::clone);
    if authorised_by.is_none() && diff(&from, ir).widenings > 0 {
        return Err(ApiError::StepUp(StepUpRefusal::Required(
            Needs::NoRecordedProof,
        )));
    }
    providers_registered(s, ir).await?;
    let changes: ApplyChanges = compare(active, ir, landlock(&s.config))?;
    apply_removal::confirm(&changes, allow_removals)?;
    let names = changes.projects.iter().map(|p| &p.name);
    let ids = project_ids(s, names).await?;
    let pre = PreCommit::read(s, &changes, &ids).await?;
    let rows = desired(ir, &changes, &|t| pre.spec_for(t))?;
    let now = s.clock.now();
    let body = EntryBody::BundleApplied(
        BundleApplied {
            bundle_hash: ir.bundle_hash,
            previous_bundle_hash: active.map(|a| a.bundle_hash),
            schema_version: bundle.schema_version,
            engine_id: bundle.engine_id.clone(),
            diff: bundle_diff(&changes),
            authorised_by,
        }
        .into(),
    );
    let system = StreamId::new("system").map_err(|_| ApiError::Internal)?;
    let record = LedgerDraft::new(system, now, ledger_actor(by), None, body)
        .map_err(|_| ApiError::Internal)?;
    Ok(CommitApply {
        apply_id,
        org_id: s.deps.org.clone(),
        projects: rows.projects,
        agents: rows.agents,
        tool_servers: rows.tool_servers,
        labels: rows.labels,
        record,
        now,
    })
}

/// Steps 4a–9 after a commit: the tool refresh, the forbidden set, the scope cache, the
/// authorisation set (a project the bundle first declares, design/05 §2.13), the gate load
/// (decision A on failure), then the reconciler and the feed. Every step runs whatever an
/// earlier one answered; the first failure is the answer.
pub(crate) async fn post_commit(
    s: &Services,
    hash: BundleHash,
    apply_id: ApplyId,
    ir: PolicyIr,
    ids: AgentIds,
) -> Result<(), ApiError> {
    let refreshed = apply_tools::refresh(s, &ir).await;
    s.deps.forbidden.rebuild(Some(&ir));
    s.scopes.invalidate();
    s.deps.project_set.project_set_changed().await;
    let loaded = s
        .deps
        .gate
        .load_bundle(hash, apply_id, Arc::new(ir), Arc::new(ids))
        .await;
    let result = if loaded.is_ok() {
        s.set_policy_loaded(true);
        refreshed.map(|_| ()).map_err(|_| ApiError::Internal)
    } else {
        // Decision A: a committed bundle the gate cannot load stops every agent.
        s.set_policy_loaded(false);
        stop_all(s).await;
        Err(ApiError::Internal)
    };
    s.deps.reconcile.enqueue_all();
    s.feed.notify_one();
    result
}

/// Stops every agent after a failed load. A failed stop is still in effect in memory
/// (`NotPersisted`); it is logged without its reason.
async fn stop_all(s: &Services) {
    let reason = StopReason::sanitized("policy load failed");
    let system = ActorRef::system();
    let stop = s
        .deps
        .stops
        .stop(StopTarget::All, &system, StopVia::Api, reason.as_ref());
    if stop.await.is_err() {
        tracing::error!("stop-all after a failed policy load did not persist");
    }
}

/// The start-up re-hash (design/06 §3.13, R90, for M08i): every desired agent's intent hashes
/// with the current config, written where they differ. Returns how many agents changed.
pub async fn rehash_desired(
    agents: &dyn AgentRepo,
    active: &PolicyIr,
    cfg: &DaemonConfig,
) -> Result<u32, ApiError> {
    let landlock = landlock(cfg);
    let rows: HashMap<_, _> = agents
        .desired_all()
        .await?
        .into_iter()
        .filter(|r| r.desired == Desired::Present)
        .map(|r| (r.agent.key(), (r.agent.id, r.hashes)))
        .collect();
    let mut updates = Vec::new();
    for (key, intent) in runtime_intents(active) {
        let Some((id, old)) = rows.get(&key) else {
            continue;
        };
        let new = intent_hashes(&intent, landlock).map_err(|_| ApiError::Internal)?;
        if new != *old {
            updates.push((*id, new));
        }
    }
    if updates.is_empty() {
        return Ok(0);
    }
    Ok(agents.refresh_intent_hashes(&updates).await?)
}
