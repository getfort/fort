//! Start-up step 10 (design/06 §3.2, design/02 §4.1): the stops, the approval book and the
//! roles are restored whatever the bundle; then the active bundle is loaded into the gate and
//! every open sandbox is bound to it again. An older stored IR is `reapply_needed`: nothing is
//! loaded, the gate keeps denying, and a background task restores the sandboxes once a repair
//! has loaded a bundle (coordinator decisions `M08i2-r11 1b`, `M08i2-r12 1a`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use fort_api::ServicesHandle;
use fort_authz::IdentityService;
use fort_config::DaemonConfig;
use fort_core::Clock;
use fort_core::gate::{AgentIds, GateRegistry};
use fort_core::ids::OrgId;
use fort_core::policy_ir::{IR_VERSION, PolicyIr};
use fort_core::runtime::SandboxIndex;
use fort_store::repos::{AgentRepo, BundleRepo, ProbeRepo, SandboxMapRepo, ToolSecretRepo};
use fort_store::sqlite::SqliteStore;
use fort_store::types::{AgentRecord, ProbeIds};
use fort_toolhost::forbidden::ForbiddenCache;
use fort_warden_approvals::{ApprovalBook, Stops};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{Failures, StartFailure, failed};

/// What step 10 reads and loads; cloned into the `reapply_needed` task.
#[derive(Clone)]
pub(crate) struct BundleCtx {
    pub(crate) cfg: Arc<DaemonConfig>,
    pub(crate) store: Arc<SqliteStore>,
    pub(crate) stops: Arc<Stops>,
    pub(crate) book: Arc<ApprovalBook>,
    pub(crate) identity: Arc<IdentityService>,
    pub(crate) registry: Arc<dyn GateRegistry>,
    pub(crate) forbidden: Arc<ForbiddenCache>,
    pub(crate) index: Arc<SandboxIndex>,
    pub(crate) handle: ServicesHandle,
    pub(crate) clock: Arc<dyn Clock>,
}

/// What step 10 leaves for the rest of start-up.
pub(crate) struct BundleState {
    /// The stored IR is older than the engine's: `/readyz` says `reapply_needed`.
    pub(crate) reapply_needed: bool,
    /// Probe runs of earlier processes, cleaned at step 14.
    pub(crate) probe_runs: Vec<ProbeIds>,
}

/// Step 10.
pub(crate) async fn load(ctx: &BundleCtx) -> Result<BundleState, StartFailure> {
    const STEP: &str = "bundle";
    let probe_runs = before_bundle(ctx).await?;
    let org = OrgId::default();
    let Some(active) = BundleRepo::active(ctx.store.as_ref(), &org)
        .await
        .map_err(|e| failed(STEP, &e))?
    else {
        // A first install: the gate denies until the first ApplyBundle loads its bundle.
        ctx.handle.mark_policy_loaded();
        return Ok(BundleState {
            reapply_needed: false,
            probe_runs,
        });
    };
    let stored = BundleRepo::get(ctx.store.as_ref(), &active.bundle_hash).await;
    let stored = stored.map_err(|e| failed(STEP, &e))?;
    let stored = stored.ok_or_else(|| failed(STEP, &"the active bundle is not stored"))?;
    if stored.ir_version < IR_VERSION {
        log_reapply_needed(&active.bundle_hash, stored.ir_version);
        return Ok(BundleState {
            reapply_needed: true,
            probe_runs,
        });
    }
    let ir: PolicyIr = serde_json::from_str(&stored.ir_json)
        .map_err(|_| failed(STEP, &"the active bundle's IR does not decode"))?;
    let agents = agents(ctx).await?;
    let ids: AgentIds = agents
        .values()
        .map(|r| (r.agent.key(), r.agent.clone()))
        .collect();
    let ir = Arc::new(ir);
    ctx.registry
        .load_bundle(
            active.bundle_hash,
            active.apply_id,
            ir.clone(),
            Arc::new(ids),
        )
        .await
        .map_err(|e| failed(STEP, &e))?;
    ctx.forbidden.rebuild(Some(&ir));
    restore(ctx, &agents).await?;
    ctx.handle.mark_policy_loaded();
    fort_api::rehash_desired(ctx.store.as_ref(), &ir, &ctx.cfg)
        .await
        .map_err(|e| failed(STEP, &e))?;
    let secrets: &dyn ToolSecretRepo = ctx.store.as_ref();
    fort_api::rehash_tool_servers(ctx.store.as_ref(), secrets, ctx.store.as_ref(), &ir)
        .await
        .map_err(|e| failed(STEP, &e))?;
    ctx.handle.mark_tools_fresh();
    Ok(BundleState {
        reapply_needed: false,
        probe_runs,
    })
}

/// Whatever the bundle: stops start unloaded (every agent stopped) and the book unready, and a
/// later `ApplyBundle` initialises neither, so both are restored first. `rebuild` skips the
/// clock-regression check, so the first sweep runs it before anything serves and restored
/// grants are never usable after a clock rollback. Returns the earlier probe runs.
async fn before_bundle(ctx: &BundleCtx) -> Result<Vec<ProbeIds>, StartFailure> {
    const STEP: &str = "bundle";
    ctx.stops.load().await.map_err(|e| failed(STEP, &e))?;
    let now = ctx.clock.now();
    ctx.book.rebuild(now).await.map_err(|e| failed(STEP, &e))?;
    crate::wiring::approvals::abandon_apply_step_ups(ctx.store.as_ref(), now)
        .await
        .map_err(|e| failed(STEP, &e))?;
    ctx.book.sweep(now).await.map_err(|e| failed(STEP, &e))?;
    ctx.identity.start().await.map_err(|e| failed(STEP, &e))?;
    ProbeRepo::leftovers(ctx.store.as_ref())
        .await
        .map_err(|e| failed(STEP, &e))
}

/// The agents the gate knows: every live agent outside `fort-probe` (design/02 §4.1, R58),
/// `Absent` ones too, since their sandboxes may still be open while they are removed.
async fn agents(
    ctx: &BundleCtx,
) -> Result<BTreeMap<fort_core::ids::AgentId, AgentRecord>, StartFailure> {
    let rows = AgentRepo::desired_all(ctx.store.as_ref()).await;
    let rows = rows.map_err(|e| failed("bundle", &e))?;
    Ok(rows
        .into_iter()
        .filter(|r| !r.agent.project_name.is_probe())
        .map(|r| (r.agent.id, r))
        .collect())
}

/// Every open sandbox bound to the loaded bundle again, in the reconciler's deploy order: the
/// index, the stage, the bind, then the commit for the agent's deployed generation. A stage or
/// bind error fails start-up (design/02 §4.1). A sandbox whose agent is gone or is a probe's is
/// left unbound, so the gate denies it, and the reconciler ends it.
pub(crate) async fn restore_sandboxes(ctx: &BundleCtx) -> Result<usize, StartFailure> {
    let agents = agents(ctx).await?;
    restore(ctx, &agents).await
}

async fn restore(
    ctx: &BundleCtx,
    agents: &BTreeMap<fort_core::ids::AgentId, AgentRecord>,
) -> Result<usize, StartFailure> {
    const STEP: &str = "sandboxes";
    let live = SandboxMapRepo::live_all(ctx.store.as_ref()).await;
    let mut bound = 0;
    for row in live.map_err(|e| failed(STEP, &e))? {
        let Some(agent) = agents.get(&row.agent_id) else {
            log_unbound(&row.sandbox_id);
            continue;
        };
        let (sandbox, generation, bundle) = (row.sandbox_id, row.generation, row.bundle_hash);
        ctx.index
            .insert(sandbox.clone(), row.name, row.agent_id, generation);
        ctx.registry
            .stage_deployment(&agent.agent, generation, bundle, None)
            .await
            .map_err(|e| failed(STEP, &e))?;
        ctx.registry
            .bind_sandbox(sandbox, row.agent_id, generation, bundle)
            .await
            .map_err(|e| failed(STEP, &e))?;
        if agent.generation == Some(generation) {
            ctx.registry
                .commit_deployment(row.agent_id, generation, bundle)
                .await;
        }
        bound += 1;
    }
    tracing::info!(step = STEP, bound, "open sandboxes bound");
    Ok(bound)
}

/// While `reapply_needed` is set: once a repair has loaded a bundle (`policy_loaded`, set only
/// after a fully successful load), the open sandboxes are bound again, then `reapply_needed` is
/// cleared. A restore error leaves it set (the gate keeps denying) and is retried next tick.
pub(crate) fn watch_repair(
    ctx: BundleCtx,
    failures: Arc<Failures>,
    cancel: CancellationToken,
    tasks: &TaskTracker,
) {
    tasks.spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = cancel.cancelled() => return,
                _ = tick.tick() => {}
            }
            if !ctx.handle.policy_loaded() {
                continue;
            }
            if restore_sandboxes(&ctx).await.is_ok() {
                failures.clear_reapply_needed();
                tracing::info!("policy repaired: reapply_needed cleared");
                return;
            }
        }
    });
}

fn log_unbound(sandbox: &fort_core::ids::SandboxId) {
    tracing::warn!(%sandbox, "open sandbox of no known agent left unbound");
}

fn log_reapply_needed(bundle: &fort_core::ids::BundleHash, stored_ir: u32) {
    tracing::warn!(
        bundle = %bundle,
        stored_ir,
        engine_ir = IR_VERSION,
        "the active bundle was compiled for an older engine; change the policy source (a \
         comment is enough) and run fort apply"
    );
}
