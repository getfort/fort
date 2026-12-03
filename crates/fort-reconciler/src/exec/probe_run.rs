//! The executor's steps for a probe run's rows (design/06 §3.5.1; R79, R89). Probe agents are
//! outside the planner and the keyed queue, so [`crate::probe`] drives the steps in order: a
//! create ([`create`]), its finalization ([`finalize`]: the executor's own `deployed` and
//! `RecordPolicy` bookkeeping, called as the worker calls it) and a delete
//! ([`super::probe_delete`]).
//!
//! What is shared and what is copied. Shared: [`agent::send_create`], the finalization
//! bookkeeping, the ops and ledger helpers, and the [`Run`] built from the probe agent's own row
//! ([`Run::for_probe`]). Copied, on purpose: [`create`] repeats the front of `agent::create`
//! (`begin_generation`, the abandon on a generation mismatch, the `deploy_requested` intent),
//! because the probe must tell the enforcer about the run between that intent and the runtime
//! call (STP-006), and `agent::create` is built around the planner's `Run` and the main bundle's
//! fence. The delete's `send_delete` is likewise a second copy of `settle_delete::send_delete`
//! (identity by this run's label before the call, R101). A later fix to the executor's create
//! or delete does not reach these copies by itself: change both.
//!
//! The probe guard is [`guard::check_probe`]: the stop, held and governance checks without the
//! main-bundle fence (R79).
//!
//! A held restriction control is waited out ([`until_unheld`], SPA-691), before the guard and
//! again right before the create call. A hold can still begin in the narrow window between that
//! second wait and `send_create`'s own held check: the create is then refused as before
//! (`Unavailable`, fail closed) and the deploy fails. It is not retried, because the op issued by
//! `begin_generation` would stay open across a retry.

use std::time::{Duration, Instant};

use fort_core::runtime::{AgentDeployment, SandboxObservation};
use fort_core::{AgentId, Generation, ProjectId};
use fort_store::StoreError;
use fort_store::types::{BeginGeneration, OpKind, OpOutcome, SandboxRecord};

use super::classify::{self, Failed};
use super::enforcer::Enforcer;
use super::guard::{self, Verdict};
use super::ledger_events::{self, Common};
use super::ops;
use super::settle::Settlement;
use super::{Exec, Run, agent, project, results};
use crate::model::{DesiredAgent, ObservedAgent};
use crate::plan::{Action, AgentPlan};
use crate::{ReconcileError, ReconcilerDeps};
use fort_store::types::ProbeIds;

/// What a probe agent's [`Run`] is built for.
#[derive(Clone, Debug)]
pub(crate) enum ProbeStep {
    /// The create of this generation.
    Create(Generation),
    /// A linked create's finalization with the revision the runtime reports loaded.
    Finalize(Revision),
    /// A delete of the live sandbox.
    Remove,
}

/// The loaded policy revision `deployed` and `RecordPolicy` record.
#[derive(Clone, Debug)]
pub(crate) struct Revision {
    /// Its version.
    pub version: u64,
    /// The gateway's hash of it.
    pub policy_hash: String,
}

impl Revision {
    /// The same loaded revision.
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        self.version == other.version && self.policy_hash == other.policy_hash
    }
}

/// One probe agent's row with the plan and observation its [`Run`] borrows.
pub(crate) struct ProbeAgent {
    d: DesiredAgent,
    pub(super) o: ObservedAgent,
    pub(super) plan: AgentPlan,
}

impl ProbeAgent {
    /// The agent's fresh row for `step`; `None` when the row is gone. `sandbox` and `runtime`
    /// are the live row and the runtime's view of it, for the steps that act on a sandbox.
    pub(crate) async fn load(
        deps: &ReconcilerDeps,
        id: AgentId,
        step: &ProbeStep,
        sandbox: Option<SandboxRecord>,
        runtime: Option<SandboxObservation>,
    ) -> Result<Option<Self>, ReconcileError> {
        let Some(record) = deps.agents.get(id).await? else {
            return Ok(None);
        };
        let actions = match step {
            ProbeStep::Create(generation) => vec![Action::CreateAgent {
                generation: *generation,
            }],
            ProbeStep::Remove => vec![Action::Delete],
            ProbeStep::Finalize(rev) => vec![
                Action::Ledger {
                    kind: "deployed",
                    detail: std::collections::BTreeMap::new(),
                },
                Action::RecordPolicy {
                    version: rev.version,
                    policy_hash: rev.policy_hash.clone(),
                    bundle_hash: record.bundle_hash,
                    hashes: record.hashes,
                },
            ],
        };
        let d = DesiredAgent::new(record, deps.stops.is_stopped(id), |_| None);
        let o = ObservedAgent {
            sandbox,
            runtime,
            ..ObservedAgent::default()
        };
        Ok(Some(Self {
            d,
            o,
            plan: AgentPlan {
                next: None,
                actions,
            },
        }))
    }

    /// The live sandbox row this view acts on.
    pub(crate) fn sandbox(&self) -> Option<&SandboxRecord> {
        self.o.sandbox.as_ref()
    }

    /// Settles the creates still open for this agent (the executor's settlement of them, over
    /// the probe row), so a late create is found by name, linked and then deleted with the
    /// rest. Its other open ops are the probe flow's: a Delete is never retried by name through
    /// the executor's settlement, only after [`delete`]'s fresh identity read.
    pub(crate) async fn settle_creates(&self, x: &Exec<'_>) -> Result<Settlement, ReconcileError> {
        super::settle::settle_creates(x, &self.d, &self.o).await
    }
}

impl<'a> Run<'a> {
    /// The [`Run`] the create, finalization and delete steps take, for one probe agent.
    pub(crate) fn for_probe(x: &'a Exec<'a>, agent: &'a ProbeAgent) -> Self {
        Self::new(x, &agent.d, &agent.o, &agent.plan)
    }
}

pub(super) fn refused(what: &str) -> ReconcileError {
    ops::missing(what)
}

/// The workspace of the `fort-probe` project, through the executor's journalled step. A second
/// call reuses it.
pub(crate) async fn ensure_workspace(
    x: &Exec<'_>,
    project: ProjectId,
) -> Result<(), ReconcileError> {
    match project::ensure(x, project).await? {
        super::Outcome::Done => Ok(()),
        _ => Err(refused("the probe workspace is not ready")),
    }
}

/// The probe guard for `agent`: no fence, but a stop, a held control or an unknown or ungoverned
/// runtime refuses, and so does an unreadable governance (ENF-011).
async fn admitted(deps: &ReconcilerDeps, agent: AgentId) -> Result<(), ReconcileError> {
    let governance = guard::fresh_governance(deps, None).await;
    match guard::check_probe(deps, agent, governance) {
        Verdict::Pass => Ok(()),
        _ => Err(refused(
            "a stop or an unknown control state refuses the probe",
        )),
    }
}

/// How often a probe create held by the restriction control looks again.
const HELD_POLL: Duration = Duration::from_millis(50);

/// Waits while the restriction control holds `agent` (SPA-691): a hold is often brief (an edge
/// or poll in flight), and a probe create, unlike an agent's pass, is not retried, so one landing
/// in it failed the whole run. It only waits: nothing is sent while held, a stop refuses at once,
/// a shutting-down reconciler (`cancelled`) refuses at once, and a hold that outlasts `deadline`
/// fails the deploy (`Deadline`), as before (ENF-011).
async fn until_unheld(
    deps: &ReconcilerDeps,
    agent: AgentId,
    deadline: Instant,
) -> Result<(), ReconcileError> {
    let mut said = None;
    loop {
        if deps.stops.is_stopped(agent).is_some() {
            return Err(refused("a stop refuses the probe"));
        }
        let Some(reason) = deps.control.held_reason(Some(agent)) else {
            return Ok(());
        };
        if reason == "cancelled" {
            return Err(refused("the reconciler is shutting down"));
        }
        if said != Some(reason) {
            tracing::debug!(agent = %agent, reason, "probe create waits: the restriction control holds it");
            said = Some(reason);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ReconcileError::Deadline);
        }
        tokio::time::sleep(HELD_POLL.min(left)).await;
    }
}

/// One probe agent's create (design/06 §3.11 row 3): the guard, `begin_generation` (which
/// issues the op), `deploy_requested` awaited durable, the enforcer told about the run, then the
/// call, `link` and the post-link step. A refused or failed create sends no further write.
pub(crate) async fn create(
    x: &Exec<'_>,
    agent: &ProbeAgent,
    dep: &AgentDeployment,
    enforcer: &Enforcer,
    ids: &ProbeIds,
    deadline: Instant,
) -> Result<SandboxRecord, ReconcileError> {
    let deps = x.deps;
    until_unheld(deps, dep.agent.id, deadline).await?;
    admitted(deps, dep.agent.id).await?;
    let mut run = Run::for_probe(x, agent);
    let ws = agent::workspace(&run).await?;
    let name = ops::sandbox_name(dep.agent.id, dep.generation)?;
    let op = ops::new_op_id()?;
    let begin = BeginGeneration {
        id: dep.agent.id,
        expected_status: run.status,
        expected_generation: run.generation,
        op,
        target: name.clone(),
        payload_digest: agent::create_digest(&ws, name.as_str(), dep),
        now: deps.clock.now(),
    };
    let (rec, _) = deps.agents.begin_generation(begin).await?;
    (run.status, run.generation) = (rec.status, rec.generation);
    run.f.common = Common::of(&rec);
    if rec.generation != Some(dep.generation) {
        ops::finish(deps, op, OpOutcome::Abandoned).await?;
        return Err(ReconcileError::Store(StoreError::Conflict));
    }
    let body = ledger_events::deploy_requested(run.f.common, op, name.as_str(), &rec)?;
    ledger_events::intent(deps, run.stream(), body).await?;
    // Before the create call, so the sandbox is supervised from its first moment (STP-006).
    enforcer.register_probe(dep.agent.id, ids);
    until_unheld(deps, dep.agent.id, deadline).await?;
    match agent::send_create(&run, dep, &ws, op).await? {
        Ok(sbx) => Ok(sbx),
        Err(e) => {
            let failed = Failed {
                op,
                kind: OpKind::CreateSandbox,
                target: name.as_str(),
                replay: false,
            };
            classify::failed(&run, failed, None, e.clone()).await?;
            Err(ReconcileError::Runtime(e))
        }
    }
}

/// A linked create's finalization, in the executor's own order: `deployed` with the revision
/// the runtime reports loaded, then `RecordPolicy` on the sandbox row and the gate's commit.
pub(crate) async fn finalize(x: &Exec<'_>, agent: &ProbeAgent) -> Result<(), ReconcileError> {
    let mut run = Run::for_probe(x, agent);
    for action in &agent.plan.actions {
        results::bookkeeping(&mut run, action).await?;
    }
    Ok(())
}
