//! One journalled runtime write (design/06 §3.11 steps 1, 3 and 6): the `runtime_ops` row with
//! its payload digest, the attempt counted before the call, and the finish written last. Also
//! the D19 sandbox name a create targets, and the post-link step (`SandboxIndex::insert`, then
//! `GateRegistry::bind_sandbox`) shared by the fresh create, settlement and the worker's
//! per-pass re-run.

use std::collections::HashSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

use fort_core::gate::GateError;
use fort_core::runtime::{
    AgentDeployment, IntentHashes, OpId, RuntimeError, SandboxName, SandboxObservation,
    WorkspaceRef,
};
use fort_core::{AgentId, BundleHash, Generation, ProjectId, SandboxId};
use fort_store::StoreError;
use fort_store::types::{
    AgentRecord, AgentStatus, LinkSandbox, NewRuntimeOp, OpKind, OpOutcome, SandboxRecord,
};
use sha2::{Digest as _, Sha256};

use super::{Exec, Outcome, classify};
use crate::model::{DesiredAgent, ObservedAgent};
use crate::{ReconcileError, ReconcilerDeps};

/// A fresh version-4 op id from the OS random source. A source that fails is treated like an
/// I/O failure: nothing is written and the pass is retried.
pub(crate) fn new_op_id() -> Result<OpId, ReconcileError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| ReconcileError::Store(StoreError::Io))?;
    Ok(OpId::from_random(bytes))
}

/// A gate-registry failure aborts the step before the runtime write (design/06 §3.11, fail
/// closed). `ReconcileError` has no gate variant, so it is carried as a protocol error.
pub(crate) fn gate_error(e: &GateError) -> ReconcileError {
    ReconcileError::Runtime(RuntimeError::Protocol {
        detail: format!("gate registry: {e}"),
    })
}

/// What one journalled write targets (step 1).
#[derive(Clone, Debug)]
pub(crate) struct OpSpec {
    /// The write.
    pub kind: OpKind,
    /// The agent, for sandbox ops.
    pub agent: Option<AgentId>,
    /// The project.
    pub project: Option<ProjectId>,
    /// The generation, for sandbox ops.
    pub generation: Option<Generation>,
    /// Sandbox, workspace or provider name.
    pub target: String,
    /// See [`PayloadDigest`].
    pub digest: [u8; 32],
}

impl OpSpec {
    /// A sandbox op on `sbx` with the digest of its kind, workspace and name only (stop, start,
    /// delete: the request has no other field).
    pub(crate) fn sandbox(kind: OpKind, sbx: &SandboxRecord, project: ProjectId) -> Self {
        let digest = PayloadDigest::new(kind, sbx.workspace.as_str(), sbx.name.as_str()).finish();
        Self {
            kind,
            agent: Some(sbx.agent_id),
            project: Some(project),
            generation: Some(sbx.generation),
            target: sbx.name.as_str().to_owned(),
            digest,
        }
    }
}

/// Step 1: a new `issued` op (every write except a create, whose op `begin_generation` issues).
pub(crate) async fn issue(deps: &ReconcilerDeps, spec: &OpSpec) -> Result<OpId, ReconcileError> {
    issue_as(deps, spec, new_op_id()?).await
}

/// Issues the exact id already bound into an enforcer detection, before its intent.
pub(crate) async fn issue_as(
    deps: &ReconcilerDeps,
    spec: &OpSpec,
    id: OpId,
) -> Result<OpId, ReconcileError> {
    if spec.kind == OpKind::StopSandbox {
        return Err(missing("Stop requires an owned context"));
    }
    let op = NewRuntimeOp {
        id,
        kind: spec.kind,
        agent_id: spec.agent,
        project_id: spec.project,
        generation: spec.generation,
        target: spec.target.clone(),
        payload_digest: spec.digest,
        now: deps.clock.now(),
    };
    deps.ops.issue(op).await?;
    crate::beat::step();
    Ok(id)
}

/// Step 3: one more attempt, counted before the call (`attempts == 0` means never sent).
pub(crate) async fn attempt(deps: &ReconcilerDeps, id: OpId) -> Result<(), ReconcileError> {
    deps.ops.attempt(id).await?;
    crate::beat::step();
    Ok(())
}

/// Step 6, last: the op's outcome.
pub(crate) async fn finish(
    deps: &ReconcilerDeps,
    id: OpId,
    outcome: OpOutcome,
) -> Result<(), ReconcileError> {
    deps.ops.finish(id, outcome, deps.clock.now()).await?;
    crate::beat::step();
    Ok(())
}

/// `payload_digest`: SHA-256 of a canonical encoding of every non-secret request field. Each
/// field is written length-prefixed (u64, big-endian) in a fixed order, so two different
/// requests never share an encoding.
pub(crate) struct PayloadDigest(Sha256);

impl PayloadDigest {
    /// Kind, workspace and target, the fields every op has.
    pub(crate) fn new(kind: OpKind, workspace: &str, target: &str) -> Self {
        Self(Sha256::new())
            .text("fort/runtime-op/v1")
            .text(kind.as_str())
            .text(workspace)
            .text(target)
    }

    /// One field.
    pub(crate) fn field(mut self, bytes: &[u8]) -> Self {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.0.update(len.to_be_bytes());
        self.0.update(bytes);
        self
    }

    /// One text field.
    pub(crate) fn text(self, s: &str) -> Self {
        self.field(s.as_bytes())
    }

    /// Every `AgentDeployment` field: the agent, generation, bundle, the intent hashes (which
    /// hash the whole `RuntimeIntent`, design/06 §3.12.1), who applied it and the apply.
    pub(crate) fn deployment(self, d: &AgentDeployment) -> Self {
        self.text(&d.agent.id.to_string())
            .text(&d.agent.project_id.to_string())
            .text(d.agent.name.as_str())
            .field(&d.generation.get().to_be_bytes())
            .field(d.bundle_hash.as_bytes())
            .field(&d.hashes.static_hash)
            .field(&d.hashes.network_hash)
            .field(&d.hashes.intent_hash)
            .text(d.applied_by.as_str())
            .text(&d.apply_id.to_string())
    }

    /// The digest.
    pub(crate) fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

/// The D19 sandbox name: `"a"` + base32lower of the first 90 bits of
/// `sha256("fort/sandbox-name/v1" ‖ agent_id ‖ u64be(generation))` (design/06 §3.12.1), the
/// same derivation as the OpenShell adapter's, so `begin_generation` journals the name the
/// create makes.
pub(crate) fn sandbox_name(
    agent: AgentId,
    generation: Generation,
) -> Result<SandboxName, ReconcileError> {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let digest: [u8; 32] = Sha256::new()
        .chain_update(b"fort/sandbox-name/v1")
        .chain_update(agent.to_string())
        .chain_update(generation.get().to_be_bytes())
        .finalize()
        .into();
    let head = digest
        .first_chunk::<16>()
        .map_or(0, |h| u128::from_be_bytes(*h));
    let mut out = String::with_capacity(19);
    out.push('a');
    for i in 1..=18_u32 {
        let idx = usize::try_from((head >> (128 - 5 * i)) & 31).unwrap_or(0);
        out.extend(ALPHABET.get(idx).copied().map(char::from));
    }
    SandboxName::new(out).map_err(|_| ReconcileError::Store(StoreError::Corrupt))
}

/// Sandboxes whose post-link step completed in this process (impl-plan "After `link`").
#[derive(Debug, Default)]
pub(crate) struct Bound(Mutex<HashSet<SandboxId>>);

impl Bound {
    fn set(&self) -> MutexGuard<'_, HashSet<SandboxId>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The step completed for `id`.
    pub(crate) fn contains(&self, id: &SandboxId) -> bool {
        self.set().contains(id)
    }

    fn insert(&self, id: SandboxId) {
        self.set().insert(id);
    }

    /// `id` is gone.
    pub(crate) fn remove(&self, id: &SandboxId) {
        self.set().remove(id);
    }
}

/// The post-link step for a linked sandbox row: the ledger's routing, then the gate's binding;
/// both idempotent. Only a completed step enters `bound`.
pub(crate) async fn post_link(
    deps: &ReconcilerDeps,
    bound: &Bound,
    sbx: &SandboxRecord,
) -> Result<(), ReconcileError> {
    bind(deps, bound, sbx).await.map_err(|e| gate_error(&e))
}

async fn bind(deps: &ReconcilerDeps, bound: &Bound, sbx: &SandboxRecord) -> Result<(), GateError> {
    if let Some(enforcer) = deps.control.enforcer() {
        enforcer.register_link(sbx);
    }
    deps.sandbox_index.insert(
        sbx.sandbox_id.clone(),
        sbx.name.clone(),
        sbx.agent_id,
        sbx.generation,
    );
    let (id, agent, generation) = (sbx.sandbox_id.clone(), sbx.agent_id, sbx.generation);
    deps.gate
        .bind_sandbox(id, agent, generation, sbx.bundle_hash)
        .await?;
    bound.insert(sbx.sandbox_id.clone());
    Ok(())
}

/// Before planning: re-runs the post-link step for a live sandbox not bound in this process
/// (after a restart, or after a failed step), except for one being cleaned up (`pending`,
/// `deleting`, `crashed/bind_failed`), so a permanent bind failure never loops. A bind error
/// that ends the sandbox (`Internal`) goes to [`classify::bind_lost`]; `Some` ends the pass.
pub(crate) async fn rebind(
    ex: &Exec<'_>,
    d: &DesiredAgent,
    o: &ObservedAgent,
) -> Result<Option<Outcome>, ReconcileError> {
    let Some(sbx) = &o.sandbox else {
        return Ok(None);
    };
    let (status, reason) = (d.record.status, d.record.status_reason.as_str());
    if status == AgentStatus::Crashed && reason == classify::BIND_FAILED {
        return classify::bind_cleanup(ex, d, o, sbx).await;
    }
    let cleanup = matches!(
        status,
        AgentStatus::Pending | AgentStatus::Deleting | AgentStatus::Deleted
    );
    if cleanup || ex.bound.contains(&sbx.sandbox_id) {
        return Ok(None);
    }
    match bind(ex.deps, ex.bound, sbx).await {
        Ok(()) => Ok(None),
        Err(GateError::Internal) => classify::bind_lost(ex, d, o, sbx).await.map(Some),
        Err(err) => Err(gate_error(&err)),
    }
}

/// A created sandbox, linked under its create op with the deployment's own identity (the op
/// becomes `succeeded` and the agent takes `created.status`), then the post-link step. When the
/// other path linked this same create first, its row is kept ([`linked_first`]).
pub(crate) async fn link_created(
    deps: &ReconcilerDeps,
    bound: &Bound,
    r: &AgentRecord,
    created: Created<'_>,
) -> Result<SandboxRecord, ReconcileError> {
    let id = created
        .obs
        .sandbox
        .id
        .clone()
        .ok_or_else(|| missing("the created sandbox has no id"))?;
    let link = LinkSandbox {
        sandbox_id: id,
        agent_id: r.agent.id,
        generation: created.generation,
        name: created.obs.sandbox.name.clone(),
        workspace: created.workspace.clone(),
        bundle_hash: created.bundle,
        hashes: created.hashes,
        op: created.op,
        adopted: created.adopted,
        agent_status: created.status,
        now: deps.clock.now(),
    };
    let linked = match created.expected {
        Some(expected) => deps.sandboxes.link_expecting(link.clone(), expected).await,
        None => deps.sandboxes.link(link.clone()).await,
    };
    let sbx = match linked {
        Ok(sbx) => sbx,
        Err(StoreError::Constraint(PKEY)) => linked_first(deps, &link).await?,
        Err(e) => return Err(e.into()),
    };
    post_link(deps, bound, &sbx).await?;
    Ok(sbx)
}

/// The store's refusal of a second row for one sandbox id.
const PKEY: &str = "sandboxes_pkey";

/// A link refused because the sandbox already has a row (SPA-684). A probe agent's create
/// call runs outside the keyed queue, so a worker pass over that agent can settle the same open
/// create by name while the call is still waiting for its answer, and link the sandbox first.
/// When that row is this link, already made ([`same_link`]), it is kept and the post-link step
/// runs on it. Anything else under the sandbox's id keeps the refusal (fail closed): another
/// agent, generation, place, bundle or create op, an ended row, or hashes that are neither this
/// link's nor the sentinel. So the probe's link after settlement's stands down, while
/// settlement's sentinel link after the probe's is refused, and its next pass finds the sandbox
/// linked.
async fn linked_first(
    deps: &ReconcilerDeps,
    link: &LinkSandbox,
) -> Result<SandboxRecord, ReconcileError> {
    match deps.sandboxes.by_sandbox_id(&link.sandbox_id).await? {
        Some(row) if same_link(&row, link) => {
            // Only the probe flow races its own agent's passes: seen on any other path, it is a
            // new race worth knowing about.
            tracing::warn!(
                sandbox = %link.sandbox_id,
                op = %link.op,
                "a create was linked by another path first; its row is kept"
            );
            Ok(row)
        }
        _ => Err(StoreError::Constraint(PKEY).into()),
    }
}

/// `row` is the live row `l` would have written: the same sandbox, agent, generation, place,
/// bundle, adoption flag and create op. Its intent hashes are `l`'s, or the sentinel ones
/// settlement links with when it cannot rebuild the create's digest (a probe agent's deployment
/// is not the worker's to rebuild): those only make the planner replace the sandbox, and a
/// probe's finalization records the agent's own. The agent's status is not compared: the other
/// path set it in the same transaction, from its own read.
pub(crate) fn same_link(row: &SandboxRecord, l: &LinkSandbox) -> bool {
    row.ended_at.is_none()
        && row.sandbox_id == l.sandbox_id
        && row.agent_id == l.agent_id
        && row.generation == l.generation
        && row.name == l.name
        && row.workspace == l.workspace
        && row.bundle_hash == l.bundle_hash
        && (row.hashes == l.hashes || row.hashes == super::settle_create::sentinel())
        && row.adopted == l.adopted
        && row.last_op_id == l.op
}

/// What a successful `create_agent` returned, and what it was asked for.
pub(crate) struct Created<'a> {
    /// The runtime's answer.
    pub obs: &'a SandboxObservation,
    /// The workspace it was created in.
    pub workspace: &'a WorkspaceRef,
    /// The generation it deploys.
    pub generation: Generation,
    /// The bundle in its entry config.
    pub bundle: BundleHash,
    /// Its create op.
    pub op: OpId,
    /// The intent hashes it was created with (sentinel ones when they cannot be proven).
    pub hashes: IntentHashes,
    /// The agent's status after the link (`creating` for a fresh create; the current one for a
    /// create settled by name).
    pub status: AgentStatus,
    /// An adoption's create op settled by name: the row is adopted, so the adoption's
    /// bookkeeping is finished from it (`sandbox_adopted`, the revision).
    pub adopted: bool,
    /// Linked only while the agent's status is still this one (`link_expecting`): set where the
    /// row is read outside the executor's own writes, an adoption settled by name, so an apply
    /// in between is never overwritten.
    pub expected: Option<AgentStatus>,
}

/// A runtime answer that lacks a field the executor needs.
pub(crate) fn missing(detail: &str) -> ReconcileError {
    ReconcileError::Runtime(RuntimeError::Protocol {
        detail: detail.to_owned(),
    })
}

#[cfg(test)]
#[path = "ops_tests.rs"]
mod tests;
