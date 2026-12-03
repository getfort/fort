//! Post-commit observations → ledger, and the op-id attribution check (design/07 §3.6,
//! ICP-003, ICP-008). Store lookups run within `committed_lookup_budget`; one that fails or runs
//! out falls back to the `system` stream and skips the attribution check, counted.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use fort_core::control_plane::{CommittedOp, RuntimePrincipal};
use fort_core::ledger::{StreamRef, U53};
use fort_core::ledger_payload::{
    Caller, EntryBody, PolicyRpc, RuntimePolicyCommitted, RuntimeProfilesCommitted,
    RuntimeProviderCommitted, RuntimeSandboxCommitted, RuntimeSandboxDeleteCommitted,
    RuntimeUnattributedCommit, SandboxCreateRpc, SandboxDeleteRpc,
};
use fort_core::runtime::{OpId, SandboxName, WorkspaceRef};
use fort_core::time::MonotonicInstant;
use fort_core::{AgentId, SandboxId};
use fort_store::StoreError;
use fort_store::types::{OpKind, OpState};

use super::rules::{AllowedWrite, kind_rpc};
use super::{ControlPlaneGuardImpl, caller_kind};

/// How many writes of each kind the memo holds.
const MEMO_CAP: usize = 4096;
/// How long past the intent TTL a remembered write waits for its post-commit.
const MEMO_GRACE: Duration = Duration::from_mins(1);

/// Records `op` (design/07 §3.6).
pub(super) async fn record(g: &ControlPlaneGuardImpl, op: CommittedOp, caller: &RuntimePrincipal) {
    let caller = caller_payload(caller);
    match op {
        CommittedOp::SandboxCreated {
            sandbox_id,
            name,
            workspace,
            labels,
            annotations,
        } => {
            let stream = agent_stream(labels.get("fort.io/agent"));
            let op_id = annotations.get("fort.io/op-id").cloned();
            let body = RuntimeSandboxCommitted {
                rpc: SandboxCreateRpc::CreateSandbox,
                sandbox_id: sandbox_id.clone(),
                sandbox_name: name.clone(),
                workspace,
                caller,
                op_id: op_id.clone(),
                mutation_id: None,
                policy_version: None,
                policy_hash: None,
                labels: labels
                    .into_iter()
                    .filter(|(k, _)| k.starts_with("fort.io/"))
                    .collect(),
            };
            g.observe(stream, EntryBody::RuntimeSandboxCommitted(body));
            let fort_op = (OpKind::CreateSandbox, Some(name.as_str()));
            attribute(g, "CreateSandbox", sandbox_id, op_id.as_deref(), fort_op).await;
        }
        CommittedOp::SandboxDeleted { sandbox_id, .. } => deleted(g, sandbox_id, caller).await,
        CommittedOp::PolicyCommitted {
            version,
            policy_hash,
            settings_revision,
            annotations,
        } => {
            let revision = (version, policy_hash, settings_revision);
            policy(g, revision, &annotations, caller).await;
        }
        op @ (CommittedOp::ProviderCommitted { .. }
        | CommittedOp::ProfilesCommitted { .. }
        | CommittedOp::Unknown { .. }) => system(g, op, caller),
    }
}

/// Provider and profile writes, on `system`; an unknown method is only counted.
fn system(g: &ControlPlaneGuardImpl, op: CommittedOp, caller: Caller) {
    match op {
        CommittedOp::ProviderCommitted {
            kind,
            workspace,
            name,
            mutation_id,
            ..
        } => {
            let body = RuntimeProviderCommitted {
                rpc: kind_rpc(kind).to_owned(),
                workspace,
                provider_name: Some(name),
                caller,
                mutation_id: (!mutation_id.is_empty()).then_some(mutation_id),
            };
            g.observe(StreamRef::System, EntryBody::RuntimeProviderCommitted(body));
        }
        CommittedOp::ProfilesCommitted { kind, ids } => {
            let body = RuntimeProfilesCommitted {
                rpc: kind_rpc(kind).to_owned(),
                profile_ids: ids,
                caller,
            };
            g.observe(StreamRef::System, EntryBody::RuntimeProfilesCommitted(body));
        }
        CommittedOp::Unknown { .. } => {
            g.memo.unknown.fetch_add(1, Ordering::Relaxed);
            tracing::warn!("post-commit of an unknown method ignored");
        }
        CommittedOp::SandboxCreated { .. }
        | CommittedOp::SandboxDeleted { .. }
        | CommittedOp::PolicyCommitted { .. } => {}
    }
}

/// A policy revision `(version, policy_hash, settings_revision)`, on the agent stream its
/// annotations name.
async fn policy(
    g: &ControlPlaneGuardImpl,
    (version, policy_hash, settings_revision): (u32, String, u64),
    annotations: &BTreeMap<String, String>,
    caller: Caller,
) {
    let stream = agent_stream(annotations.get("fort.io/agent-id"));
    let op_id = annotations.get("fort.io/op-id").cloned();
    let found = policy_sandbox(g, op_id.as_deref()).await;
    let (sandbox_id, name) = found.clone().unwrap_or_default();
    let body = RuntimePolicyCommitted {
        rpc: PolicyRpc::UpdateConfig,
        sandbox_id: sandbox_id.clone(),
        caller,
        op_id: op_id.clone(),
        mutation_id: None,
        policy_version: U53::new(u64::from(version)).ok(),
        policy_hash: Some(policy_hash),
        settings_revision: U53::new(settings_revision).ok(),
    };
    g.observe(stream, EntryBody::RuntimePolicyCommitted(body));
    if found.is_none() {
        return;
    }
    let fort_op = (OpKind::UpdatePolicy, name.as_deref());
    attribute(g, "UpdateConfig", sandbox_id, op_id.as_deref(), fort_op).await;
}

/// `SandboxDeleted` carries only the sandbox id: the map gives its stream and name, and the
/// guard's memo of the deletes it allowed gives the op id. Where the map has no row, the memo
/// entry whose intent named this very sandbox id gives the workspace, name and op id.
async fn deleted(g: &ControlPlaneGuardImpl, sandbox_id: String, caller: Caller) {
    let mut body = RuntimeSandboxDeleteCommitted {
        rpc: SandboxDeleteRpc::DeleteSandbox,
        sandbox_id: sandbox_id.clone(),
        sandbox_name: None,
        workspace: String::new(),
        caller,
        op_id: None,
        mutation_id: None,
    };
    // `DELETION_OUTCOME_ALREADY_ABSENT`: recorded as received; nothing was deleted, so there is
    // nothing to attribute.
    if sandbox_id.is_empty() {
        g.observe(
            StreamRef::System,
            EntryBody::RuntimeSandboxDeleteCommitted(body),
        );
        return;
    }
    let mut rec = None;
    if let Ok(id) = SandboxId::new(sandbox_id.as_str()) {
        let Some(found) = lookup(g, g.deps.sandboxes.by_sandbox_id(&id)).await else {
            g.observe(
                StreamRef::System,
                EntryBody::RuntimeSandboxDeleteCommitted(body),
            );
            return;
        };
        rec = found;
    }
    let mut stream = StreamRef::System;
    let mut op = None;
    if let Some(rec) = rec {
        stream = StreamRef::Agent(rec.agent_id);
        op = g.memo.take_delete(
            rec.workspace.as_str(),
            rec.name.as_str(),
            g.deps.clock.monotonic(),
        );
        rec.workspace.as_str().clone_into(&mut body.workspace);
        body.sandbox_name = Some(rec.name.as_str().to_owned());
        body.op_id = op.map(|o| o.to_string());
    } else if let Some((workspace, name, id)) =
        g.memo.take_delete_of(&sandbox_id, g.deps.clock.monotonic())
    {
        // No map row (an orphan, a probe sandbox whose rows are gone): the delete the guard
        // allowed for exactly this sandbox id names it (SPA-619). The commit stays on `system`.
        op = Some(id);
        body.workspace = workspace;
        body.sandbox_name = Some(name);
        body.op_id = Some(id.to_string());
    }
    let name = body.sandbox_name.clone();
    g.observe(stream, EntryBody::RuntimeSandboxDeleteCommitted(body));
    let op = op.map(|o| o.to_string());
    let fort_op = (OpKind::DeleteSandbox, name.as_deref());
    attribute(g, "DeleteSandbox", sandbox_id, op.as_deref(), fort_op).await;
}

/// The sandbox id and name of the policy update the guard allowed as op `op`; `""` and `None`,
/// so the commit is reported, when the guard did not allow it or the map does not have the
/// sandbox. `None` when the map lookup failed: the attribution check is skipped, counted
/// (§3.11). Never "the agent's sandbox now": the observation may arrive after a replacement.
async fn policy_sandbox(
    g: &ControlPlaneGuardImpl,
    op: Option<&str>,
) -> Option<(String, Option<String>)> {
    let Some((ws, name)) = op
        .and_then(|o| o.parse::<OpId>().ok())
        .and_then(|o| g.memo.take_policy(o, g.deps.clock.monotonic()))
    else {
        return Some((String::new(), None));
    };
    let (Ok(ws_ref), Ok(name_ref)) = (WorkspaceRef::new(ws), SandboxName::new(name.as_str()))
    else {
        return Some((String::new(), None));
    };
    let rec = lookup(g, g.deps.sandboxes.by_name(&ws_ref, &name_ref)).await?;
    Some(rec.map_or((String::new(), None), |r| {
        (r.sandbox_id.as_str().to_owned(), Some(name))
    }))
}

/// ICP-008: a sandbox write without a matching Fort op is recorded as
/// `runtime_unattributed_commit`. The op must be of `kind`, on sandbox `target`, and still in
/// flight or succeeded: a copied op id of another write, or of a Fort write that failed or was
/// abandoned, vouches for nothing. With no `target` (a policy commit the guard did not allow, or
/// a delete of a sandbox the map does not know) there is nothing to match, so it is reported.
async fn attribute(
    g: &ControlPlaneGuardImpl,
    rpc: &str,
    sandbox_id: String,
    op: Option<&str>,
    (kind, target): (OpKind, Option<&str>),
) {
    let known = match op.map(str::parse::<OpId>) {
        Some(Ok(id)) => match lookup(g, g.deps.ops.get(id)).await {
            Some(found) => found.is_some_and(|o| {
                matches!(o.state, OpState::Issued | OpState::Succeeded)
                    && o.kind == kind
                    && target.is_some_and(|t| o.target == t)
            }),
            None => return,
        },
        _ => false,
    };
    if !known {
        tracing::error!(rpc, "sandbox write committed without a Fort op");
        let body = RuntimeUnattributedCommit {
            rpc: rpc.to_owned(),
            sandbox_id,
        };
        g.observe(
            StreamRef::System,
            EntryBody::RuntimeUnattributedCommit(body),
        );
    }
}

/// `f` within the lookup budget; `None`, counted, for a store error or a timeout (design/07
/// §3.11).
async fn lookup<T>(
    g: &ControlPlaneGuardImpl,
    f: impl Future<Output = Result<T, StoreError>>,
) -> Option<T> {
    if let Ok(Ok(v)) = tokio::time::timeout(g.deps.limits.committed_lookup_budget, f).await {
        return Some(v);
    }
    g.memo.skipped.fetch_add(1, Ordering::Relaxed);
    tracing::warn!("committed lookup failed or timed out; attribution skipped");
    None
}

fn agent_stream(id: Option<&String>) -> StreamRef {
    id.and_then(|a| a.parse::<AgentId>().ok())
        .map_or(StreamRef::System, StreamRef::Agent)
}

/// The caller as recorded: the fingerprint only for the operator.
fn caller_payload(c: &RuntimePrincipal) -> Caller {
    let fingerprint = match c {
        RuntimePrincipal::Operator {
            certificate_sha256, ..
        } => certificate_sha256.clone(),
        _ => String::new(),
    };
    Caller {
        kind: caller_kind(c).as_str().to_owned(),
        fingerprint,
    }
}

/// The deletes and policy updates the guard allowed, for their post-commits, which carry no
/// usable op id of their own. Lost on restart, like the intents.
pub(super) struct WriteMemo {
    keep: Duration,
    writes: Mutex<Writes>,
    /// Lookups that failed or ran out of budget.
    skipped: AtomicU64,
    /// Post-commits of methods this build does not know.
    unknown: AtomicU64,
}

#[derive(Default)]
struct Writes {
    deletes: HashMap<(String, String), (OpId, MonotonicInstant)>,
    /// The same deletes by the sandbox id their intent named, when it named one.
    delete_ids: HashMap<String, (String, String, OpId, MonotonicInstant)>,
    policies: HashMap<OpId, (String, String, MonotonicInstant)>,
}

impl WriteMemo {
    pub(super) fn new(intent_ttl: Duration) -> Self {
        Self {
            keep: intent_ttl.saturating_add(MEMO_GRACE),
            writes: Mutex::new(Writes::default()),
            skipped: AtomicU64::new(0),
            unknown: AtomicU64::new(0),
        }
    }

    /// Remembers `w`, replacing an earlier write of the same key; when full of live entries a
    /// new key is not remembered, so its commit is reported as unattributed (an alarm, never a
    /// silent allow).
    pub(super) fn remember(&self, w: AllowedWrite, now: MonotonicInstant) {
        let live = |at: &MonotonicInstant| self.live(*at, now);
        let mut m = self.lock();
        match w {
            AllowedWrite::Delete {
                workspace,
                name,
                op,
                sandbox_id,
            } => {
                m.deletes.retain(|_, (_, at)| live(at));
                m.delete_ids.retain(|_, (_, _, _, at)| live(at));
                let key = (workspace.clone(), name.clone());
                if m.deletes.len() < MEMO_CAP || m.deletes.contains_key(&key) {
                    m.deletes.insert(key, (op, now));
                    let room =
                        m.delete_ids.len() < MEMO_CAP || m.delete_ids.contains_key(&sandbox_id);
                    if !sandbox_id.is_empty() && room {
                        m.delete_ids.insert(sandbox_id, (workspace, name, op, now));
                    }
                }
            }
            AllowedWrite::Policy {
                workspace,
                sandbox,
                op,
            } => {
                m.policies.retain(|_, (_, _, at)| live(at));
                if m.policies.len() < MEMO_CAP || m.policies.contains_key(&op) {
                    m.policies.insert(op, (workspace, sandbox, now));
                }
            }
        }
    }

    /// The op of the delete of `(workspace, name)` remembered within the retention period; an
    /// older entry is dropped and vouches for nothing.
    fn take_delete(&self, workspace: &str, name: &str, now: MonotonicInstant) -> Option<OpId> {
        let key = (workspace.to_owned(), name.to_owned());
        let mut m = self.lock();
        let (op, at) = m.deletes.remove(&key)?;
        m.delete_ids.retain(|_, (_, _, o, _)| *o != op);
        drop(m);
        self.live(at, now).then_some(op)
    }

    /// `(workspace, name, op)` of the delete whose intent named `sandbox_id`, remembered within
    /// the retention period; `None` for an unknown, empty or expired id (the commit is then
    /// reported as unattributed).
    fn take_delete_of(
        &self,
        sandbox_id: &str,
        now: MonotonicInstant,
    ) -> Option<(String, String, OpId)> {
        let mut m = self.lock();
        let (workspace, name, op, at) = m.delete_ids.remove(sandbox_id)?;
        // The `(workspace, name)` entry goes with it only when it is this very delete's: a later
        // delete of another sandbox under the same name replaced it and keeps its own.
        let key = (workspace.clone(), name.clone());
        if m.deletes.get(&key).is_some_and(|(o, _)| *o == op) {
            m.deletes.remove(&key);
        }
        drop(m);
        self.live(at, now).then_some((workspace, name, op))
    }

    /// `(workspace, sandbox)` of the policy update `op` remembered within the retention period.
    fn take_policy(&self, op: OpId, now: MonotonicInstant) -> Option<(String, String)> {
        let (ws, name, at) = self.lock().policies.remove(&op)?;
        self.live(at, now).then_some((ws, name))
    }

    fn live(&self, at: MonotonicInstant, now: MonotonicInstant) -> bool {
        now.saturating_duration_since(at) <= self.keep
    }

    // A poisoned lock still holds consistent maps: every update is one insert, remove or retain.
    fn lock(&self) -> std::sync::MutexGuard<'_, Writes> {
        self.writes.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
