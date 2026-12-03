//! Re-linking a labelled sandbox the store lost track of (RTM-003): a create op under the
//! sandbox's own `fort.io/op-id` that is never sent, the link, then the bookkeeping after it.

use std::collections::HashSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{EntryBody, SandboxAdopted};
use fort_core::runtime::{AdoptedSandbox, IntentHashes, OpId, SandboxObservation};
use fort_core::{BundleHash, Generation, SandboxId};
use fort_store::StoreError;
use fort_store::types::{
    AgentRecord, AgentStatus, LinkSandbox, NewRuntimeOp, OpKind, OpOutcome, RecordPolicy,
    SandboxRecord,
};
use sha2::{Digest as _, Sha256};

use crate::exec::{ledger_events, ops};
use crate::{ReconcileError, ReconcilerDeps};

const OP_ID: &str = "fort.io/op-id";
const BUNDLE_HASH: &str = "fort.io/bundle-hash";
const INTENT_HASH: &str = "fort.io/intent-hash";

/// Sandboxes linked by an adoption whose bookkeeping after the link (the revision, the index,
/// `sandbox_adopted`) has not completed: retried by the next pass over the discovery.
pub(super) type Unfinished = Mutex<HashSet<SandboxId>>;

pub(super) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Links `s` to `rec` through a create op under the sandbox's own `fort.io/op-id` (never sent: no
/// intent, no call). `false`: it cannot be adopted (no annotation, the op exists already, or the
/// link is refused, e.g. its bundle is not stored), so the caller treats it as an orphan. Any
/// other store failure is an error and the discovery stays unacknowledged; a create op already
/// issued stays open for settlement, which links the sandbox by its op id.
pub(super) async fn adopt(
    deps: &ReconcilerDeps,
    s: &AdoptedSandbox,
    rec: &AgentRecord,
    unfinished: &Unfinished,
) -> Result<bool, ReconcileError> {
    let obs = &s.observation;
    let (Some(id), Some(generation)) = (obs.sandbox.id.clone(), rec.generation) else {
        return Ok(false);
    };
    let Some((op, bundle)) = annotated(obs) else {
        return Ok(false);
    };
    let name = obs.sandbox.name.as_str();
    let fresh = NewRuntimeOp {
        id: op,
        kind: OpKind::CreateSandbox,
        agent_id: Some(rec.agent.id),
        project_id: Some(rec.agent.project_id),
        generation: Some(generation),
        target: name.to_owned(),
        payload_digest: digest(obs.sandbox.workspace.as_str(), name),
        now: deps.clock.now(),
    };
    match deps.ops.issue(fresh).await {
        Ok(_) => {}
        // That op exists: open, its settlement owns the sandbox (classify saw it); else spent.
        Err(StoreError::Constraint(_)) => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    let hashes = hashes_for(obs, &rec.hashes);
    let status = match rec.status {
        AgentStatus::Pending => AgentStatus::Creating,
        other => other,
    };
    let link = LinkSandbox {
        sandbox_id: id.clone(),
        agent_id: rec.agent.id,
        generation,
        name: obs.sandbox.name.clone(),
        workspace: obs.sandbox.workspace.clone(),
        bundle_hash: bundle,
        hashes,
        op,
        adopted: true,
        agent_status: status,
        now: deps.clock.now(),
    };
    // Only while the agent's status is still the one read: an apply in between is never
    // overwritten. The op stays open, so the sandbox's own create op is found again and its
    // settlement links it: never an orphan.
    match deps.sandboxes.link_expecting(link, rec.status).await {
        Ok(_) => {}
        Err(StoreError::Conflict) if moved(deps, rec).await => {
            return Err(StoreError::Conflict.into());
        }
        Err(StoreError::Constraint(_) | StoreError::Conflict | StoreError::NotFound) => {
            ops::finish(deps, op, OpOutcome::Abandoned).await?;
            return Ok(false);
        }
        Err(e) => return Err(e.into()),
    }
    // Owed until it completes: a failure here leaves a linked row the next pass finishes.
    lock(unfinished).insert(id.clone());
    linked(deps, obs, rec, (id.clone(), generation, bundle, hashes, op)).await?;
    lock(unfinished).remove(&id);
    Ok(true)
}

/// A linked sandbox: done, unless its adoption's bookkeeping is still owed, which is retried
/// from the row. Owed is this process's set, or, durably, an adopted row with no recorded
/// revision: `linked` records it before `sandbox_adopted`.
pub(super) async fn finish_linked(
    deps: &ReconcilerDeps,
    unfinished: &Unfinished,
    obs: &SandboxObservation,
    sbx: &SandboxRecord,
) -> Result<bool, ReconcileError> {
    let owed =
        lock(unfinished).contains(&sbx.sandbox_id) || (sbx.adopted && sbx.policy_version == 0);
    if !owed {
        return Ok(true);
    }
    let Some(rec) = deps.agents.get(sbx.agent_id).await? else {
        return Ok(false);
    };
    let ids = (
        sbx.sandbox_id.clone(),
        sbx.generation,
        sbx.bundle_hash,
        sbx.hashes,
        sbx.last_op_id,
    );
    linked(deps, obs, &rec, ids).await?;
    lock(unfinished).remove(&sbx.sandbox_id);
    Ok(true)
}

/// The agent's row changed status since `rec` was read, at the same generation (a failed read
/// counts as changed: fail closed).
async fn moved(deps: &ReconcilerDeps, rec: &AgentRecord) -> bool {
    match deps.agents.get(rec.agent.id).await {
        Ok(Some(now)) => now.generation == rec.generation && now.status != rec.status,
        Ok(None) => false,
        Err(_) => true,
    }
}

/// The payload digest of an adoption's create op: create settlement recognises it, and links the
/// sandbox with [`hashes_for`], as the adoption would have.
pub(crate) fn digest(workspace: &str, name: &str) -> [u8; 32] {
    ops::PayloadDigest::new(OpKind::CreateSandbox, workspace, name)
        .text("adopted")
        .finish()
}

/// The create op and bundle a sandbox's annotations name (`None` when either is missing).
pub(super) fn annotated(obs: &SandboxObservation) -> Option<(OpId, BundleHash)> {
    let op = obs.annotations.get(OP_ID)?.parse::<OpId>().ok()?;
    let bundle = obs
        .annotations
        .get(BUNDLE_HASH)?
        .strip_prefix("sha256:")?
        .parse::<BundleHash>()
        .ok()?;
    Some((op, bundle))
}

/// After an adoption's link: the sandbox index, the revision read, `sandbox_adopted`, then the
/// revision's record. The record goes last: until it lands the row reads as owed
/// (`policy_version == 0`), durably, so a crash at any step brings the next pass back here; at
/// worst `sandbox_adopted` is written twice, never missing.
async fn linked(
    deps: &ReconcilerDeps,
    obs: &SandboxObservation,
    rec: &AgentRecord,
    (id, generation, bundle, hashes, op): (SandboxId, Generation, BundleHash, IntentHashes, OpId),
) -> Result<(), ReconcileError> {
    deps.sandbox_index.insert(
        id.clone(),
        obs.sandbox.name.clone(),
        rec.agent.id,
        generation,
    );
    // A failed read leaves the adoption owed: an adopted sandbox past revision 1 with no
    // recorded revision could never finish its create.
    let p = crate::beat::within(deps.runtime.policy_status(&obs.sandbox)).await?;
    let mut common = ledger_events::Common::of(rec);
    common.generation = generation;
    let body = EntryBody::SandboxAdopted(SandboxAdopted {
        generation: common.generation,
        bundle_hash: common.bundle_hash,
        intent_hash: common.intent_hash,
        sandbox_id: id.clone(),
        sandbox_name: obs.sandbox.name.clone(),
    });
    ledger_events::observed(deps, StreamRef::Agent(rec.agent.id), body).await?;
    let record = RecordPolicy {
        sandbox_id: id,
        policy_version: u64::from(p.latest.version),
        policy_hash: p.latest.policy_hash,
        bundle_hash: bundle,
        hashes,
        op,
        now: deps.clock.now(),
    };
    deps.sandboxes.record_policy(record).await?;
    Ok(())
}

/// The row's hashes when the sandbox's annotated fingerprint is the row's; otherwise the
/// sentinel, so the planner sees a mismatch and recreates.
pub(crate) fn hashes_for(obs: &SandboxObservation, row: &IntentHashes) -> IntentHashes {
    let annotated = obs.annotations.get(INTENT_HASH);
    if annotated.is_some_and(|a| *a == prefixed(&row.intent_hash)) {
        *row
    } else {
        sentinel()
    }
}

/// Hashes no desired intent can have: `static = network = 0`.
pub(crate) fn sentinel() -> IntentHashes {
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

fn prefixed(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::from("sha256:"), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
