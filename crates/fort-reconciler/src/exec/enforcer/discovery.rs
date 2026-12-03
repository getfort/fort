//! The one full identity of a discovered sandbox (A2, A6, RTM-008, RTM-014): its workspace and
//! name, its sandbox id, and the digest of its `fort.io/*` labels. Holds, classification, the
//! adoption backoff, quarantine Stop baselines and orphan Delete rows are all keyed by it, so a
//! relabelled sandbox, a same-named replacement or a sandbox in another workspace is always
//! another identity, held and classified anew.

use fort_core::runtime::{AdoptedSandbox, SandboxObservation, SandboxRef, WorkspaceRef};
use fort_core::{AgentId, Generation, SandboxId};
use fort_store::types::{OpKind, RuntimeOp};

use super::unnamed::labels_digest;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct DiscoveryId {
    /// `workspace/name`: the slot the runtime addresses.
    pub key: String,
    pub id: SandboxId,
    pub labels: [u8; 32],
}

impl DiscoveryId {
    /// The identity of an observation; `None` without a sandbox id.
    pub(crate) fn of(o: &SandboxObservation) -> Option<Self> {
        Some(Self {
            key: key_of(&o.sandbox),
            id: o.sandbox.id.clone()?,
            labels: labels_digest(&o.labels),
        })
    }

    /// The same physical sandbox, whatever its labels.
    pub(crate) fn same_sandbox(&self, other: &Self) -> bool {
        self.key == other.key && self.id == other.id
    }
}

/// `workspace/name` of a sandbox.
pub(crate) fn key_of(s: &SandboxRef) -> String {
    format!("{}/{}", s.workspace.as_str(), s.name.as_str())
}

/// A fresh observation as a discovery, its agent and generation read from its labels as the
/// runtime adapter reads them; `None` when it is not managed by fortd (no longer ours).
pub(crate) fn listing(observation: SandboxObservation) -> Option<AdoptedSandbox> {
    let labels = &observation.labels;
    if labels.get("fort.io/managed-by").map(String::as_str) != Some("fortd") {
        return None;
    }
    let agent = labels
        .get("fort.io/agent")
        .and_then(|a| a.parse::<AgentId>().ok());
    let generation = labels.get("fort.io/generation").and_then(|g| {
        let parsed = g
            .parse::<u64>()
            .ok()
            .and_then(|n| Generation::new(n).ok())?;
        (parsed.to_string() == *g).then_some(parsed)
    });
    Some(AdoptedSandbox {
        observation,
        agent,
        generation,
    })
}

/// Whether `s` is the sandbox create `op` makes: a listing of ours (managed by fortd) labelled
/// with the op's agent and generation, at its target name in `workspace` (its project's, where
/// settlement looks), annotated with its op id. Classification defers to an open create, and
/// create settlement links, only on this one predicate.
pub(crate) fn created_by(s: &AdoptedSandbox, op: &RuntimeOp, workspace: &WorkspaceRef) -> bool {
    let o = &s.observation;
    op.kind == OpKind::CreateSandbox
        && s.agent.is_some()
        && s.agent == op.agent_id
        && s.generation.is_some()
        && s.generation == op.generation
        && o.sandbox.workspace == *workspace
        && o.sandbox.name.as_str() == op.target
        && o.annotations.get("fort.io/op-id") == Some(&op.id.to_string())
}

/// Whether the sandbox under a name is still the one with `id`, from a fresh read of the name:
/// `Some(true)` it is; `Some(false)` it is gone (absent, or another sandbox holds the name);
/// `None` when the answer names no id, so nothing can be told (fail closed: nothing is sent to
/// it and nothing is settled from it).
pub(crate) fn holds(now: Option<&SandboxObservation>, id: &SandboxId) -> Option<bool> {
    match now {
        None => Some(false),
        Some(o) => o.sandbox.id.as_ref().map(|found| found == id),
    }
}
