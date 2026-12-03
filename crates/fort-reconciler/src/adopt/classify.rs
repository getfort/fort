//! Sorting one discovered sandbox (design/06 §3.10): a live probe run's is skipped, one already
//! in the map is linked, one whose agent is present at its generation with no live row is
//! adopted through its own create op, one an open create op names is left to that op's
//! settlement, and anything else is an orphan.

use std::collections::HashSet;

use fort_core::AgentId;
use fort_core::runtime::AdoptedSandbox;
use fort_store::types::{AgentRecord, OpKind, SandboxRecord};

use crate::model::PROBE_LABEL;
use crate::{ReconcileError, ReconcilerDeps};

/// How one discovered sandbox is handled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Found {
    /// A probe run that still has rows owns it.
    ProbeLive,
    /// A probe sandbox while the probe runs are unreadable: left alone, retried.
    ProbeUnknown,
    /// Already in the sandbox map.
    Linked(Box<SandboxRecord>),
    /// Adopt it for this agent row.
    Adopt(Box<AgentRecord>),
    /// An open create op names it: its settlement links it.
    OpenCreate(AgentId),
    /// Labelled ours, not desired.
    Orphan,
}

/// The live probe runs, read only for a probe sandbox; `None` when unreadable.
async fn probe_runs(deps: &ReconcilerDeps) -> Option<HashSet<fort_core::runtime::ApplyId>> {
    let runs = deps.probes.leftovers().await.ok()?;
    Some(runs.iter().map(|r| r.probe_id).collect())
}

/// Sorts one discovered sandbox, from fresh reads.
pub(crate) async fn classify(
    deps: &ReconcilerDeps,
    s: &AdoptedSandbox,
) -> Result<Found, ReconcileError> {
    let obs = &s.observation;
    // The open ops before the mapping: settlement links and finishes a create at once, so a
    // sandbox linked after this read still shows its create open.
    let open = deps.ops.open_ops().await?;
    let mapped = match obs.sandbox.id.as_ref() {
        Some(id) => deps.sandboxes.by_sandbox_id(id).await?,
        None => None,
    };
    // Only a live mapping of exactly this sandbox, at its place, links it: the store's own live
    // row is the authority whatever its labels have become (RTM-014), a probe label included,
    // so a mapped sandbox is never quarantined or deleted as an orphan (A6).
    if let Some(sbx) = mapped.as_ref().filter(|sbx| {
        sbx.ended_at.is_none()
            && sbx.workspace == obs.sandbox.workspace
            && sbx.name == obs.sandbox.name
    }) {
        return Ok(Found::Linked(Box::new(sbx.clone())));
    }
    if let Some(label) = obs.labels.get(PROBE_LABEL) {
        // The run as a typed id (either case parses), never its text; a malformed label names
        // no run, so no live run owns it.
        let run = label.parse::<fort_core::runtime::ApplyId>().ok();
        return Ok(match probe_runs(deps).await {
            None => Found::ProbeUnknown,
            Some(live) if run.is_some_and(|r| live.contains(&r)) => Found::ProbeLive,
            Some(_) => Found::Orphan,
        });
    }
    // No id, or an ended mapping (history: a forgotten sandbox still running, say): it stays
    // held and is quarantined.
    if obs.sandbox.id.is_none() || mapped.is_some() {
        return Ok(Found::Orphan);
    }
    let (Some(agent), Some(generation)) = (s.agent, s.generation) else {
        return Ok(Found::Orphan);
    };
    let name = obs.sandbox.name.as_str();
    let creates: Vec<_> = open
        .iter()
        .filter(|op| {
            op.kind == OpKind::CreateSandbox && op.agent_id == Some(agent) && op.target == name
        })
        .collect();
    // Settlement links only the create's own sandbox (its `fort.io/op-id`, its generation and
    // its project's workspace, where settlement looks); one under the name with any other op id
    // is stopped on discovery (RTM-014), and one elsewhere is classified on its own.
    if !creates.is_empty() {
        for op in creates {
            if let Some(ws) = create_workspace(deps, op).await?
                && crate::exec::enforcer::discovery::created_by(s, op, &ws)
            {
                return Ok(Found::OpenCreate(agent));
            }
        }
        return Ok(Found::Orphan);
    }
    let Some(rec) = deps.agents.get(agent).await? else {
        return Ok(Found::Orphan);
    };
    let wanted = rec.deleted_at.is_none()
        && rec.generation == Some(generation)
        && deps.sandboxes.live_for_agent(agent).await?.is_none();
    Ok(if wanted {
        Found::Adopt(Box::new(rec))
    } else {
        Found::Orphan
    })
}

/// The workspace of a create op's project, where its settlement looks; `None` for an op with no
/// project or one that no longer resolves.
async fn create_workspace(
    deps: &ReconcilerDeps,
    op: &fort_store::types::RuntimeOp,
) -> Result<Option<fort_core::runtime::WorkspaceRef>, ReconcileError> {
    let Some(project) = op.project_id else {
        return Ok(None);
    };
    let found = deps
        .projects
        .resolve(&fort_core::OrgId::default(), &project.to_string())
        .await?;
    Ok(found.map(|p| p.workspace))
}

/// Whether `s` is still to be quarantined: an orphan, or, when adoption was tried and `refused`
/// in this pass, a sandbox whose agent wants it. One that has become adoptable since it was
/// first sorted is not (it is left for adoption, RTM-003). Linked, open-create and probe
/// sandboxes are not, and a read error is never "still" (the caller does not Stop: fail
/// closed). The predicate of the quarantine Stop, read again right before the call.
pub(crate) async fn still_orphan(deps: &ReconcilerDeps, s: &AdoptedSandbox, refused: bool) -> bool {
    match classify(deps, s).await {
        Ok(Found::Orphan) => true,
        Ok(Found::Adopt(_)) => refused,
        _ => false,
    }
}

#[cfg(test)]
#[path = "classify_tests.rs"]
mod tests;
