//! `Handle::deploy_probe` (design/06 §3.5.1; R79): the executor's own steps for one probe run,
//! in order. The workspace is ensured first (`plan_project` skips `fort-probe`, so nothing else
//! creates it), then the tool server, which must be Healthy and serving at the relay (≤ 60 s,
//! design/16 §3.2 step 3) before any sandbox exists, then each agent's create with the enforcer
//! told before the call; once every sandbox is Ready with its policy loaded, each create is
//! finalized (`deployed`, `RecordPolicy`, the gate's commit). A deploy that fails part way leaves
//! its rows, ops and registrations in place: the next removal or the start-up cleanup settles
//! them.
//!
//! The absolute `deadline` bounds the whole deployment, setup, creates, the wait and the
//! finalization alike; an expired request writes nothing. Readiness is the readiness of the
//! sandbox this deploy created: its id, agent, generation, run label, create op and bundle must
//! match, or the deploy fails and a later removal settles it (OpenShell reads by name, so a
//! same-name replacement could otherwise finalize the old run).

use std::time::{Duration, Instant};

use fort_core::runtime::SandboxObservation;
use fort_core::toolhost::{ToolServerState, ToolServerStatus};
use fort_core::{AgentId, SandboxId};
use fort_store::types::SandboxRecord;
use fort_toolhost::{EndpointLookup, ToolServerSpec};

use super::{ProbeDeployed, ProbeDeployment, probe_exec};
use crate::exec::{self, Bound, Expected, ProbeAgent, ProbeStep, Revision};
use crate::{ReconcileError, ReconcilerDeps};

/// How often the wait for Ready looks at the runtime again.
const POLL: Duration = Duration::from_millis(100);

/// How long the probe tool server may take to turn Healthy (design/16 §3.2 step 3).
const TOOL_HEALTHY: Duration = Duration::from_mins(1);

/// A sandbox this deploy created, and what it must still be when it is Ready.
struct Created {
    agent: AgentId,
    sandbox: SandboxRecord,
    expected: Expected,
}

pub(super) async fn run(
    deps: &ReconcilerDeps,
    bound: &Bound,
    probe: ProbeDeployment,
    deadline: Instant,
) -> Result<ProbeDeployed, ReconcileError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(ReconcileError::Deadline);
    }
    // Whatever is journalled when the deadline cuts a step short stays: the next removal settles
    // it (an open create by name, a linked create without its policy as removed before ready).
    tokio::time::timeout(left, deploy(deps, bound, probe, deadline))
        .await
        .unwrap_or(Err(ReconcileError::Deadline))
}

async fn deploy(
    deps: &ReconcilerDeps,
    bound: &Bound,
    probe: ProbeDeployment,
    deadline: Instant,
) -> Result<ProbeDeployed, ReconcileError> {
    let enforcer = super::enforcer_of(deps)?;
    let x = probe_exec(deps, bound, &enforcer);
    exec::ensure_probe_workspace(&x, probe.ids.project).await?;
    let ensured = crate::beat::within(deps.toolhost.ensure(&probe.tool_server)).await?;
    tool_healthy(deps, &probe.tool_server, &ensured, deadline).await?;
    let mut created: Vec<Created> = Vec::new();
    for dep in &probe.agents {
        let step = ProbeStep::Create(dep.generation);
        let Some(agent) = ProbeAgent::load(deps, dep.agent.id, &step, None, None).await? else {
            return Err(ReconcileError::Store(fort_store::StoreError::NotFound));
        };
        let sandbox = exec::create_probe(&x, &agent, dep, &enforcer, &probe.ids, deadline).await?;
        let op = deps
            .ops
            .get(sandbox.last_op_id)
            .await?
            .ok_or(ReconcileError::Store(fort_store::StoreError::NotFound))?;
        let expected = Expected::of_create(probe.ids.probe_id, &sandbox, op, dep.bundle_hash);
        created.push(Created {
            agent: dep.agent.id,
            sandbox,
            expected,
        });
    }
    let loaded = until_ready(deps, &created, deadline).await?;
    let mut sandboxes: Vec<(AgentId, SandboxId)> = Vec::new();
    for (c, (revision, _)) in created.iter().zip(loaded) {
        // Right before the finalization writes: still this sandbox, still ready, same revision.
        let fresh = exec::probe_ready(deps, &c.expected, &c.sandbox).await?;
        let Some((again, observed)) = fresh.filter(|(r, _)| r.same_as(&revision)) else {
            return Err(super::failed(
                "a probe sandbox changed before it was recorded",
            ));
        };
        // The row as linked: the finalization acts on the live sandbox record.
        let live = deps.sandboxes.live_for_agent(c.agent).await?;
        let step = ProbeStep::Finalize(again);
        let Some(agent) = ProbeAgent::load(
            deps,
            c.agent,
            &step,
            live.or_else(|| Some(c.sandbox.clone())),
            Some(observed),
        )
        .await?
        else {
            return Err(ReconcileError::Store(fort_store::StoreError::NotFound));
        };
        exec::finalize_probe(&x, &agent).await?;
        sandboxes.push((c.agent, c.sandbox.sandbox_id.clone()));
    }
    Ok(ProbeDeployed { sandboxes })
}

/// Waits until the probe tool server is Healthy, on the spec `ensure` started, and the relay has
/// its endpoint: the probe agents' calls and the host attempts (P11's control) go to it, and a
/// sandbox created sooner reaches a relay that answers `relay_tool_not_ready` (SPA-691). Any
/// state past starting that is not Healthy fails the deploy at once; so does `TOOL_HEALTHY` or
/// `deadline`, whichever comes first.
async fn tool_healthy(
    deps: &ReconcilerDeps,
    spec: &ToolServerSpec,
    ensured: &ToolServerStatus,
    deadline: Instant,
) -> Result<(), ReconcileError> {
    let end = deadline.min(Instant::now() + TOOL_HEALTHY);
    loop {
        let (seen, serving) = look(deps, spec).await;
        match seen.map(|s| (s.state, s.spec_hash == ensured.spec_hash)) {
            Some((ToolServerState::Healthy, true)) if serving => return Ok(()),
            // Not known yet, still coming up, or Healthy before the relay has the endpoint.
            None
            | Some((
                ToolServerState::Pulling | ToolServerState::Starting | ToolServerState::Healthy,
                true,
            )) => {}
            Some(_) => {
                return Err(super::failed(
                    "the probe tool server did not become healthy",
                ));
            }
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ReconcileError::Deadline);
        }
        tokio::time::sleep(POLL.min(left)).await;
    }
}

/// One look at the tool host, as one step: the server's status, and whether the relay's endpoint
/// table serves it.
async fn look(deps: &ReconcilerDeps, spec: &ToolServerSpec) -> (Option<ToolServerStatus>, bool) {
    crate::beat::within(async {
        let status = deps.toolhost.status(&spec.id).await;
        let lookup = deps.toolhost.endpoint(&spec.project, &spec.name);
        (status, matches!(lookup, EndpointLookup::Healthy(_)))
    })
    .await
}

/// Waits until every sandbox is Ready with its policy revision loaded, as this run's, or
/// `deadline` passes. A sandbox in an error phase, or not the one this deploy created, fails the
/// deploy at once; the deadline is a `ReconcileError`.
async fn until_ready(
    deps: &ReconcilerDeps,
    created: &[Created],
    deadline: Instant,
) -> Result<Vec<(Revision, SandboxObservation)>, ReconcileError> {
    loop {
        let mut ready = Vec::with_capacity(created.len());
        for c in created {
            match exec::probe_ready(deps, &c.expected, &c.sandbox).await? {
                Some(seen) => ready.push(seen),
                None => break,
            }
        }
        if ready.len() == created.len() {
            return Ok(ready);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ReconcileError::Deadline);
        }
        tokio::time::sleep(POLL.min(left)).await;
    }
}
