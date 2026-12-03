//! `Handle::remove_probe` (design/06 §3.5.1; R79, R89): the executor's own steps to take one
//! probe run down. Open creates are settled first (a deploy that timed out after its create call
//! may still have a sandbox on the way); then each agent's sandbox is deleted and confirmed gone;
//! only when every sandbox of the run is gone with its result recorded does the enforcer forget
//! the run (a partial removal keeps it supervised, so a stop still stops what remains), and the
//! tool-server container goes last. The rows are left for the caller: removing them after an
//! `Ok` is M16b's. A delete result that was never written is written first (SPA-457), and a
//! sandbox is deleted only when it carries this run's label (R101).

use std::time::Instant;

use fort_store::types::{OpKind, ProbeIds};

use super::probe_exec;
use crate::exec::{self, Bound, Exec, ProbeAgent, ProbeStep};
use crate::{ReconcileError, ReconcilerDeps};

/// How many times one sandbox's Delete is tried within one removal: each round waits up to
/// `delete_wait_timeout` for the sandbox to go, and a later round meets the gateway's refusal of
/// a Delete still running, which is observed (a Delete of a running sandbox can outlast one wait).
const DELETE_ROUNDS: u32 = 3;

/// The live sandbox row and the agent's view of it for `step`; `None` for a vanished agent row.
async fn view(
    deps: &ReconcilerDeps,
    id: fort_core::AgentId,
) -> Result<Option<ProbeAgent>, ReconcileError> {
    let live = deps.sandboxes.live_for_agent(id).await?;
    ProbeAgent::load(deps, id, &ProbeStep::Remove, live, None).await
}

/// Steps 0 to 1: results owed are written, a replaced sandbox's open delete is settled and never
/// retried, and every open create is settled.
async fn settle_open(
    deps: &ReconcilerDeps,
    x: &Exec<'_>,
    ids: &ProbeIds,
) -> Result<(), ReconcileError> {
    // 0. A delete whose sandbox is already gone but whose result was never written gets it now
    //    (SPA-457), before anything else is settled, closed or sent.
    for agent in ids.agents.values() {
        if let Some(view) = view(deps, agent.id).await? {
            exec::finish_probe_deletes(x, &view).await?;
        }
    }
    // 0b. A delete still open for a sandbox whose name another sandbox now holds is settled as
    //     gone, never retried: the executor's settlement deletes by name.
    for agent in ids.agents.values() {
        if let Some(view) = view(deps, agent.id).await? {
            exec::guard_open_probe_deletes(x, &view, ids.probe_id).await?;
        }
    }
    // 1. Every create still open is settled by the executor first: a late sandbox is linked (and
    //    deleted below), one that never appeared ends failed, one still unknown keeps the rows.
    for agent in ids.agents.values() {
        let Some(view) = view(deps, agent.id).await? else {
            continue;
        };
        let settled = view.settle_creates(x).await?;
        if settled
            .open
            .iter()
            .any(|op| op.kind == OpKind::CreateSandbox)
        {
            return Err(super::failed("a probe create is still unresolved"));
        }
    }
    Ok(())
}

pub(super) async fn run(
    deps: &ReconcilerDeps,
    bound: &Bound,
    ids: &ProbeIds,
) -> Result<(), ReconcileError> {
    let enforcer = super::enforcer_of(deps)?;
    let x = probe_exec(deps, bound, &enforcer);
    settle_open(deps, &x, ids).await?;
    let (run_id, started) = (ids.probe_id, Instant::now());
    note(run_id, started, "open creates settled");
    // 2. Each sandbox is deleted and confirmed gone before its gate registration ends.
    for agent in ids.agents.values() {
        delete_agent(deps, &x, agent.id, run_id).await?;
        deps.gate.remove_agent(agent.id).await;
    }
    note(run_id, started, "sandboxes gone");
    // 3. Every sandbox of the run is gone with a durable result: the run is forgotten, once.
    enforcer.unregister_probe(ids);
    // 4. The run's tool-server container, found by its label.
    crate::beat::within(deps.toolhost.remove_probe(&ids.probe_id)).await?;
    note(run_id, started, "tool container removed");
    Ok(())
}

/// Where the removal is and how long it has taken: the start-up cleanup holds up the reconciler's
/// start while it runs (M18d run 10), so each step's end is logged.
fn note(run: fort_core::runtime::ApplyId, since: Instant, step: &str) {
    let ms = since.elapsed().as_millis();
    tracing::info!(%run, ms, step, "probe removal");
}

/// One agent's sandbox, deleted and confirmed gone. Each round has its own wait, so a slow first
/// Delete leaves the next agent its full time; a sandbox still there at the end of a round is
/// tried again (up to [`DELETE_ROUNDS`]) rather than failing the whole removal.
async fn delete_agent(
    deps: &ReconcilerDeps,
    x: &Exec<'_>,
    agent: fort_core::AgentId,
    run: fort_core::runtime::ApplyId,
) -> Result<(), ReconcileError> {
    for round in 1..=DELETE_ROUNDS {
        let Some(view) = view(deps, agent).await? else {
            return Ok(());
        };
        if view.sandbox().is_none() {
            return Ok(());
        }
        let deadline = tokio::time::Instant::now() + deps.config.delete_wait_timeout.get();
        // R101: only the mapped sandbox carrying this run's identity is deleted.
        match exec::delete_probe(x, &view, run, deadline).await {
            Err(ReconcileError::Deadline) if round < DELETE_ROUNDS => {
                tracing::warn!(%run, round, "a probe sandbox is still there after the wait; trying again");
            }
            done => return done,
        }
    }
    Ok(())
}
