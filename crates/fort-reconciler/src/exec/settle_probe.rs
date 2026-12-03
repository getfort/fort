//! A probe agent's settlement (M08e2c), a child of [`settle`](super) so it uses the pass's own
//! `Cx` and `settle_listed`.

use std::sync::atomic::AtomicBool;

use fort_store::types::OpKind;

use super::{Completion, Cx, Settlement, of_agent, settle_listed};
use crate::ReconcileError;
use crate::exec::{Exec, Run};
use crate::model::{DesiredAgent, ObservedAgent};
use crate::plan::AgentPlan;

/// A probe agent's settlement (M08e2c): its open creates only. A probe run is outside the
/// planner, and its other ops are the probe flow's: a Delete is retried only after a fresh read
/// proves the sandbox is the run's (`exec::probe_run`), because settlement deletes by workspace
/// and name and would delete whatever now holds the name. Nothing here sends a Delete, a Stop or
/// a Start; the ops it leaves are in the returned `open`.
pub(crate) async fn settle_creates(
    x: &Exec<'_>,
    d: &DesiredAgent,
    o: &ObservedAgent,
) -> Result<Settlement, ReconcileError> {
    let agent = d.record.agent.id;
    let mut mine = of_agent(x.deps, agent).await?;
    mine.retain(|op| op.kind == OpKind::CreateSandbox);
    mine.sort_by_key(|op| op.created_at);
    let plan = AgentPlan::default();
    let run = Run::new(x, d, o, &plan);
    let cx = Cx {
        run: &run,
        stale: AtomicBool::new(false),
    };
    let mut s = Settlement::default();
    settle_listed(x, &cx, &mine, &mut s).await?;
    s.open = of_agent(x.deps, agent).await?;
    s.complete = Completion::Complete;
    Ok(s)
}
