//! Test-only: a real worker offer, built the way `issue` and `Run::stop_offer` build one,
//! for review tests that need an offer without a planner pass.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;

impl WorkerStopOffer {
    pub(in crate::exec::enforcer) async fn for_test(
        e: &Arc<Enforcer>,
        sbx: &SandboxRecord,
        expected: AgentRecord,
        pass: Arc<StopPass>,
    ) -> Self {
        let key = format!("{}/{}", sbx.workspace.as_str(), sbx.name.as_str());
        let identity = lock(&e.registry)
            .targets
            .get(&key)
            .expect("mapped target is registered")
            .identity
            .clone();
        let owner = StopOwner::Worker {
            purpose: Purpose::PlannerStop,
            predecessor: None,
        };
        let context = identity
            .context(e.control.stop_lifetime().unwrap(), owner)
            .unwrap();
        let op = ops::new_op_id().unwrap();
        let spec = ops::OpSpec::sandbox(OpKind::StopSandbox, sbx, expected.agent.project_id);
        let row = NewRuntimeOp {
            id: op,
            kind: spec.kind,
            agent_id: spec.agent,
            project_id: spec.project,
            generation: spec.generation,
            target: spec.target,
            payload_digest: spec.digest,
            now: e.deps.clock.now(),
        };
        e.deps.ops.issue_stop(row, context.clone()).await.unwrap();
        let job = journal::reserve(e, op, &context).unwrap();
        let serial = pass.next_offer().unwrap();
        Self {
            op,
            context,
            expected,
            confirm_scope: None,
            mapped: sbx.clone(),
            pass,
            state: Arc::new(AtomicU8::new(0)),
            serial,
            job,
        }
    }
}
