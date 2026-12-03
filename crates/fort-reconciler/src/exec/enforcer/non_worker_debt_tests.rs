use fort_core::runtime::{OpId, SandboxRef};
use fort_core::{Generation, SandboxId};
use fort_store::types::{
    StopContextV1, StopOrigin, StopOwner, StopTargetIdentity, WorkerStopPurpose,
};

use crate::control::lock;
use crate::support::exec::{ExecWorld, FIVE_S};

/// A worker's Stop on `sandbox`'s name, for the sandbox id `id`.
fn worker_debt(sandbox: &SandboxRef, id: Option<&str>) -> StopContextV1 {
    StopContextV1 {
        lifetime: OpId::from_random([7; 16]),
        target: StopTargetIdentity {
            agent: fort_core::AgentId::from_ulid(ulid::Ulid::from_parts(7, 12)),
            generation: Generation::FIRST,
            sandbox: SandboxRef {
                id: id.map(|i| SandboxId::new(i).unwrap()),
                ..sandbox.clone()
            },
            origin: StopOrigin::Mapped,
            probe: None,
            agent_row: true,
        },
        owner: StopOwner::Worker {
            purpose: WorkerStopPurpose::DriftHold,
            predecessor: None,
        },
        evidence: None,
    }
}

#[tokio::test]
async fn rtm_014_another_sandboxs_stop_debt_never_holds_an_orphans_quarantine() {
    // contract: RTM-014
    let x = ExecWorld::new();
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    let e = x.w.deps.control.enforcer().unwrap();
    let sandbox = crate::support::runtime(fort_core::runtime::SandboxPhase::Ready).sandbox;
    // A predecessor's Stop under the name: another id, not this orphan's debt.
    lock(&e.debt).insert(
        OpId::from_random([1; 16]),
        worker_debt(&sandbox, Some("sbx-gone")),
    );
    assert!(!e.foreign_debt(&sandbox), "another sandbox's Stop");
    // Its own, or one that names no id yet, still holds it.
    lock(&e.debt).insert(OpId::from_random([2; 16]), worker_debt(&sandbox, None));
    assert!(e.foreign_debt(&sandbox), "no id yet");
    lock(&e.debt).clear();
    let own = sandbox.id.as_ref().map(SandboxId::as_str);
    lock(&e.debt).insert(OpId::from_random([3; 16]), worker_debt(&sandbox, own));
    assert!(e.foreign_debt(&sandbox), "this sandbox's own");
}

#[tokio::test]
async fn rtm_014_unknown_phase_never_issues_a_new_op() {
    // contract: RTM-014
    // contract: ENF-011
    // impl-plan §9.3: after a failed quarantine Stop, a read that answers `Unknown` is no UP
    // read, so it never authorizes a new op; only a later read that finds it running would.
    use super::Standing;
    use fort_core::runtime::SandboxPhase;
    use fort_testkit::RuntimeMethod as M;
    let x = ExecWorld::new();
    let (_a, sandbox, e) = super::tests::orphan(&x).await;
    x.runtime
        .inner
        .fail_next(M::Stop, crate::support::faults::unavailable(), 1);
    let offer = e
        .issue_non_worker(&super::tests::request(&sandbox, true))
        .await
        .unwrap();
    let op = offer.op;
    let _ = e.submit_non_worker_stop(offer).await.unwrap();
    let baseline = e.up_reads(&sandbox);
    x.runtime
        .inner
        .script_phases(&sandbox, vec![(SandboxPhase::Unknown, 1)])
        .unwrap();
    x.runtime.inner.tick();
    tokio::time::sleep(std::time::Duration::from_secs(3)).await; // reads once a second
    assert_eq!(
        e.up_reads(&sandbox),
        baseline,
        "Unknown is never an UP read"
    );
    assert_eq!(
        e.stop_standing(&sandbox, Some((op, baseline))),
        Standing::Wait,
        "no new op"
    );
}
