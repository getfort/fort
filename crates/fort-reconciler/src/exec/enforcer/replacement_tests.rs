//! impl-plan §9.14 (A9): a Stop row is settled as absent when another sandbox id holds its
//! name, but only a drift hold's or a non-worker's, and only on a positive read of another id.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use fort_core::ledger::Hash32;
use fort_core::runtime::{OpId, SandboxName, SandboxPhase, SandboxRef, WorkspaceRef};
use fort_core::{Generation, SandboxId, TimestampMs};
use fort_store::repos::RuntimeOpRepo;
use fort_store::types::{
    NewRuntimeOp, NonWorkerStopPurpose, OpKind, RestrictionStopCause, StopContextV1,
    StopEvidenceIdentity, StopOrigin, StopOwner, StopSettlementBasis, StopTargetIdentity,
    WorkerStopPurpose,
};
use fort_testkit::RuntimeMethod as M;
use tokio_util::sync::CancellationToken;

use super::super::Enforcer;
use super::NonWorkerStopRequest;
use crate::support::exec::{ExecWorld, FIVE_S, within};

/// An agent's sandbox in the runtime and the enforcer, with no worker running: only the
/// enforcer's own recovery settles the rows below.
async fn running() -> (ExecWorld, Target, Arc<Enforcer>) {
    let x = ExecWorld::new();
    let (a, sandbox, e) = super::tests::orphan(&x).await;
    let target = Target {
        agent: a.id,
        sandbox,
    };
    (x, target, e)
}

struct Target {
    agent: fort_core::AgentId,
    sandbox: SandboxRef,
}

/// An unsent Stop row of `row`'s sandbox for `owner`, handed to recovery.
async fn issued(x: &ExecWorld, e: &Arc<Enforcer>, row: &Target, owner: StopOwner) -> OpId {
    let op = OpId::from_random([31; 16]);
    let context = StopContextV1 {
        lifetime: OpId::from_random([32; 16]),
        target: StopTargetIdentity {
            agent: row.agent,
            generation: Generation::FIRST,
            sandbox: row.sandbox.clone(),
            origin: StopOrigin::Mapped,
            probe: None,
            agent_row: true,
        },
        owner,
        evidence: Some(StopEvidenceIdentity {
            bundle_hash: fort_core::BundleHash::from_bytes([1; 32]),
            intent_hash: Hash32::from_bytes([2; 32]),
        }),
    };
    let new = NewRuntimeOp {
        id: op,
        kind: OpKind::StopSandbox,
        agent_id: Some(row.agent),
        project_id: None,
        generation: Some(Generation::FIRST),
        target: row.sandbox.name.as_str().to_owned(),
        payload_digest: context.target.stop_payload_digest(),
        now: TimestampMs::from_millis(0),
    };
    RuntimeOpRepo::issue_stop(&*x.w.store, new, context)
        .await
        .unwrap();
    super::super::journal::recover(e, op);
    op
}

/// Another sandbox takes `s`'s name; `id` `None` is one whose id cannot be read.
fn replace(x: &ExecWorld, s: &SandboxRef, id: Option<&str>) {
    let mut other = x
        .runtime
        .inner
        .sandboxes()
        .into_iter()
        .find(|o| o.sandbox.name == s.name)
        .unwrap();
    x.runtime.inner.oob_delete(s).unwrap();
    other.sandbox.id = id.map(|i| SandboxId::new(i).unwrap());
    x.runtime.inner.oob_add(other);
}

async fn settlement(x: &ExecWorld, op: OpId) -> Option<StopSettlementBasis> {
    RuntimeOpRepo::stop_journal(&*x.w.store, op)
        .await
        .unwrap()
        .unwrap()
        .settlement
        .map(|s| s.basis)
}

fn drift_hold() -> StopOwner {
    StopOwner::Worker {
        purpose: WorkerStopPurpose::DriftHold,
        predecessor: None,
    }
}

#[tokio::test]
async fn rtm_011_hold_stop_settles_when_the_name_holds_a_replacement() {
    // contract: RTM-011
    let (x, row, e) = running().await;
    replace(&x, &row.sandbox, Some("a-replacement"));
    let op = issued(&x, &e, &row, drift_hold()).await;
    within(FIVE_S, "settled as absent", async || {
        matches!(
            settlement(&x, op).await,
            Some(StopSettlementBasis::ObservedAbsent { .. })
        )
    })
    .await;
    assert!(x.runtime.entered(M::Stop).is_empty(), "nothing sent to it");
}

#[tokio::test]
async fn rtm_011_replacement_with_an_unknown_id_keeps_the_stop_open() {
    // contract: RTM-011
    // contract: ENF-011
    let (x, row, e) = running().await;
    replace(&x, &row.sandbox, None);
    let op = issued(&x, &e, &row, drift_hold()).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        settlement(&x, op).await,
        None,
        "no id read: never taken for gone"
    );
    assert!(x.runtime.entered(M::Stop).is_empty());
}

#[tokio::test]
async fn rtm_011_other_owners_keep_today_behaviour_on_a_replacement() {
    // contract: RTM-011
    // contract: ENF-011
    let owners = [
        StopOwner::Worker {
            purpose: WorkerStopPurpose::PlannerStop,
            predecessor: None,
        },
        StopOwner::Restriction {
            episode: 1,
            observation: 1,
            cause: RestrictionStopCause::GlobalPolicy,
        },
    ];
    for owner in owners {
        let (x, row, e) = running().await;
        replace(&x, &row.sandbox, Some("a-replacement"));
        let op = issued(&x, &e, &row, owner.clone()).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            !matches!(
                settlement(&x, op).await,
                Some(StopSettlementBasis::ObservedAbsent { .. })
            ),
            "{owner:?}: a replacement never settles it as absent"
        );
    }
}

#[tokio::test]
async fn rtm_014_unnamed_stop_settles_when_the_name_holds_a_replacement() {
    // contract: RTM-014
    let x = ExecWorld::new();
    let mut obs = crate::support::runtime(SandboxPhase::Ready);
    obs.sandbox = SandboxRef {
        workspace: WorkspaceRef::new("proj").unwrap(),
        name: SandboxName::new("orphan1").unwrap(),
        id: Some(SandboxId::new("sbx-u1").unwrap()),
    };
    obs.labels = BTreeMap::from([("fort.io/managed-by".to_owned(), "fortd".to_owned())]);
    let sandbox = obs.sandbox.clone();
    x.runtime.inner.oob_add(obs);
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    let e = x.w.deps.control.enforcer().unwrap();
    within(FIVE_S, "proved", async || e.up_reads(&sandbox) > 0).await;
    let request = NonWorkerStopRequest {
        sandbox: sandbox.clone(),
        purpose: NonWorkerStopPurpose::OrphanQuarantine,
        predecessor: None,
        cancel: CancellationToken::new(),
        still_wanted: Arc::new(|| Box::pin(async { true })),
    };
    let offer = e.issue_non_worker(&request).await.unwrap();
    let op = offer.op;
    drop(offer); // no live owner: recovery takes the v2 row
    replace(&x, &sandbox, Some("a-replacement"));
    within(FIVE_S, "the v2 row settled as absent", async || {
        matches!(
            settlement(&x, op).await,
            Some(StopSettlementBasis::ObservedAbsent { .. })
        )
    })
    .await;
    assert!(x.runtime.entered(M::Stop).is_empty(), "nothing sent to it");
}
