//! The non-worker Stop route: a managed sandbox no agent owns is stopped through the one private
//! invoker, with its intent durable first, and only while its purpose still stands.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use fort_core::approval::StopScope;
use fort_core::ledger::payload::EntryBody;
use fort_core::runtime::{AgentDeployment, ApplyId, OpId, Runtime as _, SandboxRef, WorkspaceRef};
use fort_core::{ActorRef, AgentRef, BundleHash, Generation};
use fort_store::repos::RuntimeOpRepo;
use fort_store::types::{
    NonWorkerStopPurpose, OpState, StopNotIssued, StopOwner, StopSettlementBasis,
};
use fort_testkit::RuntimeMethod as M;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::support::exec::{ExecWorld, FIVE_S, within};
use crate::support::ledger_fault::LedgerFault;

fn deployment(agent: &AgentRef) -> AgentDeployment {
    AgentDeployment {
        agent: agent.clone(),
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([1; 32]),
        intent: crate::support::intent(agent.project_name.as_str(), agent.name.as_str()),
        hashes: crate::support::hashes(1, 1),
        applied_by: ActorRef::system(),
        apply_id: ApplyId::from_ulid(ulid::Ulid::from_parts(9, 1)),
    }
}

/// A managed sandbox with no mapping row: discovered, never owned.
pub(super) async fn orphan(x: &ExecWorld) -> (AgentRef, SandboxRef, Arc<Enforcer>) {
    let a = x.agent().await;
    let sandbox = x
        .runtime
        .create_agent(
            &deployment(&a),
            &WorkspaceRef::new("proj").unwrap(),
            OpId::from_random([41; 16]),
        )
        .await
        .unwrap()
        .sandbox;
    x.runtime.inner.tick();
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    let e = x.w.deps.control.enforcer().unwrap();
    (a, sandbox, e)
}

pub(super) fn request(sandbox: &SandboxRef, wanted: bool) -> NonWorkerStopRequest {
    NonWorkerStopRequest {
        sandbox: sandbox.clone(),
        purpose: NonWorkerStopPurpose::OrphanQuarantine,
        predecessor: None,
        cancel: CancellationToken::new(),
        still_wanted: Arc::new(move || Box::pin(async move { wanted })),
    }
}

async fn journal(x: &ExecWorld, op: OpId) -> fort_store::types::StopJournal {
    RuntimeOpRepo::stop_journal(&*x.w.store, op)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn rtm_011_orphan_stop_goes_through_the_invoker_with_its_intent_first() {
    // contract: RTM-011
    let mut x = ExecWorld::new();
    let ledger = Arc::new(LedgerFault::new(
        x.ledger.clone(),
        "runtime_write_requested",
    ));
    x.w.deps.ledger = ledger.clone();
    let (_a, sandbox, e) = orphan(&x).await;
    let offer = e.issue_non_worker(&request(&sandbox, true)).await.unwrap();
    let op = offer.op;
    let row = journal(&x, op).await;
    assert_eq!(
        (row.op.agent_id, row.op.project_id),
        (None, None),
        "no agent row"
    );
    assert!(matches!(
        row.context.unwrap().owner,
        StopOwner::NonWorker {
            purpose: NonWorkerStopPurpose::OrphanQuarantine,
            predecessor: None
        }
    ));
    ledger.hold(true);
    let task = {
        let e = e.clone();
        tokio::spawn(async move { e.submit_non_worker_stop(offer).await })
    };
    within(FIVE_S, "the intent is being written", async || {
        !ledger.attempts().is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        x.runtime.entered(M::Stop).is_empty(),
        "no call before its intent is durable"
    );
    ledger.hold(false);
    let done = task.await.unwrap().unwrap();
    assert!(matches!(done, StopCallCompletion::Returned(Ok(()))));
    assert_eq!(x.runtime.entered(M::Stop).len(), 1);
    assert!(x.ledger.records().iter().any(|r| matches!(
        r.body(),
        EntryBody::RuntimeWriteRequested(w) if w.op_id == op && w.cause == "orphan_quarantine"
    )));
    within(FIVE_S, "the row settles", async || {
        journal(&x, op).await.op.state == OpState::Succeeded
    })
    .await;
}

#[tokio::test]
async fn rtm_011_a_target_that_is_not_exactly_the_named_sandbox_is_never_issued() {
    // contract: RTM-011
    let x = ExecWorld::new();
    let (_a, sandbox, e) = orphan(&x).await;
    let mut other = sandbox.clone();
    other.id = Some(fort_core::SandboxId::new("not-the-original").unwrap());
    assert!(e.issue_non_worker(&request(&other, true)).await.is_err());
    assert!(x.runtime.entered(M::Stop).is_empty());
}

#[tokio::test]
async fn rtm_011_a_purpose_that_no_longer_stands_sends_no_stop() {
    // contract: RTM-011
    let x = ExecWorld::new();
    let (_a, sandbox, e) = orphan(&x).await;
    let offer = e.issue_non_worker(&request(&sandbox, false)).await.unwrap();
    let op = offer.op;
    let done = e.submit_non_worker_stop(offer).await.unwrap();
    assert!(matches!(
        done,
        StopCallCompletion::NotIssued(StopNotIssued::ObsoletePurpose)
    ));
    assert!(x.runtime.entered(M::Stop).is_empty());
    within(FIVE_S, "the row ends as never issued", async || {
        let s = journal(&x, op).await.settlement;
        s.is_some_and(|s| matches!(s.basis, StopSettlementBasis::NotIssued { .. }))
    })
    .await;
}

#[tokio::test]
async fn rtm_011_a_withdrawal_before_the_transfer_wins_and_one_after_it_does_not() {
    // contract: RTM-011
    let x = ExecWorld::new();
    let (_a, sandbox, e) = orphan(&x).await;
    // Withdrawn before the call: nothing is sent.
    let req = request(&sandbox, true);
    let offer = e.issue_non_worker(&req).await.unwrap();
    req.cancel.cancel();
    let done = e.submit_non_worker_stop(offer).await.unwrap();
    assert!(matches!(done, StopCallCompletion::NotIssued(_)));
    assert!(x.runtime.entered(M::Stop).is_empty());
    // Withdrawn while the call is held: the invoker owns the call and its answer.
    x.runtime.hold_stop_answers(true);
    let req = request(&sandbox, true);
    let offer = e.issue_non_worker(&req).await.unwrap();
    let task = {
        let e = e.clone();
        tokio::spawn(async move { e.submit_non_worker_stop(offer).await })
    };
    within(FIVE_S, "the call is in flight", async || {
        x.runtime.waiting(M::Stop) > 0
    })
    .await;
    req.cancel.cancel();
    x.runtime.hold_stop_answers(false);
    let done = task.await.unwrap().unwrap();
    assert!(matches!(done, StopCallCompletion::Returned(Ok(()))));
}

#[tokio::test]
async fn stp_006_a_restriction_cause_defers_to_the_actor() {
    // contract: STP-006
    let x = ExecWorld::new();
    let (a, sandbox, e) = orphan(&x).await;
    let offer = e.issue_non_worker(&request(&sandbox, true)).await.unwrap();
    x.stop(StopScope::Agent(a.id), 1);
    let done = e.submit_non_worker_stop(offer).await.unwrap();
    // The actor's own restriction Stop (or this refusal) covers the sandbox; this route sends none.
    assert!(matches!(
        done,
        StopCallCompletion::NotIssued(StopNotIssued::ObsoletePurpose)
    ));
}

#[tokio::test]
async fn rtm_011_the_transfer_happens_once_and_never_after_a_withdrawal() {
    // contract: RTM-011
    let x = ExecWorld::new();
    let (_a, sandbox, e) = orphan(&x).await;
    let req = request(&sandbox, true);
    let offer = e.issue_non_worker(&req).await.unwrap();
    assert!(offer.transfer());
    assert!(!offer.transfer(), "the call owns it now");
    let req = request(&sandbox, true);
    let offer = e.issue_non_worker(&req).await.unwrap();
    req.cancel.cancel();
    assert!(!offer.transfer(), "withdrawn first");
}

#[tokio::test]
async fn rtm_014_standing_follows_the_call_the_reads_and_other_owners() {
    // contract: RTM-014
    let x = ExecWorld::new();
    let (_a, sandbox, e) = orphan(&x).await;
    // Nothing sent and nobody else's row: send.
    assert_eq!(e.stop_standing(&sandbox, None), Standing::Resend(None));
    // An unsent row of this route stands (a previous process's, say): a new op names it as its
    // predecessor, and it stays debt.
    let offer = e.issue_non_worker(&request(&sandbox, true)).await.unwrap();
    assert_eq!(
        e.stop_standing(&sandbox, None),
        Standing::Resend(Some(offer.op))
    );
    // The call is live while its answer is held: attach, send nothing.
    x.runtime.hold_stop_answers(true);
    let op = offer.op;
    let task = {
        let e = e.clone();
        tokio::spawn(async move { e.submit_non_worker_stop(offer).await })
    };
    within(FIVE_S, "the call is in flight", async || {
        x.runtime.waiting(M::Stop) > 0
    })
    .await;
    let baseline = e.up_reads(&sandbox);
    assert_eq!(
        e.stop_standing(&sandbox, Some((op, baseline))),
        Standing::Attached(op)
    );
    x.runtime.hold_stop_answers(false);
    task.await.unwrap().unwrap();
    // It took effect: a read sees it down, nothing more to send.
    within(FIVE_S, "observed down", async || {
        e.stop_standing(&sandbox, Some((op, baseline))) == Standing::Clear
    })
    .await;
}

#[tokio::test]
async fn rtm_014_a_failed_stop_is_resent_only_after_a_later_read_sees_it_up() {
    // contract: RTM-014
    let x = ExecWorld::new();
    let (_a, sandbox, e) = orphan(&x).await;
    x.runtime
        .inner
        .fail_next(M::Stop, crate::support::faults::unavailable(), 1);
    let offer = e.issue_non_worker(&request(&sandbox, true)).await.unwrap();
    let op = offer.op;
    let done = e.submit_non_worker_stop(offer).await.unwrap();
    assert!(matches!(done, StopCallCompletion::Returned(Err(_))));
    // The baseline is taken once, when the call is first seen gone. The failed row stays debt
    // (only an observation settles it), and that is the caller's own: it does not hold a retry.
    let baseline = e.up_reads(&sandbox);
    assert_eq!(
        e.stop_standing(&sandbox, Some((op, baseline))),
        Standing::Wait,
        "no read since the call"
    );
    within(FIVE_S, "a later read finds it running", async || {
        e.stop_standing(&sandbox, Some((op, baseline))) == Standing::Resend(Some(op))
    })
    .await;
}

#[tokio::test]
async fn stp_006_another_owners_stop_is_an_opaque_wait_and_never_delays_another_sandbox() {
    // contract: STP-006
    let x = ExecWorld::new();
    let (a, sandbox, e) = orphan(&x).await;
    // The actor's own Stop (a stop switch covers the agent) is in flight with its answer held.
    x.runtime.hold_stop_answers(true);
    x.stop(StopScope::Agent(a.id), 1);
    within(FIVE_S, "the actor's Stop is in flight", async || {
        x.runtime.waiting(M::Stop) > 0
    })
    .await;
    assert_eq!(e.stop_standing(&sandbox, None), Standing::Wait);
    let mut elsewhere = sandbox.clone();
    elsewhere.name = fort_core::runtime::SandboxName::new("anotherorphan").unwrap();
    assert_eq!(
        e.stop_standing(&elsewhere, None),
        Standing::Wait,
        "an unknown sandbox waits for an exact read: never Clear, never gone"
    );
    x.runtime.hold_stop_answers(false);
}

/// The orphan's sandbox deleted and another, with a different id, created under its name.
fn replace_under_its_name(x: &ExecWorld, s: &SandboxRef) {
    let mut other = x
        .runtime
        .inner
        .sandboxes()
        .into_iter()
        .find(|o| o.sandbox.name == s.name)
        .unwrap();
    x.runtime.inner.oob_delete(s).unwrap();
    other.sandbox.id = Some(fort_core::SandboxId::new("a-different-sandbox").unwrap());
    x.runtime.inner.oob_add(other);
}

#[tokio::test]
async fn rtm_011_a_replaced_sandbox_settles_an_unsent_non_worker_row_as_absent() {
    // contract: RTM-011
    let x = ExecWorld::new();
    let (_a, sandbox, e) = orphan(&x).await;
    let offer = e.issue_non_worker(&request(&sandbox, true)).await.unwrap();
    let op = offer.op;
    drop(offer); // no live owner: recovery takes the row
    replace_under_its_name(&x, &sandbox);
    within(FIVE_S, "settled as absent by recovery", async || {
        journal(&x, op)
            .await
            .settlement
            .is_some_and(|s| matches!(s.basis, StopSettlementBasis::ObservedAbsent { .. }))
    })
    .await;
    assert!(
        x.runtime.entered(M::Stop).is_empty(),
        "nothing was sent to the newcomer"
    );
}

#[tokio::test]
async fn rtm_014_an_agentless_replacement_of_a_named_orphan_is_not_gone() {
    // contract: RTM-014
    // contract: ENF-011
    let x = ExecWorld::new();
    let (_, old, e) = orphan(&x).await;
    // A managed sandbox that names no agent takes the orphan's name: the old named entry is
    // history, and the newcomer is an unnamed target of its own.
    let mut newcomer = x.runtime.inner.sandboxes().remove(0);
    x.runtime.inner.oob_delete(&old).unwrap();
    newcomer.sandbox.id = Some(fort_core::SandboxId::new("sbx-agentless").unwrap());
    newcomer.labels.remove("fort.io/agent");
    newcomer.labels.remove("fort.io/generation");
    x.runtime.inner.oob_add(newcomer.clone());
    let sandbox = newcomer.sandbox;
    within(FIVE_S, "the newcomer is read running", async || {
        e.up_reads(&sandbox) > 0
    })
    .await;
    assert_eq!(
        e.stop_standing(&sandbox, None),
        Standing::Resend(None),
        "a running quarantine target is stopped, never taken for gone"
    );
    // The obsolete named entry under the name neither hides nor refuses it: the Stop goes out.
    let offer = e.issue_non_worker(&request(&sandbox, true)).await.unwrap();
    let op = offer.op;
    let done = e.submit_non_worker_stop(offer).await.unwrap();
    assert!(matches!(
        done,
        crate::control::stop_call::StopCallCompletion::Returned(Ok(()))
    ));
    assert_eq!(crate::support::faults::ids(&x, M::Stop), [op]);
}

#[tokio::test]
async fn rtm_014_abandoned_create_sandbox_is_quarantined() {
    // contract: RTM-014
    // contract: ENF-011
    let x = ExecWorld::new();
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    let e = x.w.deps.control.enforcer().unwrap();
    // A create registered its target (an agent-row provenance), then was abandoned: no mapping
    // and no open create own the sandbox that lands late under its name.
    let a = x.agent().await;
    let (ws, op) = (
        WorkspaceRef::new("proj").unwrap(),
        OpId::from_random([45; 16]),
    );
    let d = deployment(&a);
    let created = x.runtime.create_agent(&d, &ws, op).await.unwrap().sandbox;
    e.register_create(&d, &ws, op, created.name.clone());
    x.runtime.inner.tick();
    within(FIVE_S, "the late sandbox is read running", async || {
        e.up_reads(&created) > 0
    })
    .await;
    // Rule (b): the create bookkeeping, ended, never refuses the quarantine.
    let offer = e.issue_non_worker(&request(&created, true)).await.unwrap();
    let op = offer.op;
    let done = e.submit_non_worker_stop(offer).await.unwrap();
    assert!(matches!(
        done,
        crate::control::stop_call::StopCallCompletion::Returned(Ok(()))
    ));
    assert_eq!(crate::support::faults::ids(&x, M::Stop), [op]);
}

#[tokio::test]
async fn rtm_014_a_named_replacement_of_a_named_orphan_is_quarantined() {
    // contract: RTM-014
    // contract: ENF-011
    let x = ExecWorld::new();
    let (_, old, e) = orphan(&x).await;
    // Another named, managed sandbox (another agent's labels) takes the orphan's name: the name's
    // slot keeps the old target as history, and the newcomer is registered by its exact id.
    let mut newcomer = x.runtime.inner.sandboxes().remove(0);
    x.runtime.inner.oob_delete(&old).unwrap();
    newcomer.sandbox.id = Some(fort_core::SandboxId::new("sbx-named-newcomer").unwrap());
    let stray = fort_core::AgentId::from_ulid(ulid::Ulid::from_parts(8, 8));
    newcomer
        .labels
        .insert("fort.io/agent".to_owned(), stray.to_string());
    x.runtime.inner.oob_add(newcomer.clone());
    let sandbox = newcomer.sandbox;
    within(FIVE_S, "the newcomer is read running", async || {
        e.up_reads(&sandbox) > 0
    })
    .await;
    let offer = e.issue_non_worker(&request(&sandbox, true)).await.unwrap();
    let op = offer.op;
    e.submit_non_worker_stop(offer).await.unwrap();
    assert_eq!(crate::support::faults::ids(&x, M::Stop), [op]);
}

#[tokio::test]
async fn rtm_011_a_named_orphan_read_absent_settles_its_stop_without_a_call() {
    // contract: RTM-011
    // contract: ENF-011
    let x = ExecWorld::new();
    let (_a, sandbox, e) = orphan(&x).await;
    within(FIVE_S, "read running", async || e.up_reads(&sandbox) > 0).await;
    let offer = e.issue_non_worker(&request(&sandbox, true)).await.unwrap();
    // Gone before the Stop is prepared: an exact read finds nothing.
    x.runtime.inner.oob_delete(&sandbox).unwrap();
    let key = format!("{}/{}", sandbox.workspace.as_str(), sandbox.name.as_str());
    within(FIVE_S, "read as absent", async || {
        crate::control::lock(&e.registry)
            .targets
            .get(&key)
            .is_some_and(|t| t.absent)
    })
    .await;
    let done = tokio::time::timeout(FIVE_S, e.submit_non_worker_stop(offer)).await;
    assert!(done.is_ok(), "the request ends instead of waiting for ever");
    assert!(x.runtime.entered(M::Stop).is_empty(), "nothing is stopped");
}

#[tokio::test]
async fn rtm_014_a_probe_workspace_orphan_is_read_and_its_stop_ends_when_gone() {
    // contract: RTM-014
    // contract: ENF-011
    let x = ExecWorld::new();
    let mut obs = crate::support::runtime(fort_core::runtime::SandboxPhase::Ready);
    obs.sandbox.workspace = WorkspaceRef::new("fort-probe").unwrap();
    let stray = fort_core::AgentId::from_ulid(ulid::Ulid::from_parts(7, 11));
    for (k, v) in [
        ("fort.io/managed-by", "fortd".to_owned()),
        ("fort.io/agent", stray.to_string()),
        ("fort.io/generation", "1".to_owned()),
    ] {
        obs.labels.insert(k.to_owned(), v);
    }
    let sandbox = obs.sandbox.clone();
    x.runtime.inner.oob_add(obs);
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    let e = x.w.deps.control.enforcer().unwrap();
    // No probe label and no probe run: an orphan, read like any other.
    within(FIVE_S, "read running", async || e.up_reads(&sandbox) > 0).await;
    let offer = e.issue_non_worker(&request(&sandbox, true)).await.unwrap();
    x.runtime.inner.oob_delete(&sandbox).unwrap();
    within(FIVE_S, "read as absent", async || {
        crate::control::lock(&e.registry)
            .targets
            .get("fort-probe/a1")
            .is_some_and(|t| t.absent)
    })
    .await;
    let done = tokio::time::timeout(FIVE_S, e.submit_non_worker_stop(offer)).await;
    assert!(done.is_ok(), "the request ends once it is gone");
    assert!(x.runtime.entered(M::Stop).is_empty(), "nothing is stopped");
}
