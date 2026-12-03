//! The unnamed class: its identity is the exact id plus a digest of its labels, and its Stop
//! rows are version two, recovered without any agent.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;

use fort_core::SandboxId;
use fort_core::runtime::{
    AdoptedSandbox, SandboxName, SandboxObservation, SandboxPhase, SandboxRef, WorkspaceRef,
};
use fort_store::repos::RuntimeOpRepo;
use fort_store::types::{NonWorkerStopPurpose, StopSettlementBasis};
use tokio_util::sync::CancellationToken;

use super::super::non_worker::{NonWorkerStopRequest, Standing};
use super::*;
use crate::support::exec::{ExecWorld, FIVE_S, within};

fn listing(labels: &[(&str, &str)]) -> AdoptedSandbox {
    let mut all = BTreeMap::from([("fort.io/managed-by".to_owned(), "fortd".to_owned())]);
    all.extend(
        labels
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
    );
    AdoptedSandbox {
        agent: None,
        generation: None,
        observation: SandboxObservation {
            sandbox: SandboxRef {
                workspace: WorkspaceRef::new("proj").unwrap(),
                name: SandboxName::new("orphan1").unwrap(),
                id: Some(SandboxId::new("sbx-u1").unwrap()),
            },
            phase: SandboxPhase::Ready,
            labels: all,
            annotations: BTreeMap::new(),
            image: String::new(),
            providers: vec![],
            current_policy_version: 1,
            restart_count: 0,
            exit_code: None,
            conditions: vec![],
            resource_version: 1,
        },
    }
}

#[test]
fn rtm_014_unnamed_target_changed_labels_is_a_new_identity() {
    // contract: RTM-014
    let mut registry = Registry::default();
    let first = listing(&[("fort.io/note", "a")]);
    registry.discover(first.clone());
    let id = first.observation.sandbox.id.clone().unwrap();
    // An exact read proved it.
    registry
        .unnamed
        .get_mut(&id)
        .unwrap()
        .observe(Ok(Some(first.observation.clone())));
    assert!(registry.unnamed[&id].verified);
    // The same sandbox with other labels is not what was proven: the old proof is gone, and a
    // read of the changed one does not prove the old identity.
    let changed = listing(&[("fort.io/note", "b")]);
    registry.discover(changed.clone());
    let target = &registry.unnamed[&id];
    assert!(
        !target.verified,
        "a changed label set is re-evaluated, never stopped under the old proof"
    );
    assert!(!target.proves(&first.observation));
    assert!(target.proves(&changed.observation));
    // A relisting that changes nothing keeps the identity it has.
    registry.discover(changed.clone());
    assert!(!registry.unnamed[&id].verified);
}

#[test]
fn rtm_014_labels_digest_ignores_foreign_labels_and_order() {
    // contract: RTM-014
    let a = BTreeMap::from([
        ("fort.io/b".to_owned(), "2".to_owned()),
        ("fort.io/a".to_owned(), "1".to_owned()),
        ("other".to_owned(), "x".to_owned()),
    ]);
    let b = BTreeMap::from([
        ("fort.io/a".to_owned(), "1".to_owned()),
        ("fort.io/b".to_owned(), "2".to_owned()),
    ]);
    assert_eq!(labels_digest(&a), labels_digest(&b));
    let c = BTreeMap::from([("fort.io/a".to_owned(), "12".to_owned())]);
    let d = BTreeMap::from([("fort.io/a1".to_owned(), "2".to_owned())]);
    assert_ne!(
        labels_digest(&c),
        labels_digest(&d),
        "length-prefixed: no ambiguity"
    );
}

#[tokio::test]
async fn rtm_014_unnamed_stop_recovers_after_restart() {
    // contract: RTM-014
    let x = ExecWorld::new();
    let obs = listing(&[]).observation;
    let sandbox = obs.sandbox.clone();
    x.runtime.inner.oob_add(obs);
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    let e = x.w.deps.control.enforcer().unwrap();
    within(FIVE_S, "an exact read proved it running", async || {
        e.up_reads(&sandbox) > 0
    })
    .await;
    assert_eq!(e.stop_standing(&sandbox, None), Standing::Resend(None));
    let request = NonWorkerStopRequest {
        sandbox: sandbox.clone(),
        purpose: NonWorkerStopPurpose::OrphanQuarantine,
        predecessor: None,
        cancel: CancellationToken::new(),
        still_wanted: Arc::new(|| Box::pin(async { true })),
    };
    let offer = e.issue_non_worker(&request).await.unwrap();
    let op = offer.op;
    let row = RuntimeOpRepo::stop_journal(&*x.w.store, op)
        .await
        .unwrap()
        .unwrap();
    assert!(
        row.unnamed.is_some() && row.context.is_none(),
        "a version-two row, no agent"
    );
    assert_eq!((row.op.agent_id, row.op.generation), (None, None));
    // The sandbox goes away before the call; the row has no live owner and recovery settles it
    // by the exact observation, with no agent anywhere.
    drop(offer);
    x.runtime.inner.oob_delete(&sandbox).unwrap();
    within(
        FIVE_S,
        "settled as absent from its v2 context",
        async || {
            RuntimeOpRepo::stop_journal(&*x.w.store, op)
                .await
                .unwrap()
                .unwrap()
                .settlement
                .is_some_and(|s| matches!(s.basis, StopSettlementBasis::ObservedAbsent { .. }))
        },
    )
    .await;
}

#[tokio::test]
async fn rtm_014_an_unnamed_sandbox_replaced_under_its_name_is_not_stopped_as_the_old_one() {
    // contract: RTM-014
    let x = ExecWorld::new();
    let obs = listing(&[]).observation;
    let sandbox = obs.sandbox.clone();
    x.runtime.inner.oob_add(obs.clone());
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    let e = x.w.deps.control.enforcer().unwrap();
    within(FIVE_S, "proved", async || e.up_reads(&sandbox) > 0).await;
    // Another sandbox, another id, takes the name.
    x.runtime.inner.oob_delete(&sandbox).unwrap();
    let mut newcomer = obs;
    newcomer.sandbox.id = Some(SandboxId::new("sbx-other").unwrap());
    x.runtime.inner.oob_add(newcomer);
    within(FIVE_S, "the old identity is gone", async || {
        e.stop_standing(&sandbox, None) == Standing::Clear
    })
    .await;
}

#[tokio::test]
async fn rtm_014_relabelled_unnamed_target_refuses_the_old_rows_stop() {
    // contract: RTM-014
    // contract: ENF-011
    let x = ExecWorld::new();
    let obs = listing(&[]).observation;
    let sandbox = obs.sandbox.clone();
    x.runtime.inner.oob_add(obs.clone());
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
    // Before the Stop is submitted, the same sandbox gains a live probe run's label: a new
    // identity, discovered and proved under its own digest.
    let mut relabelled = obs;
    relabelled.labels.insert(
        "fort.io/probe".to_owned(),
        "01JB2K6Y8Q9V3W4X5Y6Z7A8B9C".to_owned(),
    );
    x.runtime.inner.oob_add(relabelled.clone());
    let digest = labels_digest(&relabelled.labels);
    within(FIVE_S, "the new identity is proved", async || {
        crate::control::lock(&e.registry)
            .unnamed_of(&sandbox)
            .is_some_and(|t| t.digest == digest && t.verified && !t.replaced)
    })
    .await;
    let done = e.submit_non_worker_stop(offer).await;
    assert!(
        !matches!(
            done,
            Ok(crate::control::stop_call::StopCallCompletion::Returned(Ok(
                ()
            )))
        ),
        "the old row's Stop is refused"
    );
    assert!(
        crate::support::faults::ids(&x, fort_testkit::RuntimeMethod::Stop).is_empty(),
        "no Stop reached the relabelled sandbox"
    );
}

#[tokio::test]
async fn rtm_014_an_unnamed_stop_whose_target_vanished_settles_without_a_call() {
    // contract: RTM-014
    let x = ExecWorld::new();
    let obs = listing(&[]).observation;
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
    // Gone before the Stop is prepared: an exact read finds nothing.
    x.runtime.inner.oob_delete(&sandbox).unwrap();
    within(FIVE_S, "read as absent", async || {
        crate::control::lock(&e.registry)
            .unnamed_of(&sandbox)
            .is_some_and(|t| t.absent && !t.verified)
    })
    .await;
    let done = tokio::time::timeout(FIVE_S, e.submit_non_worker_stop(offer)).await;
    assert!(done.is_ok(), "the request ends instead of waiting for ever");
    assert!(
        crate::support::faults::ids(&x, fort_testkit::RuntimeMethod::Stop).is_empty(),
        "nothing is stopped"
    );
}

#[test]
fn rtm_014_an_absent_unnamed_target_is_dropped_once_nothing_needs_it() {
    // contract: RTM-014
    use std::collections::HashSet;
    let s = listing(&[]);
    let id = s.observation.sandbox.id.clone().unwrap();
    let mut r = Registry::default();
    r.discover(s);
    r.unnamed.get_mut(&id).unwrap().absent = true;
    let none = HashSet::new();
    r.prune_unnamed(&none);
    assert!(r.unnamed.contains_key(&id), "its discovery still waits");
    let item = *r.inbox.keys().max().unwrap();
    r.ack_release(item);
    r.prune_unnamed(&HashSet::from([id.clone()]));
    assert!(r.unnamed.contains_key(&id), "a Stop debt names it");
    r.unnamed.get_mut(&id).unwrap().reading = true;
    r.prune_unnamed(&none);
    assert!(r.unnamed.contains_key(&id), "a read of it is in flight");
    r.unnamed.get_mut(&id).unwrap().reading = false;
    r.unnamed.get_mut(&id).unwrap().absent = false;
    r.prune_unnamed(&none);
    assert!(r.unnamed.contains_key(&id), "not proven absent");
    r.unnamed.get_mut(&id).unwrap().absent = true;
    r.prune_unnamed(&none);
    assert!(
        !r.unnamed.contains_key(&id),
        "dropped: nothing reads it again"
    );
}

#[tokio::test]
async fn rtm_014_unnamed_stop_writes_no_agent_stopped_entry() {
    // contract: RTM-014
    // An unnamed target has no agent: its quarantine Stop settles, and no `agent_stopped`
    // entry is written on any stream.
    use fort_core::ledger::payload::EntryBody;
    let x = ExecWorld::new();
    let obs = listing(&[]).observation;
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
    let _ = e.submit_non_worker_stop(offer).await.unwrap();
    within(FIVE_S, "settled", async || {
        RuntimeOpRepo::stop_journal(&*x.w.store, op)
            .await
            .unwrap()
            .is_some_and(|r| r.settlement.is_some())
    })
    .await;
    let stopped = x
        .ledger
        .records()
        .iter()
        .filter(|r| matches!(r.body(), EntryBody::AgentStopped(_)))
        .count();
    assert_eq!(stopped, 0, "no agent, so no agent_stopped");
}
