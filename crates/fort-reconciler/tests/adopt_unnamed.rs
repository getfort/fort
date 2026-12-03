//! Managed sandboxes whose labels cannot name an agent and a generation (A6, design/06 §3.10):
//! quarantined by their exact id, never silently left running, and never a mapped sandbox.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests: a failed setup or assertion should panic"
)]

use std::collections::BTreeMap;
use std::time::Duration;

use fort_core::SandboxId;
use fort_core::ledger::payload::EntryBody;
use fort_core::runtime::{SandboxName, SandboxObservation, SandboxPhase, SandboxRef, WorkspaceRef};
use fort_store::repos::SandboxMapRepo as _;
use fort_testkit::RuntimeMethod as M;

mod support;

use support::adopt_world::RESYNC;
use support::exec::{ExecWorld, within};
use support::faults::unavailable;

fn managed(n: u32, labels: &[(&str, String)]) -> SandboxObservation {
    let mut all = BTreeMap::from([("fort.io/managed-by".to_owned(), "fortd".to_owned())]);
    all.extend(labels.iter().map(|(k, v)| ((*k).to_owned(), v.clone())));
    SandboxObservation {
        sandbox: SandboxRef {
            workspace: WorkspaceRef::new("proj").unwrap(),
            name: SandboxName::new(format!("orphan{n}")).unwrap(),
            id: Some(SandboxId::new(format!("sbx-u{n}")).unwrap()),
        },
        phase: SandboxPhase::Ready,
        labels: all,
        annotations: BTreeMap::new(),
        image: support::image(),
        providers: vec![],
        current_policy_version: 1,
        restart_count: 0,
        exit_code: None,
        conditions: vec![],
        resource_version: 1,
    }
}

fn phase(x: &ExecWorld, name: &str) -> Option<SandboxPhase> {
    x.runtime
        .inner
        .sandboxes()
        .into_iter()
        .find(|s| s.sandbox.name.as_str() == name)
        .map(|s| s.phase)
}

fn orphaned(x: &ExecWorld) -> Vec<(String, usize)> {
    x.ledger
        .records()
        .iter()
        .filter_map(|r| match r.body() {
            EntryBody::SandboxOrphaned(o) => Some((o.sandbox_name.clone(), o.labels.len())),
            _ => None,
        })
        .collect()
}

// contract: RTM-014 (a managed sandbox that names no agent at all is stopped, reported once, and
// with an active bundle deleted: it is never left running unmanaged)
#[tokio::test(start_paused = true)]
async fn rtm_014_agentless_managed_sandbox_quarantined() {
    let x = ExecWorld::new();
    x.agent().await; // an active bundle
    x.runtime.inner.oob_add(managed(1, &[]));
    let _h = x.spawn();
    within(RESYNC, "stopped and deleted", async || {
        phase(&x, "orphan1").is_none()
    })
    .await;
    assert!(
        x.runtime
            .entered(M::Stop)
            .iter()
            .any(|t| t == "proj/orphan1")
    );
    assert_eq!(orphaned(&x), [("orphan1".to_owned(), 1)]);
}

// contract: RTM-014 (an agent label that parses with a generation that does not still holds that
// agent's creates until the sandbox is down)
#[tokio::test(start_paused = true)]
async fn rtm_014_malformed_generation_label_quarantined_and_holds_agent() {
    let x = ExecWorld::new();
    let a = x.agent().await;
    let labels = [
        ("fort.io/agent", a.id.to_string()),
        ("fort.io/generation", "not-a-number".to_owned()),
    ];
    x.runtime.inner.oob_add(managed(1, &labels));
    x.runtime.inner.fail_next(M::Stop, unavailable(), u32::MAX);
    let _h = x.spawn();
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!(
        x.runtime.entered(M::CreateAgent).is_empty(),
        "no create beside a running orphan that names the agent"
    );
    let s = x.runtime.inner.sandboxes()[0].sandbox.clone();
    let broken = fort_core::runtime::Condition {
        kind: "Ready".into(),
        status: "False".into(),
        reason: "Broken".into(),
        message: String::new(),
    };
    x.runtime.inner.oob_error(&s, broken).unwrap();
    within(RESYNC, "the create follows", async || {
        !x.runtime.entered(M::CreateAgent).is_empty()
    })
    .await;
}

// contract: RTM-014 (foreign labels of any size never keep an orphan running: the record is
// bounded, and the Stop goes out)
#[tokio::test(start_paused = true)]
async fn rtm_014_oversized_orphan_labels_still_stopped() {
    let x = ExecWorld::new();
    let many: Vec<(String, String)> = (0..100)
        .map(|i| (format!("fort.io/k{i:03}"), "v".repeat(500)))
        .collect();
    let labels: Vec<(&str, String)> = many.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    x.runtime.inner.oob_add(managed(1, &labels));
    let _h = x.spawn();
    within(RESYNC, "stopped", async || {
        phase(&x, "orphan1") == Some(SandboxPhase::Stopped)
    })
    .await;
    let (_, kept) = orphaned(&x).remove(0);
    assert!(kept <= 32, "bounded: {kept}");
}

// contract: RTM-014 (a labelled sandbox the store no longer maps is an orphan: one whose agent
// label is stripped is forgotten by its agent's pass, and the ended mapping is history, never a
// link that would leave it running ungoverned. It is stopped at once and, with a bundle active,
// deleted; with none it is never deleted, which `rtm_014_orphans_stopped_deleted_with_bundle` in
// adopt.rs covers on this same orphan route)
#[tokio::test(start_paused = true)]
async fn rtm_014_a_forgotten_sandbox_with_stripped_labels_is_quarantined() {
    let x = ExecWorld::new();
    let (agents, _h) = x.running(&["worker"]).await;
    let mapped = x.live(agents[0].id).await;
    let sref = support::faults::sref(&mapped);
    let mut stripped = x
        .runtime
        .inner
        .sandboxes()
        .into_iter()
        .find(|s| s.sandbox.name == sref.name)
        .unwrap();
    stripped.labels.remove("fort.io/agent");
    stripped.labels.remove("fort.io/generation");
    x.runtime.inner.oob_delete(&sref).unwrap();
    x.runtime.inner.oob_add(stripped);
    within(RESYNC, "stopped, then deleted", async || {
        let key = format!("{}/{}", sref.workspace.as_str(), sref.name.as_str());
        x.runtime.entered(M::Stop).contains(&key) && x.runtime.entered(M::Delete).contains(&key)
    })
    .await;
    assert!(
        x.w.store
            .by_sandbox_id(&mapped.sandbox_id)
            .await
            .unwrap()
            .is_some_and(|r| r.ended_at.is_some()),
        "the mapping ended"
    );
    // The ledger in order: the agent's loss, then the orphan report, then its quarantine Stop.
    let at = |want: fn(&EntryBody) -> bool| {
        x.ledger
            .records()
            .iter()
            .position(|r| want(r.body()))
            .unwrap()
    };
    let lost = at(|b| matches!(b, EntryBody::SandboxLost(_)));
    let orphaned = at(|b| matches!(b, EntryBody::SandboxOrphaned(_)));
    let stop =
        at(|b| matches!(b, EntryBody::RuntimeWriteRequested(w) if w.cause == "orphan_quarantine"));
    assert!(
        lost < orphaned && orphaned < stop,
        "{lost} < {orphaned} < {stop}"
    );
}

// contract: RTM-014 (the order Fable found: adoption sees the relabelled sandbox while it is still
// mapped, before its agent's pass forgets the mapping; it is still quarantined once forgotten)
#[tokio::test(start_paused = true)]
async fn rtm_014_a_forgotten_sandbox_classified_before_its_forget_is_still_quarantined() {
    let mut x = ExecWorld::new();
    let ledger = std::sync::Arc::new(support::ledger_fault::LedgerFault::new(
        x.ledger.clone(),
        "sandbox_lost",
    ));
    x.w.deps.ledger = ledger.clone();
    let (agents, _h) = x.running(&["worker"]).await;
    let mapped = x.live(agents[0].id).await;
    let sref = support::faults::sref(&mapped);
    let key = format!("{}/{}", sref.workspace.as_str(), sref.name.as_str());
    // The agent's pass that forgets the mapping is held at its `sandbox_lost` record.
    ledger.hold(true);
    let mut stripped = x
        .runtime
        .inner
        .sandboxes()
        .into_iter()
        .find(|s| s.sandbox.name == sref.name)
        .unwrap();
    stripped.labels.remove("fort.io/agent");
    stripped.labels.remove("fort.io/generation");
    x.runtime.inner.oob_delete(&sref).unwrap();
    x.runtime.inner.oob_add(stripped);
    // Meanwhile adoption classifies it, still mapped.
    tokio::time::sleep(Duration::from_secs(5)).await;
    ledger.hold(false);
    within(RESYNC, "quarantined once forgotten", async || {
        x.runtime.entered(M::Stop).contains(&key)
    })
    .await;
}
