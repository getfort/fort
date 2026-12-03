//! Adoption after state loss and orphans (design/06 §3.10; RTM-003, RTM-014, R102), through the
//! per-item tasks over the enforcer's retained discovery inbox.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "tests: a failed setup or assertion should panic"
)]

use std::collections::BTreeMap;
use std::time::Duration;

use fort_core::ledger::payload::EntryBody;
use fort_core::policy_ir::{ProjectName, ServerName};
use fort_core::runtime::{
    ApplyId, OpId, SandboxName, SandboxObservation, SandboxPhase, SandboxRef, WorkspaceRef,
};
use fort_core::toolhost::SpecHash;
use fort_core::{AgentId, BundleHash, Generation, SandboxId};
use fort_reconciler::Reconciler;
use fort_store::repos::{AgentRepo as _, ProbeRepo as _, RuntimeOpRepo as _, SandboxMapRepo as _};
use fort_store::types::{BeginGeneration, Desired, DesiredToolServer, OpOutcome, ProbeRows};
use fort_testkit::{FakeLedger, RuntimeMethod};

mod support;

use support::exec::within;
use support::harness::World;
use support::{at, image};

const LIMIT: Duration = Duration::from_secs(5);

fn labelled(
    n: u32,
    agent: AgentId,
    generation: u64,
    extra: &[(&str, String)],
    annotations: &[(&str, String)],
) -> SandboxObservation {
    let mut labels = BTreeMap::from([
        ("fort.io/managed-by".to_owned(), "fortd".to_owned()),
        ("fort.io/agent".to_owned(), agent.to_string()),
        ("fort.io/generation".to_owned(), generation.to_string()),
        // Created under the pinned OpenShell (M26a's upgrade rule stays out of these cases).
        ("fort.io/openshell".to_owned(), "0.1.9".to_owned()),
    ]);
    labels.extend(extra.iter().map(|(k, v)| ((*k).to_owned(), v.clone())));
    SandboxObservation {
        sandbox: SandboxRef {
            workspace: WorkspaceRef::new("proj").unwrap(),
            name: SandboxName::new(format!("orphan{n}")).unwrap(),
            id: Some(SandboxId::new(format!("sbx-o{n}")).unwrap()),
        },
        phase: SandboxPhase::Ready,
        labels,
        annotations: annotations
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect(),
        image: image(),
        providers: vec![],
        current_policy_version: 1,
        restart_count: 0,
        exit_code: None,
        conditions: vec![],
        resource_version: 1,
    }
}

/// A world whose ledger the test can read.
fn world() -> (World, FakeLedger) {
    let mut w = World::new();
    let ledger = FakeLedger::new();
    w.deps.ledger = std::sync::Arc::new(ledger.clone());
    (w, ledger)
}

fn unlabelled() -> SandboxObservation {
    let mut s = labelled(
        9,
        AgentId::from_ulid(ulid::Ulid::from_parts(7, 9)),
        1,
        &[],
        &[],
    );
    s.labels.clear();
    s
}

fn stray(n: u128) -> AgentId {
    AgentId::from_ulid(ulid::Ulid::from_parts(7, n))
}

fn phase(w: &World, name: &str) -> Option<SandboxPhase> {
    w.runtime
        .sandboxes()
        .into_iter()
        .find(|s| s.sandbox.name.as_str() == name)
        .map(|s| s.phase)
}

fn writes_to(w: &World, name: &str) -> Vec<RuntimeMethod> {
    w.runtime
        .calls()
        .writes()
        .into_iter()
        .filter(|c| c.target.ends_with(name))
        .map(|c| c.method)
        .collect()
}

fn kinds(ledger: &FakeLedger) -> Vec<&'static str> {
    ledger
        .records()
        .iter()
        .map(|r| r.body().kind().as_str())
        .collect()
}

// contract: RTM-014 (V19: no bundle → labelled orphans stopped, not deleted; unlabelled
// untouched; after an apply the labelled ones are deleted)
#[tokio::test]
async fn rtm_014_orphans_stopped_deleted_with_bundle() {
    let (w, ledger) = world();
    w.runtime.oob_add(labelled(1, stray(1), 1, &[], &[]));
    w.runtime.oob_add(labelled(2, stray(2), 3, &[], &[]));
    w.runtime.oob_add(unlabelled());
    let _h = Reconciler::spawn(w.deps.clone());
    within(LIMIT, "both labelled orphans stopped", async || {
        phase(&w, "orphan1") == Some(SandboxPhase::Stopped)
            && phase(&w, "orphan2") == Some(SandboxPhase::Stopped)
    })
    .await;
    assert!(!writes_to(&w, "orphan1").contains(&RuntimeMethod::Delete));
    assert!(
        writes_to(&w, "orphan9").is_empty(),
        "unlabelled: never touched"
    );
    let orphaned = kinds(&ledger)
        .iter()
        .filter(|k| **k == "sandbox_orphaned")
        .count();
    assert_eq!(orphaned, 2);
    // An apply makes a bundle active: the next sweep deletes them.
    w.agents(&["worker"]).await;
    within(LIMIT, "both labelled orphans deleted", async || {
        phase(&w, "orphan1").is_none() && phase(&w, "orphan2").is_none()
    })
    .await;
    assert_eq!(phase(&w, "orphan9"), Some(SandboxPhase::Ready));
    // Every write was journalled and finished.
    assert!(w.store.open_ops().await.unwrap().is_empty());
}

// contract: RTM-003 (a labelled sandbox of a present agent at its generation, with no live row,
// is re-linked through a create op under its own `fort.io/op-id`, never re-created)
#[tokio::test]
async fn rtm_003_adopt_relinks_labelled() {
    let (w, ledger) = world();
    let a = w.agent().await;
    let rec = fort_store::repos::AgentRepo::get(&*w.store, a.id)
        .await
        .unwrap()
        .unwrap();
    // The state as a restore left it: generation 1 begun, its op spent, no sandbox row.
    let spent = OpId::from_random([5; 16]);
    let begin = BeginGeneration {
        id: a.id,
        expected_status: rec.status,
        expected_generation: None,
        op: spent,
        target: SandboxName::new("lost").unwrap(),
        payload_digest: [0; 32],
        now: at(0),
    };
    let (rec, _) = w.store.begin_generation(begin).await.unwrap();
    w.store
        .finish(spent, OpOutcome::Abandoned, at(0))
        .await
        .unwrap();
    let created = OpId::from_random([6; 16]);
    let fingerprint = rec
        .hashes
        .intent_hash
        .iter()
        .fold(String::from("sha256:"), |mut s, b| {
            let _ = std::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
            s
        });
    let annotations = [
        ("fort.io/op-id", created.to_string()),
        ("fort.io/bundle-hash", rec.bundle_hash.prefixed()),
        ("fort.io/intent-hash", fingerprint),
    ];
    w.runtime.oob_add(labelled(1, a.id, 1, &[], &annotations));
    let _h = Reconciler::spawn(w.deps.clone());
    within(LIMIT, "the sandbox adopted", async || {
        w.store.live_for_agent(a.id).await.unwrap().is_some()
    })
    .await;
    let sbx = w.store.live_for_agent(a.id).await.unwrap().unwrap();
    assert!(sbx.adopted);
    assert_eq!(
        sbx.hashes, rec.hashes,
        "the fingerprint matched: the row's hashes"
    );
    assert_eq!(sbx.generation, Generation::new(1).unwrap());
    assert!(kinds(&ledger).contains(&"sandbox_adopted"));
    assert!(
        !kinds(&ledger).contains(&"runtime_write_requested"),
        "no write for an adoption"
    );
    assert!(
        !w.runtime
            .calls()
            .methods()
            .contains(&RuntimeMethod::CreateAgent),
        "adopted, never re-created"
    );
}

// contract: RTM-003 (an unstored annotated bundle, or no op annotation: no link, an orphan)
#[tokio::test]
async fn rtm_003_adopt_journals_own_op() {
    let (w, ledger) = world();
    let a = w.agent().await;
    let rec = fort_store::repos::AgentRepo::get(&*w.store, a.id)
        .await
        .unwrap()
        .unwrap();
    let spent = OpId::from_random([5; 16]);
    let begin = BeginGeneration {
        id: a.id,
        expected_status: rec.status,
        expected_generation: None,
        op: spent,
        target: SandboxName::new("lost").unwrap(),
        payload_digest: [0; 32],
        now: at(0),
    };
    w.store.begin_generation(begin).await.unwrap();
    w.store
        .finish(spent, OpOutcome::Abandoned, at(0))
        .await
        .unwrap();
    let unknown = BundleHash::from_bytes([0xee; 32]).prefixed();
    let annotations = [
        ("fort.io/op-id", OpId::from_random([6; 16]).to_string()),
        ("fort.io/bundle-hash", unknown),
    ];
    w.runtime.oob_add(labelled(1, a.id, 1, &[], &annotations));
    let _h = Reconciler::spawn(w.deps.clone());
    within(
        LIMIT,
        "the unadoptable sandbox stopped as an orphan",
        async || phase(&w, "orphan1") != Some(SandboxPhase::Ready),
    )
    .await;
    assert!(w.store.live_for_agent(a.id).await.unwrap().is_none());
    assert!(kinds(&ledger).contains(&"sandbox_orphaned"));
}

fn probe_rows(n: u128) -> ProbeRows {
    ProbeRows {
        probe_id: ApplyId::from_ulid(ulid::Ulid::from_parts(8, n)),
        bundle_hash: BundleHash::from_bytes([1; 32]),
        tool_server: DesiredToolServer {
            project: ProjectName::new(ProjectName::PROBE).unwrap(),
            name: ServerName::new("probe").unwrap(),
            image: image().parse().unwrap(),
            spec_json: "{}".to_owned(),
            spec_version: 1,
            spec_hash: SpecHash::from_bytes([8; 32]),
            desired: Desired::Present,
        },
        agents: vec![],
    }
}

// contract: R102 (a probe sandbox whose run still has rows is never adopted or deleted; one
// whose `probe_id` has no rows is `sandbox_orphaned`, stopped, and deleted with a bundle)
#[tokio::test]
async fn probe_sandbox_not_orphaned_during_run() {
    let (w, ledger) = world();
    w.agents(&["worker"]).await;
    let run = w.store.create_rows(&probe_rows(1), at(0)).await.unwrap();
    let live = [("fort.io/probe", run.probe_id.to_string())];
    let gone = [(
        "fort.io/probe",
        ApplyId::from_ulid(ulid::Ulid::from_parts(8, 2)).to_string(),
    )];
    w.runtime.oob_add(labelled(1, stray(1), 1, &live, &[]));
    w.runtime.oob_add(labelled(2, stray(2), 1, &gone, &[]));
    let _h = Reconciler::spawn(w.deps.clone());
    within(LIMIT, "the run-less probe sandbox removed", async || {
        phase(&w, "orphan2").is_none()
    })
    .await;
    assert_eq!(
        phase(&w, "orphan1"),
        Some(SandboxPhase::Ready),
        "its run still has rows"
    );
    assert!(writes_to(&w, "orphan1").is_empty());
    let orphaned: Vec<_> = ledger
        .records()
        .iter()
        .filter_map(|r| match r.body() {
            EntryBody::SandboxOrphaned(o) => Some(o.sandbox_name.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(orphaned, ["orphan2"]);
}

// contract: RTM-002 (the coordinator's sweep #13: with no bundle, an orphan seen down gets no
// fresh Stop on every later sweep)
#[tokio::test]
async fn rtm_002_stopped_orphan_not_restopped() {
    let (w, _ledger) = world();
    w.runtime.oob_add(labelled(1, stray(1), 1, &[], &[]));
    let _h = Reconciler::spawn(w.deps.clone());
    within(LIMIT, "the orphan stopped", async || {
        phase(&w, "orphan1") == Some(SandboxPhase::Stopped)
    })
    .await;
    let stops = || {
        let writes = writes_to(&w, "orphan1");
        writes.iter().filter(|m| **m == RuntimeMethod::Stop).count()
    };
    let first = stops();
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(stops(), first, "no fresh Stop for one seen down");
}

/// An orphan stopped, a bundle applied, and its Delete's intent held: the runtime is changed by
/// `change` meanwhile, then the intent lands. Nothing may be deleted by the old orphan's name.
async fn delete_journal_raced(change: impl FnOnce(&World), left: SandboxPhase) {
    use fort_core::ledger::payload::RuntimeWrite;
    let mut w = World::new();
    let fault = std::sync::Arc::new(support::ledger_fault::LedgerFault::new(
        FakeLedger::new(),
        "runtime_write_requested",
    ));
    w.deps.ledger = fault.clone();
    w.runtime.oob_add(labelled(1, stray(1), 1, &[], &[]));
    let _h = Reconciler::spawn(w.deps.clone());
    within(LIMIT, "the orphan stopped", async || {
        phase(&w, "orphan1") == Some(SandboxPhase::Stopped)
    })
    .await;
    fault.hold(true);
    w.agents(&["worker"]).await;
    within(LIMIT, "the Delete's intent is held", async || {
        fault.attempts().iter().any(|r| {
            matches!(r.body(), EntryBody::RuntimeWriteRequested(i) if i.write == RuntimeWrite::Delete)
        })
    })
    .await;
    change(&w);
    fault.hold(false);
    within(LIMIT, "the orphan's Delete op ends", async || {
        w.store
            .open_ops()
            .await
            .unwrap()
            .iter()
            .all(|o| o.kind != fort_store::types::OpKind::DeleteSandbox)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!writes_to(&w, "orphan1").contains(&RuntimeMethod::Delete));
    assert_eq!(phase(&w, "orphan1"), Some(left));
}

// contract: RTM-014
// contract: ENF-011 (A6: an orphan replaced under its name while its Delete's intent is still
// being journalled is not deleted: the adapter deletes by name, so the call would hit the
// newcomer, here a foreign unlabelled sandbox)
#[tokio::test]
async fn rtm_014_orphan_replaced_during_its_delete_journal_is_not_deleted() {
    let replace = |w: &World| {
        let old = labelled(1, stray(1), 1, &[], &[]).sandbox;
        w.runtime.oob_delete(&old).unwrap();
        let mut newcomer = unlabelled();
        newcomer.sandbox.name = old.name;
        w.runtime.oob_add(newcomer);
    };
    delete_journal_raced(replace, SandboxPhase::Ready).await;
}

// contract: RTM-014
// contract: ENF-011 (the Delete's last check classifies what is there now: the same sandbox,
// relabelled while its intent is journalled (here it loses `managed-by`), is not deleted)
#[tokio::test]
async fn rtm_014_orphan_relabelled_during_its_delete_journal_is_not_deleted() {
    let relabel = |w: &World| {
        let mut now = labelled(1, stray(1), 1, &[], &[]);
        now.phase = SandboxPhase::Stopped;
        now.labels.remove("fort.io/managed-by");
        w.runtime.oob_add(now);
    };
    delete_journal_raced(relabel, SandboxPhase::Stopped).await;
}

// contract: RTM-014 (an orphan stopped while no bundle is active stays unacknowledged: a bundle
// applied long after it settled still deletes it, with no reconnect or listing change)
#[tokio::test]
async fn rtm_014_orphan_stopped_before_any_bundle_is_deleted_by_the_first_apply() {
    let (w, _ledger) = world();
    w.runtime.oob_add(labelled(1, stray(1), 1, &[], &[]));
    let _h = Reconciler::spawn(w.deps.clone());
    within(LIMIT, "the orphan stopped", async || {
        phase(&w, "orphan1") == Some(SandboxPhase::Stopped)
    })
    .await;
    // Long settled: every pass over it has run.
    tokio::time::sleep(Duration::from_secs(3)).await;
    w.agents(&["worker"]).await;
    within(LIMIT, "the orphan deleted", async || {
        phase(&w, "orphan1").is_none()
    })
    .await;
}

// contract: R102
// contract: RTM-014 (a live run's probe label in lowercase is the same run: compared as a typed
// `ApplyId`, never as text, so its sandbox is left alone; a run-less one is still removed)
#[tokio::test]
async fn probe_sandbox_with_a_lowercase_live_run_label_is_not_orphaned() {
    let (w, _ledger) = world();
    w.agents(&["worker"]).await;
    // Run ids with letters in them, so case matters to a text comparison.
    let lettered = |s: &str| ApplyId::from_ulid(ulid::Ulid::from_string(s).unwrap());
    let mut rows = probe_rows(1);
    rows.probe_id = lettered("01JB2K6Y8Q9V3W4X5Y6Z7A8B9C");
    let run = w.store.create_rows(&rows, at(0)).await.unwrap();
    let live = [("fort.io/probe", run.probe_id.to_string().to_lowercase())];
    let other = lettered("01JB2K6Y8Q9V3W4X5Y6Z7A8B9D").to_string();
    let gone = [("fort.io/probe", other.to_lowercase())];
    // Already stopped: no Stop is needed, so only the classification stands between it and a
    // Delete under the active bundle.
    let mut stopped = labelled(1, stray(1), 1, &live, &[]);
    stopped.phase = SandboxPhase::Stopped;
    w.runtime.oob_add(stopped);
    w.runtime.oob_add(labelled(2, stray(2), 1, &gone, &[]));
    let _h = Reconciler::spawn(w.deps.clone());
    within(LIMIT, "the run-less probe sandbox removed", async || {
        phase(&w, "orphan2").is_none()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(phase(&w, "orphan1"), Some(SandboxPhase::Stopped));
    assert!(writes_to(&w, "orphan1").is_empty(), "never touched");
}
