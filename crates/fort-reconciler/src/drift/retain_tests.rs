//! A detection is retained until durable and written once per episode.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fort_core::SandboxId;
use fort_core::ledger::payload::{DriftKind, EntryBody};
use fort_store::types::AgentStatus;

use super::*;
use crate::support::exec::ExecWorld;
use crate::support::{desired, hashes, record};

fn count(x: &ExecWorld) -> usize {
    x.ledger
        .records()
        .iter()
        .filter(|r| matches!(r.body(), EntryBody::DriftDetected(_)))
        .count()
}

fn detection(kind: DriftKind, expected: &str, observed: &str) -> Detection {
    Detection {
        kind,
        expected: expected.to_owned(),
        observed: observed.to_owned(),
    }
}

fn found() -> Vec<Detection> {
    vec![
        detection(DriftKind::PolicyChanged, "1:a", "2:b"),
        detection(DriftKind::ImageChanged, "img:1", "img:2"),
    ]
}

#[tokio::test]
async fn rtm_010_detection_retained_until_durable() {
    // contract: RTM-010
    let x = ExecWorld::new();
    let d = desired(record(AgentStatus::Running, 1, hashes(1, 1)));
    let sbx = SandboxId::new("sbx-1").unwrap();
    let drifts = Drifts::default();
    // The ledger refuses the drainer's appends for longer than a pass waits: both records are
    // kept in the outbox (nothing is owed in memory), and the pass fails until they have landed.
    x.ledger.fail_next_append(100);
    assert!(
        drifts
            .record(&x.w.deps, &d, &sbx, (&found(), true))
            .await
            .is_err()
    );
    assert_eq!(count(&x), 0);
    assert!(
        !drifts.owes(d.record.agent.id),
        "kept in the outbox, not here"
    );
    // The drainer lands them, the very same records; the passes meanwhile write nothing more.
    while drifts
        .record(&x.w.deps, &d, &sbx, (&found(), true))
        .await
        .is_err()
    {}
    assert_eq!(count(&x), 2);
    // An episode is recorded once: the same drift again writes nothing.
    drifts
        .record(&x.w.deps, &d, &sbx, (&found(), true))
        .await
        .unwrap();
    assert_eq!(count(&x), 2);
    // Once the kind is no longer detected the episode ends: a new one is a new record.
    drifts
        .record(&x.w.deps, &d, &sbx, (&[], true))
        .await
        .unwrap();
    drifts
        .record(&x.w.deps, &d, &sbx, (&found(), true))
        .await
        .unwrap();
    assert_eq!(count(&x), 4);
}

#[tokio::test]
async fn rtm_010_a_replacement_sandbox_gets_its_own_detection() {
    // contract: RTM-010
    let x = ExecWorld::new();
    let d = desired(record(AgentStatus::Running, 1, hashes(1, 1)));
    let drifts = Drifts::default();
    let old = SandboxId::new("sbx-1").unwrap();
    drifts
        .record(&x.w.deps, &d, &old, (&found(), true))
        .await
        .unwrap();
    assert_eq!(count(&x), 2);
    // The replacement shows the very same drift on its first pass, with no clean pass between:
    // a new episode, recorded for it, so its remedy has a detection of its own.
    let new = SandboxId::new("sbx-2").unwrap();
    drifts
        .record(&x.w.deps, &d, &new, (&found(), true))
        .await
        .unwrap();
    assert_eq!(count(&x), 4);
    let on_new = x
        .ledger
        .records()
        .iter()
        .filter(|r| matches!(r.body(), EntryBody::DriftDetected(f) if f.sandbox_id == new))
        .count();
    assert_eq!(on_new, 2);
}

/// The world's store outbox with no drainer, whose reads can be made to fail or to hang.
struct CheckedOutbox {
    store: std::sync::Arc<fort_testkit::FakeStore>,
    mode: std::sync::Mutex<&'static str>,
}

#[async_trait::async_trait]
impl fort_store::repos::LedgerOutboxRepo for CheckedOutbox {
    async fn enqueue(
        &self,
        d: fort_core::ledger::LedgerDraft,
    ) -> Result<(), fort_store::StoreError> {
        self.store.enqueue(d).await?;
        if *self.mode.lock().unwrap() == "commit-then-hang" {
            std::future::pending::<()>().await;
        }
        Ok(())
    }
    async fn pending(
        &self,
        n: u32,
    ) -> Result<Vec<fort_store::types::OutboxItem>, fort_store::StoreError> {
        let mode = *self.mode.lock().unwrap();
        match mode {
            "fail" => Err(fort_store::StoreError::Busy),
            "hang" => std::future::pending().await,
            _ => self.store.pending(n).await,
        }
    }
    async fn delete(
        &self,
        ids: &[fort_store::types::OutboxId],
    ) -> Result<(), fort_store::StoreError> {
        self.store.delete(ids).await
    }
    async fn backlog(&self) -> Result<fort_store::types::OutboxBacklog, fort_store::StoreError> {
        self.store.backlog().await
    }
}

#[tokio::test]
async fn rtm_010_a_failed_or_cancelled_outbox_check_never_leaves_the_agent_clear() {
    // contract: RTM-010
    // contract: ENF-011
    for mode in ["fail", "full", "hang"] {
        let mut x = ExecWorld::new();
        let outbox = std::sync::Arc::new(CheckedOutbox {
            store: x.w.store.clone(),
            mode: std::sync::Mutex::new("ok"),
        });
        x.w.deps.outbox = outbox.clone();
        let d = desired(record(AgentStatus::Running, 1, hashes(1, 1)));
        let sbx = SandboxId::new("sbx-1").unwrap();
        let drifts = Drifts::default();
        // A clean pass: the agent is seen clear.
        drifts
            .record(&x.w.deps, &d, &sbx, (&[], true))
            .await
            .unwrap();
        if mode == "full" {
            let other = desired(record(AgentStatus::Running, 1, hashes(2, 2)));
            for _ in 0..256 {
                let rec = x.w.store.clone();
                let filler = filler(&other);
                fort_store::repos::LedgerOutboxRepo::enqueue(&*rec, filler)
                    .await
                    .unwrap();
            }
        }
        *outbox.mode.lock().unwrap() = if mode == "full" { "ok" } else { mode };
        // A detection is kept, and the check after it fails, finds a full page or is cancelled.
        let seen = found();
        let pass = drifts.record(&x.w.deps, &d, &sbx, (&seen, true));
        let done = tokio::time::timeout(std::time::Duration::from_millis(200), pass).await;
        assert!(
            !matches!(done, Ok(Ok(()))),
            "{mode}: the pass does not succeed"
        );
        // The outbox reads again and still holds the detection: the next pass must wait.
        *outbox.mode.lock().unwrap() = "ok";
        assert!(
            drifts
                .record(&x.w.deps, &d, &sbx, (&found(), true))
                .await
                .is_err(),
            "{mode}: nothing remediates before the detection is on the ledger"
        );
        assert_eq!(count(&x), 0, "{mode}");
    }
}

/// A row of another agent's stream, to fill an outbox page.
fn filler(d: &crate::model::DesiredAgent) -> fort_core::ledger::LedgerDraft {
    let body = EntryBody::DriftDetected(fort_core::ledger::payload::DriftDetected {
        generation: fort_core::Generation::FIRST,
        bundle_hash: d.record.bundle_hash,
        intent_hash: fort_core::ledger::Hash32::from_bytes([3; 32]),
        sandbox_id: SandboxId::new("sbx-other").unwrap(),
        drift: DriftKind::ImageChanged,
        expected: "a".into(),
        observed: "b".into(),
    });
    let stream = fort_core::ledger::StreamRef::Agent(fort_core::AgentId::from_ulid(
        ulid::Ulid::from_parts(9, 9),
    ));
    fort_core::ledger::LedgerDraft::new(
        stream.id(),
        crate::support::at(0),
        fort_core::ledger::Actor::System {},
        None,
        body,
    )
    .unwrap()
}

#[tokio::test]
async fn rtm_010_an_enqueue_cut_off_after_its_commit_is_kept_once() {
    // contract: RTM-010
    // contract: LED-017
    let mut x = ExecWorld::new();
    let outbox = std::sync::Arc::new(CheckedOutbox {
        store: x.w.store.clone(),
        mode: std::sync::Mutex::new("commit-then-hang"),
    });
    x.w.deps.outbox = outbox.clone();
    let d = desired(record(AgentStatus::Running, 1, hashes(1, 1)));
    let sbx = SandboxId::new("sbx-1").unwrap();
    let drifts = Drifts::default();
    // The first enqueue commits, then the pass is cancelled before it answers.
    let seen = vec![detection(DriftKind::PolicyChanged, "1:a", "2:b")];
    let pass = drifts.record(&x.w.deps, &d, &sbx, (&seen, true));
    let cut = tokio::time::timeout(std::time::Duration::from_millis(200), pass).await;
    assert!(cut.is_err(), "cancelled");
    // The retry restores the committed row and keeps nothing a second time.
    *outbox.mode.lock().unwrap() = "ok";
    assert!(
        drifts
            .record(&x.w.deps, &d, &sbx, (&seen, true))
            .await
            .is_err(),
        "waits for the drainer"
    );
    let rows = fort_store::repos::LedgerOutboxRepo::pending(&*x.w.store, 500)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "one row, one delivery");
}

/// fortd's arrangement: the reconciler writes the raw `state.db` outbox, and the ledger writer
/// drains it on its own 250 ms poll (the default harness drains on every read instead).
fn drained_on_a_poll(x: &mut ExecWorld) {
    use fort_store::repos::LedgerOutboxRepo as _;
    x.w.deps.outbox = x.w.store.clone();
    let writer = fort_testkit::repos::DrainingOutbox {
        store: x.w.store.clone(),
        ledger: std::sync::Arc::new(x.ledger.clone()),
    };
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            let _ = writer.pending(0).await;
        }
    });
}

#[tokio::test]
async fn rtm_010_a_kept_detection_not_yet_landed_is_a_wait_not_a_failure() {
    // contract: RTM-010
    let mut x = ExecWorld::new();
    drained_on_a_poll(&mut x);
    let d = desired(record(AgentStatus::Running, 1, hashes(1, 1)));
    let sbx = SandboxId::new("sbx-1").unwrap();
    let drifts = Drifts::default();
    // The records are kept, then landed by the writer's next poll: one pass, no error.
    drifts
        .record(&x.w.deps, &d, &sbx, (&found(), true))
        .await
        .unwrap();
    assert_eq!(count(&x), 2);
}

#[tokio::test]
async fn rtm_010_a_kept_policy_update_not_yet_landed_is_a_wait_not_a_failure() {
    // contract: RTM-010
    use fort_store::repos::RuntimeOpRepo as _;
    use fort_store::types::{NewRuntimeOp, OpKind};
    let mut x = ExecWorld::new();
    drained_on_a_poll(&mut x);
    let d = desired(record(AgentStatus::Running, 1, hashes(1, 1)));
    let agent = d.record.agent.id;
    let sbx = SandboxId::new("sbx-1").unwrap();
    let op = fort_core::runtime::OpId::from_random([4; 16]);
    x.w.store
        .issue(NewRuntimeOp {
            id: op,
            kind: OpKind::UpdatePolicy,
            agent_id: None,
            project_id: None,
            generation: d.record.generation,
            target: "a1".to_owned(),
            payload_digest: [0; 32],
            now: crate::support::at(0),
        })
        .await
        .unwrap();
    let common = crate::exec::ledger_events::Common::of(&d.record);
    let body = crate::exec::ledger_events::policy_updated(common, op, sbx.clone(), 2, "h").unwrap();
    super::super::keep_updated(&x.w.deps, (agent, &sbx, op), body)
        .await
        .unwrap();
    // Kept, not yet landed: the correction waits for the writer instead of failing the pass.
    super::super::correct::correct_update(&x.w.deps, common, agent, &sbx, op)
        .await
        .unwrap();
}
