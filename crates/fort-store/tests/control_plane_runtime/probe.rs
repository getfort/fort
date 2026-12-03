//! M08f2: `ProbeRepo` on disk, the store side of TRU-003 (design/16 §3.2, R79): probe rows
//! carry the probe id and no apply, the active bundle is kept, a crash leaves rows the next
//! process finds, and `create_rows` is one transaction with its outbox rows (LED-017).

use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{Actor, StreamRef};
use fort_store::repos::{LedgerOutboxRepo, ProbeRepo};
use fort_store::types::ProbeIds;

use super::harness::Harness;
use super::{T0, arm, at, bundle, install_crash, probe_rows};

/// The rows `create_rows` writes, and the applies and active bundle it must not touch.
async fn probe_on_disk(h: &Harness) -> Vec<i64> {
    let mut out = vec![];
    for sql in [
        "SELECT count(*) FROM projects",
        "SELECT count(*) FROM tool_servers",
        "SELECT count(*) FROM agents",
        "SELECT count(*) FROM labels",
        "SELECT count(*) FROM ledger_outbox",
        "SELECT count(*) FROM applies",
        "SELECT count(*) FROM active_bundle WHERE bundle_hash = X'0101010101010101010101010101010101010101010101010101010101010101'",
    ] {
        out.push(h.count(sql).await);
    }
    out
}

// contract: TRU-003 (store side: probe rows carry the probe id, no apply, active bundle kept,
// found again after a crash)
#[tokio::test]
async fn probe_repo_rows() {
    let h = Harness::new().await;
    h.worker().await;
    h.store.put_bundle(&bundle(200)).await.unwrap();
    h.store.put_bundle(&bundle(200)).await.unwrap();
    assert_eq!(h.count("SELECT count(*) FROM bundles").await, 2);
    let rows = probe_rows(50);
    let ids = h.store.create_rows(&rows, at(T0 + 1)).await.unwrap();
    // Projects, tool server, agents, labels, outbox, applies, active bundle 1.
    assert_eq!(probe_on_disk(&h).await, [2, 1, 2, 2, 3, 1, 1]);
    let probe = ids.agents.values().next().unwrap().clone();
    let null_apply = format!(
        "SELECT count(*) FROM agents WHERE id = '{}' AND policy_apply_id IS NULL \
         AND bundle_hash = X'{}'",
        probe.id,
        "c8".repeat(32)
    );
    assert_eq!(h.count(&null_apply).await, 1);
    let probe_apply = format!("SELECT count(*) FROM applies WHERE id = '{}'", ids.probe_id);
    assert_eq!(h.count(&probe_apply).await, 0);
    let items = h.store.pending(10).await.unwrap();
    let stream = StreamRef::Agent(probe.id).id();
    let item = items
        .iter()
        .find(|i| i.draft.stream_id() == &stream)
        .unwrap();
    assert_eq!(item.draft.actor(), &Actor::System {});
    let EntryBody::AgentDesired(d) = item.draft.body() else {
        panic!("{item:?}");
    };
    assert_eq!(
        (d.apply_id, d.bundle_hash),
        (ids.probe_id, bundle(200).hash)
    );

    // A crash after the run: a new process finds the rows.
    let h = h.reopen().await;
    assert_eq!(
        h.store.leftovers().await.unwrap(),
        std::slice::from_ref(&ids)
    );
    h.store.remove_rows(&ids, at(T0 + 2)).await.unwrap();
    let h = h.reopen().await;
    assert_eq!(h.store.leftovers().await.unwrap(), Vec::<ProbeIds>::new());
    let project = "SELECT count(*) FROM projects WHERE name = 'fort-probe' AND deleted_at IS NULL";
    assert_eq!(h.count(project).await, 1);
}

// contract: LED-017 (the probe rows and their `agent_desired` outbox row commit together)
#[tokio::test]
async fn probe_repo_create_rows_atomic() {
    let h = Harness::new().await;
    h.store.put_bundle(&bundle(200)).await.unwrap();
    install_crash(
        &h,
        &[
            "projects",
            "tool_servers",
            "agents",
            "labels",
            "ledger_outbox",
        ],
    )
    .await;
    let before = probe_on_disk(&h).await;
    assert_eq!(before, [0, 0, 0, 0, 0, 0, 0]);
    let rows = probe_rows(50);
    // project, tool server, its label, agent, its label, agent_desired
    let writes = 6;
    for n in 1..=writes {
        arm(&h, n).await;
        let got = h.store.create_rows(&rows, at(T0)).await;
        arm(&h, 0).await;
        assert!(got.is_err(), "crash at write {n}: got {got:?}");
        assert_eq!(
            probe_on_disk(&h).await,
            before,
            "write {n} left partial rows"
        );
        assert_eq!(h.store.leftovers().await.unwrap(), Vec::<ProbeIds>::new());
    }
    arm(&h, writes + 1).await;
    let ids = h.store.create_rows(&rows, at(T0)).await.unwrap();
    assert_eq!(
        h.count("SELECT n FROM crash_at").await,
        1,
        "a different number of writes"
    );
    arm(&h, 0).await;
    assert_eq!(h.store.leftovers().await.unwrap(), [ids]);
}
