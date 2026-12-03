//! `WatchApprovals`: the watcher cap, refused snapshots, authorisation checked live at
//! delivery (API-004), scope growth caught up within a heartbeat, and lost updates that end
//! every stream so the next watch reads a fresh snapshot.

use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::ApprovalId;
use fort_core::identity::Permission;
use fort_core::notify::ApprovalEvent;
use fort_proto::v1 as pb;
use fort_proto::v1::ApprovalState::{Approved, Pending};
use fort_proto::v1::ErrorCode::{RateLimited, StoreBusy};
use fort_proto::v1::watch_approvals_response::Event;
use fort_store::StoreError;
use tonic::Code;

use super::calls::Feed;
use super::support::{World, assert_refused, settle};

type Watch = Feed<pb::WatchApprovalsResponse>;
type Rows = Vec<(String, pb::ApprovalState)>;

#[derive(Debug)]
enum Item {
    Row(Box<pb::Approval>, String),
    End(String),
    Beat,
}

async fn item(f: &mut Watch) -> Item {
    let msg = f.next().await.expect("the stream is open").unwrap();
    match msg.event.unwrap() {
        Event::Upsert(a) => Item::Row(Box::new(a), msg.resume_token),
        Event::SnapshotEnd(_) => Item::End(msg.resume_token),
        Event::Heartbeat(_) => Item::Beat,
    }
}

/// The snapshot's rows (`id`, state) and its resume token.
async fn snapshot(f: &mut Watch) -> (Rows, String) {
    let mut rows = Vec::new();
    loop {
        match item(f).await {
            Item::Row(a, _) => rows.push((a.id.clone(), a.state())),
            Item::End(token) => return (rows, token),
            Item::Beat => panic!("a heartbeat inside the snapshot"),
        }
    }
}

/// The stream's next row; any heartbeat before it fails the test.
async fn row(f: &mut Watch) -> (String, pb::ApprovalState, String) {
    match item(f).await {
        Item::Row(a, token) => (a.id.clone(), a.state(), token),
        other => panic!("expected a row, got {other:?}"),
    }
}

/// The stream ends with `STORE_BUSY` before its third heartbeat.
async fn ends_busy(f: &mut Watch) {
    for _ in 0..3 {
        match f.next().await {
            Some(Ok(_)) => {}
            Some(Err(st)) => return assert_refused(&st, Code::Unavailable, StoreBusy, ""),
            None => panic!("ended without an error"),
        }
    }
    panic!("the stream stayed open");
}

fn has(rows: &Rows, id: ApprovalId, s: pb::ApprovalState) -> bool {
    rows.contains(&(id.to_string(), s))
}

/// User 1's watch from `token`, past its snapshot: the stream, the snapshot's rows and token.
async fn watching(w: &World, token: &str) -> (Watch, Rows, String) {
    let mut f = w.watch(1, token).await.unwrap();
    let (rows, token) = snapshot(&mut f).await;
    (f, rows, token)
}

/// fortd shuts down: whether every task the service runs ends within 5 s.
async fn shut_down(w: &World) -> bool {
    w.shutdown.cancel();
    w.tasks.close();
    let waited = tokio::time::timeout(Duration::from_secs(5), w.tasks.wait()).await;
    waited.is_ok()
}

/// User 1 reads both projects; user 2 decides alpha's approvals.
async fn world() -> World {
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsRead, 0);
    w.grant(1, Permission::ApprovalsRead, 1);
    w.grant(2, Permission::ApprovalsDecide, 0);
    w
}

/// User 2 approves `a` through a step-up.
pub(super) async fn approve(w: &World, a: ApprovalId) {
    let c = w.begin_once(2, a).await;
    w.idp.approve(&c);
    w.ended(c.id).await;
}

#[tokio::test(start_paused = true)]
async fn watch_max_watchers() {
    let w = world().await;
    let mut open = Vec::new();
    for _ in 0..64 {
        open.push(watching(&w, "").await.0);
    }
    let st = w.watch(1, "").await.err().unwrap();
    assert_refused(&st, Code::ResourceExhausted, RateLimited, "max_watchers");
    drop(open.pop());
    // The stream notices its client is gone at its next message, a heartbeat.
    w.advance(Duration::from_secs(16)).await;
    watching(&w, "").await;
}

#[tokio::test(start_paused = true)]
async fn watch_snapshot_store_error_refuses() {
    let w = world().await;
    for _ in 0..3 {
        w.open(0).await;
    }
    // The snapshot's second row cannot be read.
    w.api_repo.script_gets([None, Some(StoreError::Busy)]);
    let st = w
        .watch(1, "")
        .await
        .err()
        .expect("refused, nothing partial");
    assert_refused(&st, Code::Unavailable, StoreBusy, "");
    assert_eq!(watching(&w, "").await.1.len(), 3);
}

// contract: API-004 (a binding revoked mid-stream hides the next row of its project; the
// other project's rows still arrive; with no binding left the stream stays open on heartbeats)
#[tokio::test(start_paused = true)]
async fn watch_revoked_binding_stops_delivery() {
    let w = world().await;
    let (mut f, rows, _) = watching(&w, "").await;
    assert!(rows.is_empty());
    w.revoke(1, 0);
    w.open(0).await;
    let q = w.open(1).await;
    let (id, ..) = row(&mut f).await;
    assert_eq!(id, q.to_string(), "alpha's row is not delivered");
    w.revoke(1, 1);
    w.open(1).await;
    for _ in 0..3 {
        let beat = matches!(item(&mut f).await, Item::Beat);
        assert!(beat, "no rows, heartbeats go on");
    }
}

// contract: API-004 (an unfiltered watch by a caller with no permitted project is not an
// error: an empty snapshot, then heartbeats)
#[tokio::test(start_paused = true)]
async fn watch_empty_scope_stays_open() {
    let w = World::new().await;
    w.open(0).await;
    w.open(1).await;
    let (mut f, rows, _) = watching(&w, "").await;
    assert!(rows.is_empty());
    for _ in 0..3 {
        assert!(matches!(item(&mut f).await, Item::Beat));
    }
}

#[tokio::test(start_paused = true)]
async fn watch_revoke_restore_between_heartbeats() {
    let w = world().await;
    let a = w.open(0).await;
    let (mut f, ..) = watching(&w, "").await;
    w.revoke(1, 0);
    approve(&w, a).await;
    let q = w.open(1).await;
    let (id, _, token) = row(&mut f).await;
    assert_eq!(id, q.to_string(), "the decision was hidden");
    w.grant(1, Permission::ApprovalsRead, 0);
    let (id, state, _) = row(&mut f).await;
    assert_eq!((id, state), (a.to_string(), Approved), "the next tick");
    assert!(matches!(item(&mut f).await, Item::Beat));
    // A token issued while the row was hidden reads a fresh snapshot.
    let (_, rows, _) = watching(&w, &token).await;
    assert!(has(&rows, a, Approved), "{rows:?}");
}

#[tokio::test(start_paused = true)]
async fn watch_scope_growth_refreshes() {
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsRead, 1);
    let p = w.open(0).await;
    let q = w.open(1).await;
    let (mut f, rows, before) = watching(&w, "").await;
    assert_eq!(rows, [(q.to_string(), Pending)]);
    w.grant(1, Permission::ApprovalsRead, 0);
    let (id, state, _) = row(&mut f).await;
    assert_eq!((id, state), (p.to_string(), Pending), "one heartbeat");
    assert!(matches!(item(&mut f).await, Item::Beat));
    let (_, rows, _) = watching(&w, &before).await;
    assert!(has(&rows, p, Pending), "a fresh snapshot: {rows:?}");
}

#[tokio::test(start_paused = true)]
async fn watch_lag_forces_fresh_snapshot() {
    let w = world().await;
    let a = w.open(0).await;
    let (mut f, _, token) = watching(&w, "").await;
    // The pump's subscription lags: the decision never reaches it, a `Resync` does.
    w.pass.store(false, Ordering::SeqCst);
    approve(&w, a).await;
    w.feed.send(ApprovalEvent::Resync).unwrap();
    ends_busy(&mut f).await;
    w.pass.store(true, Ordering::SeqCst);
    let (_, rows, _) = watching(&w, &token).await;
    assert!(has(&rows, a, Approved), "{rows:?}");
}

#[tokio::test(start_paused = true)]
async fn watch_lookup_failure_forces_fresh_snapshot() {
    let w = world().await;
    let a = w.open(0).await;
    let (mut f, _, token) = watching(&w, "").await;
    // Scripted once the step-up has begun (its begin reads the approval too), so the three
    // failures meet the watch's reads after the decision.
    let step = w.begin_once(2, a).await;
    w.api_repo
        .script_gets((0..3).map(|_| Some(StoreError::Busy)));
    w.idp.approve(&step);
    w.ended(step.id).await;
    ends_busy(&mut f).await;
    let (mut again, rows, _) = watching(&w, &token).await;
    assert!(has(&rows, a, Approved), "{rows:?}");
    // One failure, then the lookup works: the delta arrives and the stream stays open.
    w.api_repo.script_gets([Some(StoreError::Busy)]);
    let b = w.open(0).await;
    assert_eq!(row(&mut again).await.0, b.to_string());
    assert!(matches!(item(&mut again).await, Item::Beat));
}

// contract: API-004
#[tokio::test(start_paused = true)]
async fn watch_catch_up_rechecks_authz() {
    // A binding revoked while a catch-up reads hides that project's rows: they are checked at
    // delivery like any other row.
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsRead, 1);
    w.open(0).await;
    let (mut f, ..) = watching(&w, "").await;
    w.api_repo.get_gate.arm();
    w.grant(1, Permission::ApprovalsRead, 0);
    let next = tokio::spawn(async move {
        let got = item(&mut f).await;
        (got, f)
    });
    w.api_repo.get_gate.entered().await;
    w.revoke(1, 0);
    w.api_repo.get_gate.release(None);
    let (got, _f) = next.await.unwrap();
    match got {
        Item::Row(a, _) => panic!("{} delivered after its binding was revoked", a.id),
        Item::End(_) => panic!("a second snapshot end"),
        Item::Beat => {}
    }
}

#[tokio::test(start_paused = true)]
async fn watch_catch_up_token_not_resumable() {
    // A token handed out while a catch-up is still being delivered must not let a resume skip
    // the rest of it.
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsRead, 1);
    let (p1, p2) = (w.open(0).await, w.open(0).await);
    let (mut f, ..) = watching(&w, "").await;
    w.grant(1, Permission::ApprovalsRead, 0);
    let (_, _, token) = row(&mut f).await;
    drop(f);
    let (_, rows, _) = watching(&w, &token).await;
    for p in [p1, p2] {
        assert!(has(&rows, p, Pending), "{p} missing: {rows:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_stops_the_watch_pump() {
    // With no watcher and no poller, fortd's shutdown still ends every task the service runs.
    let w = World::new().await;
    assert!(shut_down(&w).await, "the service's tasks outlived shutdown");
}

#[tokio::test(start_paused = true)]
async fn shutdown_ends_a_stalled_watch() {
    // A watcher that stopped reading, with its queue full, does not hold up fortd's shutdown.
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsRead, 0);
    for _ in 0..20 {
        w.open(0).await;
    }
    let f = w.watch(1, "").await.unwrap();
    settle().await;
    assert!(shut_down(&w).await, "a stalled watch outlived shutdown");
    drop(f);
}

/// The lookups `counted` saw since `before`: (agent, principal).
fn since(w: &World, before: (u32, u32)) -> (u32, u32) {
    let now = w.counted.counts();
    (now.0 - before.0, now.1 - before.1)
}

// SPA-403 item 4: a snapshot and a catch-up each look an agent's and a principal's names up
// once per read, however many of their approvals the read shows; a later read looks up afresh.
#[tokio::test(start_paused = true)]
async fn watch_reads_look_names_up_once_per_read() {
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsRead, 0);
    for agent in [0, 1] {
        w.grant(2, Permission::ApprovalsDecide, agent);
        for _ in 0..3 {
            let a = w.open(agent).await;
            approve(&w, a).await;
        }
    }
    settle().await;
    let before = w.counted.counts();
    let (mut f, rows, _) = watching(&w, "").await;
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(since(&w, before), (1, 1), "the snapshot");
    let before = w.counted.counts();
    w.grant(1, Permission::ApprovalsRead, 1);
    for _ in 0..3 {
        assert_eq!(row(&mut f).await.1, Approved);
    }
    assert!(matches!(item(&mut f).await, Item::Beat));
    assert_eq!(since(&w, before), (1, 1), "the catch-up");
    drop(f);
    w.revoke(1, 1);
    *w.counted.rename.lock().unwrap() = Some("User 2, renamed".into());
    let before = w.counted.counts();
    let mut f = w.watch(1, "").await.unwrap();
    let Item::Row(a, _) = item(&mut f).await else {
        panic!("a snapshot row first")
    };
    assert_eq!(
        a.decided_by.unwrap().display,
        "User 2, renamed",
        "read afresh"
    );
    assert_eq!(
        snapshot(&mut f).await.0.len(),
        2,
        "the rest of the snapshot"
    );
    assert_eq!(since(&w, before), (1, 1), "a later read looks up again");
}
