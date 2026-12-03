use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::task::JoinHandle;

use super::*;

/// `ocsf_seen` in memory, with a failure switch and a call count.
#[derive(Default)]
struct FakeSeen {
    seen: Mutex<HashSet<String>>,
    fail: AtomicBool,
    calls: AtomicUsize,
}

#[async_trait]
impl SeenLookup for Arc<FakeSeen> {
    async fn seen(&self, uids: &[String]) -> Result<Vec<String>, ()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return Err(());
        }
        let seen = self.seen.lock().unwrap();
        Ok(uids.iter().filter(|u| seen.contains(*u)).cloned().collect())
    }
}

const WAIT: Duration = Duration::from_mins(1);

fn rig(cap: usize) -> (Arc<Dedupe>, Arc<FakeSeen>) {
    let fake = Arc::new(FakeSeen::default());
    (Dedupe::new(Box::new(Arc::clone(&fake)), cap), fake)
}

fn v(uids: &[&str]) -> Vec<String> {
    uids.iter().map(|u| (*u).to_owned()).collect()
}

fn later() -> Instant {
    Instant::now() + WAIT
}

async fn claim(d: &Arc<Dedupe>, uids: &[&str]) -> Claimed {
    d.claim(v(uids), later()).await.unwrap()
}

fn spawn_claim(d: &Arc<Dedupe>, uids: &[&str]) -> JoinHandle<Result<Claimed, IngestError>> {
    let (d, uids) = (Arc::clone(d), v(uids));
    tokio::spawn(async move { d.claim(uids, later()).await })
}

async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

/// Completes a queued job: what the collector does with the writer's answer.
fn finish(d: &Dedupe, guard: ClaimGuard, outcome: Outcome) {
    let (cell, uids) = guard.hand_over();
    d.complete(&cell, &uids, outcome);
}

#[tokio::test(start_paused = true)]
async fn ingest_dedupe_single_winner() {
    // contract: LED-004 — concurrent copies of one uid: exactly one request claims it, the
    // others wait and then see it committed.
    let (d, _) = rig(100);
    let tasks: Vec<_> = (0..10).map(|_| spawn_claim(&d, &["u"])).collect();
    settle().await;
    let holder = d.holder("u").unwrap();
    d.complete(&holder, &v(&["u"]), Outcome::Committed(1));
    let mut fresh = 0;
    let mut dups = 0;
    for t in tasks {
        let c = t.await.unwrap().unwrap();
        fresh += c.fresh.len();
        dups += c.dups.len();
    }
    assert_eq!((fresh, dups), (1, 9));
}

#[tokio::test(start_paused = true)]
async fn ingest_dedupe_failed_job_hands_claim() {
    // contract: LED-004 — when the holder's job fails, a waiting retry claims the uid.
    let (d, _) = rig(100);
    let a = claim(&d, &["u"]).await;
    let mut rx = a.guard.subscribe();
    let b = spawn_claim(&d, &["u"]);
    settle().await;
    assert!(!b.is_finished());
    finish(&d, a.guard, Outcome::Failed);
    let b = b.await.unwrap().unwrap();
    assert!(b.fresh.contains("u"));
    assert!(b.dups.is_empty());
    assert!(Arc::ptr_eq(&d.holder("u").unwrap(), &b.guard.cell));
    assert_eq!(*rx.borrow_and_update(), Outcome::Failed);
    assert!(!d.cached("u"));
}

#[tokio::test(start_paused = true)]
async fn ingest_dedupe_committed_job_is_duplicate() {
    // contract: LED-004 — a retry of a committed uid is a duplicate, acknowledged only after the
    // first copy committed.
    let (d, _) = rig(100);
    let a = claim(&d, &["u", "w"]).await;
    let b = spawn_claim(&d, &["u"]);
    settle().await;
    assert!(!b.is_finished());
    finish(&d, a.guard, Outcome::Committed(2));
    let b = b.await.unwrap().unwrap();
    assert!(b.fresh.is_empty());
    assert!(b.dups.contains("u"));
    assert!(d.cached("u") && d.cached("w"));
    assert!(d.holder("u").is_none());
}

#[tokio::test(start_paused = true)]
async fn ingest_dedupe_dropped_guard_releases() {
    // contract: LED-004 — a request that gives up before queueing frees every uid it held.
    let (d, _) = rig(100);
    let a = claim(&d, &["u1", "u2"]).await;
    let mut rx = a.guard.subscribe();
    let b = spawn_claim(&d, &["u1"]);
    settle().await;
    assert!(!b.is_finished());
    drop(a);
    let b = b.await.unwrap().unwrap();
    assert!(b.fresh.contains("u1"));
    assert!(d.holder("u2").is_none());
    let c = claim(&d, &["u2"]).await;
    assert!(c.fresh.contains("u2"));
    // The cell is not completed: nobody waits on it.
    assert_eq!(*rx.borrow_and_update(), Outcome::Pending);
    assert!(!d.cached("u1") && !d.cached("u2"));
}

#[tokio::test(start_paused = true)]
async fn ingest_dedupe_release_keeps_job_pending() {
    // contract: LED-004 — releasing one uid frees that claim only; only the job's commit
    // completes the job.
    let (d, _) = rig(100);
    let mut a = claim(&d, &["u1", "u2"]).await;
    let mut rx = a.guard.subscribe();
    let b = spawn_claim(&d, &["u1"]);
    settle().await;
    assert!(!b.is_finished());
    // 2. A releases u1: B claims it, and A's cell has not changed.
    a.guard.release("u1");
    let b = b.await.unwrap().unwrap();
    assert!(b.fresh.contains("u1"));
    assert!(!rx.has_changed().unwrap());
    assert_eq!(*rx.borrow(), Outcome::Pending);
    assert_eq!(a.guard.uids(), ["u2".to_owned()]);
    // 3. A's job commits: A sees it, u2 is cached, and u1 stays B's.
    finish(&d, a.guard, Outcome::Committed(1));
    assert_eq!(*rx.borrow_and_update(), Outcome::Committed(1));
    assert!(d.cached("u2"));
    assert!(!d.cached("u1"));
    assert!(Arc::ptr_eq(&d.holder("u1").unwrap(), &b.guard.cell));
}

#[tokio::test(start_paused = true)]
async fn ingest_dedupe_complete_once() {
    // contract: LED-004 — a job's outcome is published once; a second `complete` changes
    // nothing, not even a uid another request now holds.
    let (d, _) = rig(100);
    let a = claim(&d, &["u"]).await;
    let mut rx = a.guard.subscribe();
    let (cell, uids) = a.guard.hand_over();
    d.complete(&cell, &uids, Outcome::Failed);
    let b = claim(&d, &["u"]).await;
    assert!(b.fresh.contains("u"));
    d.complete(&cell, &uids, Outcome::Committed(1));
    assert_eq!(*rx.borrow_and_update(), Outcome::Failed);
    assert!(!rx.has_changed().unwrap());
    assert!(!d.cached("u"));
    assert!(Arc::ptr_eq(&d.holder("u").unwrap(), &b.guard.cell));
}

#[tokio::test(start_paused = true)]
async fn ingest_dedupe_evicted_uid_found_in_store() {
    // contract: LED-004 — a uid evicted from the cache is still found by the store look-up.
    let (d, fake) = rig(1);
    for uid in ["u1", "u2"] {
        let c = claim(&d, &[uid]).await;
        assert!(c.fresh.contains(uid));
        fake.seen.lock().unwrap().insert(uid.to_owned());
        finish(&d, c.guard, Outcome::Committed(1));
    }
    assert!(!d.cached("u1"));
    let calls = fake.calls.load(Ordering::SeqCst);
    let again = claim(&d, &["u1"]).await;
    assert!(again.fresh.is_empty());
    assert!(again.dups.contains("u1"));
    assert_eq!(fake.calls.load(Ordering::SeqCst), calls + 1);
    assert!(d.cached("u1"));
}

#[tokio::test(start_paused = true)]
async fn ingest_dedupe_lookup_error_claims_nothing() {
    // contract: ENF-011 — a store error fails the claim closed, with nothing claimed.
    let (d, fake) = rig(100);
    fake.fail.store(true, Ordering::SeqCst);
    let err = d.claim(v(&["u"]), later()).await.err();
    assert_eq!(err, Some(IngestError::Unavailable));
    assert!(d.holder("u").is_none());
    fake.fail.store(false, Ordering::SeqCst);
    let c = claim(&d, &["u"]).await;
    assert!(c.fresh.contains("u"));
}

#[tokio::test(start_paused = true)]
async fn ingest_dedupe_deadline_while_waiting() {
    // contract: LED-011 — a retry that waits past its deadline times out, claiming nothing.
    let (d, _) = rig(100);
    let a = claim(&d, &["u"]).await;
    let deadline = Instant::now() + Duration::from_millis(50);
    let err = d.claim(v(&["u", "x"]), deadline).await.err();
    assert_eq!(err, Some(IngestError::Timeout));
    assert!(Arc::ptr_eq(&d.holder("u").unwrap(), &a.guard.cell));
    assert!(d.holder("x").is_none());
}

#[tokio::test(start_paused = true)]
async fn ingest_dedupe_cache_bounded() {
    // contract: LED-004 — the cache keeps at most `cap` uids, evicting the oldest.
    let (d, _) = rig(3);
    let c = claim(&d, &["a", "b", "c", "d", "e"]).await;
    finish(&d, c.guard, Outcome::Committed(5));
    assert_eq!(d.cache_len(), 3);
    assert!(!d.cached("a") && !d.cached("b"));
    assert!(d.cached("c") && d.cached("d") && d.cached("e"));
    let (off, _) = rig(0);
    let c = claim(&off, &["a"]).await;
    finish(&off, c.guard, Outcome::Committed(1));
    assert_eq!(off.cache_len(), 0);
}
