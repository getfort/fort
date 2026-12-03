//! SPA-415: at start-up the card worker posts the cards pending approvals lack, within the
//! queue's free room, never twice, and without holding up live jobs.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_core::Clock as _;
use fort_core::approval::{Approval, ApprovalId, SlackRef};
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use fort_core::time::TimestampMs;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

use super::super::super::notifier::Job;
use super::super::startup;
use super::{World, add, settle, start, unstarted};

fn posts(w: &World) -> Vec<String> {
    let calls = w.slack.calls();
    calls
        .iter()
        .filter(|c| c.method == "post")
        .map(|c| c.channel.clone())
        .collect()
}

fn keys(w: &World) -> Vec<ApprovalId> {
    w.ctx.notifier().outbox.queued_keys()
}

fn seeded(cap: usize) -> World {
    let w = unstarted(cap);
    *w.store.startup.lock().unwrap() = true;
    w
}

#[tokio::test(start_paused = true)]
async fn startup_skips_probe_expired_and_referenced() {
    let w = seeded(16);
    let missing = add(&w, 1, "pa", false);
    let carded = add(&w, 2, "pa", false);
    w.store
        .approvals
        .lock()
        .unwrap()
        .get_mut(&carded.id)
        .unwrap()
        .slack = Some(SlackRef {
        channel_id: "CA".into(),
        message_ts: "1.0".into(),
        card_nonce: [b'n'; 16],
    });
    add(&w, 3, "fort-probe", false);
    let expired = add(&w, 4, "pa", false);
    w.store
        .approvals
        .lock()
        .unwrap()
        .get_mut(&expired.id)
        .unwrap()
        .expires_at = TimestampMs::from_millis(w.clock.now().as_millis() - 1);
    add(&w, 5, "pa", true);
    start(&w);
    settle().await;
    assert_eq!(
        posts(&w),
        ["CA"],
        "only the pending, unexpired, non-probe approval"
    );
    let stored = w.store.approvals.lock().unwrap()[&missing.id].slack.clone();
    assert!(stored.is_some(), "its reference is stored");
}

#[tokio::test(start_paused = true)]
async fn startup_cards_keep_within_room() {
    // The outbox already full of live jobs: the start-up queues nothing and drops nothing.
    let w = seeded(2);
    let (l1, l2) = (add(&w, 1, "pa", false), add(&w, 2, "pa", false));
    add(&w, 3, "pa", false);
    let outbox = &w.ctx.notifier().outbox;
    outbox.push(Job::Post(l1.clone()));
    outbox.push(Job::Post(l2.clone()));
    startup(w.ctx.clone()).await;
    assert_eq!(keys(&w), [l1.id, l2.id], "live jobs kept, in order");
    // One free slot: only the oldest missing card is queued.
    let w = seeded(2);
    let live = add(&w, 1, "pa", false);
    w.clock.advance(Duration::from_secs(1));
    let first = add(&w, 2, "pa", false);
    w.clock.advance(Duration::from_secs(1));
    add(&w, 3, "pa", false);
    w.store.approvals.lock().unwrap().remove(&live.id);
    w.ctx.notifier().outbox.push(Job::Post(live.clone()));
    startup(w.ctx.clone()).await;
    assert_eq!(
        keys(&w),
        [live.id, first.id],
        "the oldest missing card only"
    );
}

#[tokio::test(start_paused = true)]
async fn startup_scan_does_not_block_live_jobs() {
    let w = unstarted(16);
    let gate = Arc::new(tokio::sync::Notify::new());
    *w.store.gate.lock().unwrap() = Some(gate.clone());
    start(&w);
    let a = add(&w, 1, "pa", false);
    w.notifier.notify(ApprovalEvent::Opened(a));
    settle().await;
    assert_eq!(
        posts(&w),
        ["CA"],
        "posted while the start-up read still waits"
    );
    gate.notify_one();
    settle().await;
    assert_eq!(posts(&w).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn startup_duplicate_stopped_by_memo_when_ref_not_stored() {
    let w = seeded(16);
    *w.store.refuse_refs.lock().unwrap() = true;
    let a = add(&w, 1, "pa", false);
    w.notifier.notify(ApprovalEvent::Opened(a.clone()));
    start(&w);
    tokio::time::sleep(Duration::from_secs(30)).await;
    let calls = w.slack.calls();
    let posted = calls.iter().filter(|c| c.method == "post").count();
    assert_eq!(posted, 1, "one card, though no reference was stored");
    let fallback = calls
        .iter()
        .filter(|c| c.method == "update")
        .any(|c| c.body.to_string().contains("fort approval approve"));
    assert!(fallback, "the card says to decide it with the CLI");
    assert!(w.store.approvals.lock().unwrap()[&a.id].slack.is_none());
}

#[tokio::test(start_paused = true)]
async fn startup_scan_retries_then_posts() {
    let w = seeded(16);
    *w.store.pending_fails.lock().unwrap() = 2;
    add(&w, 1, "pa", false);
    start(&w);
    settle().await;
    assert!(posts(&w).is_empty(), "still retrying");
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(posts(&w), ["CA"]);
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn startup_scan_fails_then_warns() {
    let out = Captured::default();
    let writer = out.clone();
    let _log = tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_writer(move || writer.clone()))
        .set_default();
    let w = seeded(16);
    *w.store.pending_fails.lock().unwrap() = u32::MAX;
    add(&w, 1, "pa", false);
    start(&w);
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(posts(&w).is_empty(), "no start-up card");
    let live: Arc<Approval> = add(&w, 2, "pb", false);
    w.notifier.notify(ApprovalEvent::Opened(live));
    settle().await;
    assert_eq!(posts(&w), ["CB"], "live cards still post");
    let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
    assert_eq!(
        text.matches("pending approvals not read").count(),
        1,
        "{text}"
    );
}
