#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_core::approval::ApprovalId;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{Channels, Fail, Keyed, Outbox, SendError, code, deliver, retry};

struct Job(ApprovalId);

impl Keyed for Job {
    fn key(&self) -> ApprovalId {
        self.0
    }
    fn kind(&self) -> &'static str {
        "post"
    }
}

fn id() -> ApprovalId {
    ApprovalId::from_ulid(ulid::Ulid::generate())
}

/// Log lines written while the guard lives (this thread only).
#[derive(Clone, Default)]
pub(crate) struct Captured(pub(crate) Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    pub(crate) fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        let out = Self::default();
        let w = out.clone();
        let sub = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || w.clone())
            .finish();
        (out, tracing::subscriber::set_default(sub))
    }
    pub(crate) fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

/// Answers each call from `script` in turn (then `Ok`), recording when each call came.
#[derive(Default)]
struct Script {
    answers: Mutex<Vec<Result<(), SendError>>>,
    calls: Mutex<Vec<Instant>>,
}

impl Script {
    fn new(answers: Vec<Result<(), SendError>>) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.into_iter().rev().collect()),
            calls: Mutex::default(),
        })
    }
    fn call(&self) -> Result<(), SendError> {
        self.calls.lock().unwrap().push(Instant::now());
        self.answers.lock().unwrap().pop().unwrap_or(Ok(()))
    }
    fn gaps(&self, start: Instant) -> Vec<u64> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.duration_since(start).as_secs())
            .collect()
    }
}

async fn send(
    s: &Arc<Script>,
    ch: &Channels,
    deadline: Duration,
    stop: &CancellationToken,
) -> Result<(), Fail> {
    let s = s.clone();
    deliver(ch, "C1", Instant::now() + deadline, stop, move || {
        let s = s.clone();
        async move { s.call() }
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn rate_bucket_per_channel() {
    let ch = Channels::new(1);
    let stop = CancellationToken::new();
    let s = Script::new(vec![]);
    let start = Instant::now();
    for _ in 0..4 {
        send(&s, &ch, Duration::from_mins(1), &stop).await.unwrap();
    }
    assert_eq!(
        s.gaps(start),
        vec![0, 0, 0, 1],
        "burst of 3, then 1 a second"
    );
    // Another channel has its own bucket.
    let other = Instant::now();
    let t = deliver(&ch, "C2", other + Duration::from_mins(1), &stop, || async {
        Ok::<_, SendError>(Instant::now())
    })
    .await
    .unwrap();
    assert_eq!(t, other);
}

#[test]
fn rate_queue_drops_oldest_when_full() {
    let (log, _g) = Captured::start();
    let q = Outbox::new(10);
    let ids: Vec<_> = (0..11).map(|_| id()).collect();
    for i in &ids {
        q.push(Job(*i));
    }
    assert_eq!(q.len(), 10);
    let kept = q.queued_keys();
    assert!(!kept.contains(&ids[0]), "the oldest is dropped");
    assert_eq!(kept.last(), Some(&ids[10]), "the newest is kept");
    let text = log.text();
    assert_eq!(text.matches("Slack queue full").count(), 1);
    assert!(text.contains(&ids[0].to_string()));
    // Every slot running: the new job is the one dropped.
    let q = Outbox::new(2);
    q.push(Job(id()));
    q.push(Job(id()));
    assert_eq!(q.take_ready().len(), 2);
    let late = id();
    q.push(Job(late));
    assert_eq!(q.len(), 2);
    assert!(q.queued_keys().is_empty());
}

#[test]
fn outbox_runs_one_job_per_key_in_order() {
    let q = Outbox::new(10);
    let (a, b) = (id(), id());
    for k in [a, a, b] {
        q.push(Job(k));
    }
    let first: Vec<_> = q.take_ready().iter().map(Keyed::key).collect();
    assert_eq!(first, vec![a, b]);
    assert!(
        q.take_ready().is_empty(),
        "a's second job waits for its first"
    );
    q.done(a);
    let next: Vec<_> = q.take_ready().iter().map(Keyed::key).collect();
    assert_eq!(next, vec![a]);
}

#[tokio::test(start_paused = true)]
async fn rate_backoff_honours_retry_after() {
    let ch = Channels::new(5);
    let stop = CancellationToken::new();
    for secs in [7, 120] {
        let s = Script::new(vec![Err(SendError::RateLimited(Some(
            Duration::from_secs(secs),
        )))]);
        let start = Instant::now();
        send(&s, &ch, Duration::from_mins(10), &stop).await.unwrap();
        let gaps = s.gaps(start);
        assert_eq!(gaps.len(), 2);
        assert!(
            gaps[1] >= secs,
            "retried after {}s, wanted {secs}s",
            gaps[1]
        );
    }
    // A wait past the deadline drops the job without another attempt.
    let s = Script::new(vec![Err(SendError::RateLimited(Some(
        Duration::from_mins(10),
    )))]);
    let r = send(&s, &ch, Duration::from_mins(5), &stop).await;
    assert_eq!(r, Err(Fail::Dropped("deadline".into())));
    assert_eq!(s.gaps(Instant::now()).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn rate_limit_holds_the_channel_for_others() {
    let ch = Channels::new(5);
    let stop = CancellationToken::new();
    ch.block("C1", Instant::now() + Duration::from_secs(30));
    let start = Instant::now();
    let s = Script::new(vec![]);
    send(&s, &ch, Duration::from_mins(5), &stop).await.unwrap();
    assert!(s.gaps(start)[0] >= 30);
}

#[tokio::test(start_paused = true)]
async fn rate_cooldown_rechecked_after_a_reserved_wait() {
    let ch = Arc::new(Channels::new(1));
    let stop = CancellationToken::new();
    let start = Instant::now();
    for _ in 0..3 {
        send(&Script::new(vec![]), &ch, Duration::from_mins(5), &stop)
            .await
            .unwrap();
    }
    // The fourth job's slot is at 1 s; another job's 429 at 0.5 s holds the channel to 30 s.
    let s = Script::new(vec![]);
    let (s2, ch2, stop2) = (s.clone(), ch.clone(), stop.clone());
    let waiting =
        tokio::spawn(async move { send(&s2, &ch2, Duration::from_mins(5), &stop2).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    ch.block("C1", start + Duration::from_secs(30));
    waiting.await.unwrap().unwrap();
    assert!(s.gaps(start)[0] >= 30, "sent during the cooldown");
}

#[tokio::test(start_paused = true)]
async fn rate_dropped_jobs_leave_no_pacing_debt() {
    let ch = Arc::new(Channels::new(1));
    let stop = CancellationToken::new();
    let start = Instant::now();
    let jobs: Vec<_> = (0..10)
        .map(|_| {
            let (ch, stop) = (ch.clone(), stop.clone());
            tokio::spawn(async move {
                send(&Script::new(vec![]), &ch, Duration::from_secs(1), &stop).await
            })
        })
        .collect();
    let mut sent = 0;
    for j in jobs {
        sent += usize::from(j.await.unwrap().is_ok());
    }
    assert_eq!(sent, 4, "the burst of 3 and the slot at 1 s");
    let s = Script::new(vec![]);
    send(&s, &ch, Duration::from_mins(5), &stop).await.unwrap();
    assert_eq!(s.gaps(start), vec![2], "the dropped jobs reserved nothing");
}

#[tokio::test(start_paused = true)]
async fn rate_cooldown_recorded_even_when_the_job_gives_up() {
    let ch = Channels::new(5);
    let stop = CancellationToken::new();
    let start = Instant::now();
    let s = Script::new(vec![Err(SendError::RateLimited(Some(
        Duration::from_mins(2),
    )))]);
    let r = send(&s, &ch, Duration::from_secs(10), &stop).await;
    assert_eq!(r, Err(Fail::Dropped("deadline".into())));
    let next = Script::new(vec![]);
    send(&next, &ch, Duration::from_mins(5), &stop)
        .await
        .unwrap();
    assert!(next.gaps(start)[0] >= 120, "the next job waits out the 429");
}

#[tokio::test(start_paused = true)]
async fn rate_transient_errors_retry_then_drop() {
    let ch = Channels::new(5);
    let stop = CancellationToken::new();
    let s = Script::new((0..5).map(|_| Err(SendError::Transient)).collect());
    let start = Instant::now();
    let r = send(&s, &ch, Duration::from_mins(10), &stop).await;
    assert_eq!(r, Err(Fail::Dropped("transient".into())));
    assert_eq!(s.gaps(start), vec![0, 1, 3, 7, 15]);
}

#[tokio::test(start_paused = true)]
async fn rate_permanent_error_drops_at_once() {
    let ch = Channels::new(5);
    let stop = CancellationToken::new();
    let s = Script::new(vec![Err(SendError::Permanent("channel_not_found".into()))]);
    let r = send(&s, &ch, Duration::from_mins(10), &stop).await;
    assert_eq!(r, Err(Fail::Dropped("channel_not_found".into())));
    assert_eq!(s.gaps(Instant::now()).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn rate_shutdown_ends_a_wait() {
    let ch = Channels::new(5);
    let stop = CancellationToken::new();
    let s = Script::new(vec![Err(SendError::RateLimited(Some(
        Duration::from_mins(1),
    )))]);
    let stopper = stop.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(1)).await;
        stopper.cancel();
    });
    let r = send(&s, &ch, Duration::from_mins(5), &stop).await;
    assert_eq!(r, Err(Fail::Shutdown));
}

#[tokio::test(start_paused = true)]
async fn rate_store_retry_waits_then_gives_up() {
    let stop = CancellationToken::new();
    let n = Mutex::new(0);
    let start = Instant::now();
    let got: Option<()> = retry(&stop, || {
        *n.lock().unwrap() += 1;
        async { Err::<(), ()>(()) }
    })
    .await;
    assert_eq!(got, None);
    assert_eq!(*n.lock().unwrap(), 4);
    assert_eq!(start.elapsed().as_secs(), 7);
}

#[test]
fn rate_codes_are_safe_to_log() {
    assert_eq!(code("channel_not_found"), "channel_not_found");
    assert_eq!(code("<!channel>"), "other");
    assert_eq!(code(""), "other");
    assert_eq!(code(&"a".repeat(65)), "other");
}

#[test]
fn outbox_try_push_never_evicts() {
    // SPA-415: the start-up posts take only free room; a live job pushed between two start-up
    // pushes stays queued.
    let q = Outbox::new(2);
    let live = id();
    q.push(Job(live));
    let first = id();
    assert!(q.try_push(Job(first)), "the last free slot");
    let late = id();
    q.push(Job(late));
    assert_eq!(
        q.queued_keys(),
        [first, late],
        "a live push may still evict, as before"
    );
    assert!(!q.try_push(Job(id())), "full: refused");
    assert_eq!(q.queued_keys(), [first, late], "and nothing was evicted");
    assert_eq!(q.take_ready().len(), 2);
    assert!(!q.try_push(Job(id())), "every slot running");
    assert!(q.queued_keys().is_empty());
}
