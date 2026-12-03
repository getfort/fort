//! Slack rate limiting (design/03 §3.11): the one outgoing queue, a token bucket per channel,
//! and back-off. The [`Outbox`] bounds every Slack job, queued or running, at
//! `slack.queue_capacity`; [`Channels`] paces each channel (or DM) on its own, so one channel's
//! wait never holds up another; [`deliver`] retries a send by the kind of failure. Logs carry
//! only an approval id and a Slack error code, never a message.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::approval::ApprovalId;
use serde_json::Value;
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// A channel's burst: this many messages may go at once.
const BURST: u32 = 3;
/// Retries of a rate-limited send.
const MAX_RATE_LIMITED: u32 = 5;
/// Waits before retrying a transient failure (then the job is dropped).
const TRANSIENT_WAITS: [u64; 4] = [1, 2, 4, 8];
/// Waits between attempts of a store read or write.
const STORE_WAITS: [u64; 3] = [1, 2, 4];
/// A channel unused this long is forgotten.
const IDLE: Duration = Duration::from_mins(10);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A job the outbox can order: jobs of one key run one at a time, in order.
pub(crate) trait Keyed {
    /// The approval the job is about.
    fn key(&self) -> ApprovalId;
    /// What it is, for a log line (`post`, `update`, `echo`).
    fn kind(&self) -> &'static str;
}

struct Inner<J> {
    queued: VecDeque<J>,
    busy: HashSet<ApprovalId>,
    in_flight: usize,
}

/// The one outgoing queue (design/03 §3.11): at most `capacity` jobs, queued or running.
pub(crate) struct Outbox<J> {
    inner: Mutex<Inner<J>>,
    ready: Notify,
    capacity: usize,
}

impl<J: Keyed> Outbox<J> {
    /// An empty outbox of `capacity` (at least 1).
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                queued: VecDeque::new(),
                busy: HashSet::new(),
                in_flight: 0,
            }),
            ready: Notify::new(),
            capacity: capacity.max(1),
        }
    }

    /// Queues `job` without blocking. When full, the oldest queued job is dropped; when every
    /// slot is running, `job` itself is. Either way the approval stays visible in the CLI.
    pub(crate) fn push(&self, job: J) {
        let mut g = lock(&self.inner);
        if g.queued.len() + g.in_flight >= self.capacity {
            let dropped = g.queued.pop_front();
            let (id, kind) = dropped
                .as_ref()
                .map_or((job.key(), job.kind()), |d| (d.key(), d.kind()));
            tracing::warn!(approval = %id, job = kind, "Slack queue full; message dropped");
            if dropped.is_none() {
                return;
            }
        }
        g.queued.push_back(job);
        drop(g);
        self.ready.notify_one();
    }

    /// Queues `job` only if there is room, checked and inserted under one lock; never evicts
    /// (SPA-415: the start-up posts must not push out a live job). `false` when full.
    pub(crate) fn try_push(&self, job: J) -> bool {
        let mut g = lock(&self.inner);
        if g.queued.len() + g.in_flight >= self.capacity {
            return false;
        }
        g.queued.push_back(job);
        drop(g);
        self.ready.notify_one();
        true
    }

    /// Every queued job whose key is free, oldest first; each key is then busy until
    /// [`done`](Self::done).
    pub(crate) fn take_ready(&self) -> Vec<J> {
        let mut g = lock(&self.inner);
        let mut taken = Vec::new();
        let mut kept = VecDeque::with_capacity(g.queued.len());
        while let Some(job) = g.queued.pop_front() {
            if g.busy.insert(job.key()) {
                taken.push(job);
            } else {
                kept.push_back(job);
            }
        }
        g.queued = kept;
        g.in_flight += taken.len();
        taken
    }

    /// A job of `key` ended.
    pub(crate) fn done(&self, key: ApprovalId) {
        let mut g = lock(&self.inner);
        g.busy.remove(&key);
        g.in_flight = g.in_flight.saturating_sub(1);
        drop(g);
        self.ready.notify_one();
    }

    /// Waits until a job was pushed or a key freed.
    pub(crate) async fn changed(&self) {
        self.ready.notified().await;
    }

    /// Queued plus running jobs.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        let g = lock(&self.inner);
        g.queued.len() + g.in_flight
    }

    /// The queued jobs' keys, oldest first.
    #[cfg(test)]
    pub(crate) fn queued_keys(&self) -> Vec<ApprovalId> {
        lock(&self.inner).queued.iter().map(Keyed::key).collect()
    }

    /// The queued jobs' kinds, oldest first.
    #[cfg(test)]
    pub(crate) fn queued_kinds(&self) -> Vec<&'static str> {
        lock(&self.inner).queued.iter().map(Keyed::kind).collect()
    }
}

struct Pace {
    tat: Instant,
    blocked_until: Option<Instant>,
}

/// One token bucket per channel key (a channel id, or a user id for a DM).
pub(crate) struct Channels {
    paces: Mutex<HashMap<String, Pace>>,
    interval: Duration,
}

impl Channels {
    /// `per_sec` messages a second per channel (at least 1), burst [`BURST`].
    pub(crate) fn new(per_sec: u32) -> Self {
        Self {
            paces: Mutex::new(HashMap::new()),
            interval: Duration::from_millis(1000 / u64::from(per_sec.clamp(1, 1000))),
        }
    }

    /// `key`'s next slot, reserved only when it is no later than `deadline`.
    fn reserve(&self, key: &str, now: Instant, deadline: Instant) -> Turn {
        let mut paces = lock(&self.paces);
        paces.retain(|_, p| p.tat + IDLE > now || p.blocked_until.is_some_and(|b| b > now));
        let pace = paces.entry(key.to_owned()).or_insert(Pace {
            tat: now,
            blocked_until: None,
        });
        if let Some(until) = pace.blocked_until.filter(|b| *b > now) {
            return if until > deadline {
                Turn::TooLate
            } else {
                Turn::Blocked(until)
            };
        }
        let tolerance = self.interval * (BURST - 1);
        let at = now.max(pace.tat.checked_sub(tolerance).unwrap_or(now));
        if at > deadline {
            return Turn::TooLate;
        }
        pace.tat = pace.tat.max(at) + self.interval;
        Turn::At(at)
    }

    /// Whether a 429 holds `key` at `now`.
    fn blocked(&self, key: &str, now: Instant) -> bool {
        lock(&self.paces)
            .get(key)
            .and_then(|p| p.blocked_until)
            .is_some_and(|b| b > now)
    }

    /// Holds `key` until `until` (a 429's `Retry-After`).
    pub(crate) fn block(&self, key: &str, until: Instant) {
        let mut paces = lock(&self.paces);
        let pace = paces.entry(key.to_owned()).or_insert(Pace {
            tat: Instant::now(),
            blocked_until: None,
        });
        pace.blocked_until = Some(pace.blocked_until.map_or(until, |b| b.max(until)));
    }

    /// Waits for `key`'s turn; `Err` when that would end after `deadline` or at shutdown.
    async fn wait_turn(
        &self,
        key: &str,
        deadline: Instant,
        shutdown: &CancellationToken,
    ) -> Result<(), Fail> {
        loop {
            match self.reserve(key, Instant::now(), deadline) {
                Turn::TooLate => return Err(Fail::Dropped("deadline".to_owned())),
                Turn::Blocked(until) => sleep_until(until, shutdown).await?,
                Turn::At(at) => {
                    sleep_until(at, shutdown).await?;
                    // A 429 to another job during the wait holds this one too.
                    if !self.blocked(key, Instant::now()) {
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// What a channel's bucket says.
enum Turn {
    /// Send at this instant (the slot is reserved).
    At(Instant),
    /// A 429 holds the channel until then.
    Blocked(Instant),
    /// The next slot or the block's end comes after the job's deadline.
    TooLate,
}

/// Sleeps until `at`, or fails at shutdown.
async fn sleep_until(at: Instant, shutdown: &CancellationToken) -> Result<(), Fail> {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => Err(Fail::Shutdown),
        () = tokio::time::sleep_until(at) => Ok(()),
    }
}

/// A posted message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Posted {
    pub(crate) channel: String,
    pub(crate) ts: String,
}

/// Why a Slack call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SendError {
    RateLimited(Option<Duration>),
    Transient,
    Permanent(String),
}

/// The Slack calls cards need: the request bodies are complete Web API JSON.
#[async_trait]
pub(crate) trait SlackSend: Send + Sync {
    /// `chat.postMessage`.
    async fn post(&self, body: &Value) -> Result<Posted, SendError>;
    /// `chat.update`.
    async fn update(&self, body: &Value) -> Result<(), SendError>;
}

/// Why a job ended without sending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Fail {
    Dropped(String),
    Shutdown,
}

/// A Slack error code fit for a log line: `[a-z_]`, at most 64 bytes, else `other`.
pub(crate) fn code(raw: &str) -> String {
    let ok = !raw.is_empty()
        && raw.len() <= 64
        && raw.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    if ok {
        raw.to_owned()
    } else {
        "other".to_owned()
    }
}

/// Sends through `key`'s bucket with back-off: a 429 waits its full `Retry-After` (at most
/// [`MAX_RATE_LIMITED`] times), a transient failure retries after 1, 2, 4 and 8 s, a
/// permanent one drops at once. No wait may end after `deadline`.
pub(crate) async fn deliver<T, F, Fut>(
    channels: &Channels,
    key: &str,
    deadline: Instant,
    shutdown: &CancellationToken,
    mut send: F,
) -> Result<T, Fail>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, SendError>>,
{
    let (mut limited, mut transient) = (0u32, 0usize);
    loop {
        channels.wait_turn(key, deadline, shutdown).await?;
        let outcome = tokio::select! {
            biased;
            () = shutdown.cancelled() => return Err(Fail::Shutdown),
            r = send() => r,
        };
        let wait = match outcome {
            Ok(v) => return Ok(v),
            Err(SendError::Permanent(c)) => return Err(Fail::Dropped(c)),
            Err(SendError::RateLimited(after)) => {
                // The channel is held for every job, whether or not this one retries.
                let until = Instant::now() + after.unwrap_or(Duration::from_secs(1));
                channels.block(key, until);
                limited += 1;
                if limited > MAX_RATE_LIMITED {
                    return Err(Fail::Dropped("ratelimited".to_owned()));
                }
                if until > deadline {
                    return Err(Fail::Dropped("deadline".to_owned()));
                }
                until
            }
            Err(SendError::Transient) => {
                let Some(secs) = TRANSIENT_WAITS.get(transient) else {
                    return Err(Fail::Dropped("transient".to_owned()));
                };
                transient += 1;
                let until = Instant::now() + Duration::from_secs(*secs);
                if until > deadline {
                    return Err(Fail::Dropped("deadline".to_owned()));
                }
                until
            }
        };
        sleep_until(wait, shutdown).await?;
    }
}

/// Runs a store call up to four times, waiting 1, 2 and 4 s between attempts; `None` when
/// every attempt failed or shutdown began.
pub(crate) async fn retry<T, E, F, Fut>(shutdown: &CancellationToken, mut op: F) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let mut waits = STORE_WAITS.iter();
    loop {
        if shutdown.is_cancelled() {
            return None;
        }
        if let Ok(v) = op().await {
            return Some(v);
        }
        let secs = waits.next()?;
        let at = Instant::now() + Duration::from_secs(*secs);
        sleep_until(at, shutdown).await.ok()?;
    }
}

#[cfg(test)]
#[path = "rate_tests.rs"]
mod tests;
