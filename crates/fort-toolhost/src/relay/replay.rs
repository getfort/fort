//! The single-use decision-id cache (design/10 §3.7 step 7, TLH-006, ENF-024).
//!
//! Allow stamps share `attest.replay_cache_capacity`; deny stamps have their own small cache
//! with a per-sandbox cap (plan decision 4), so a flood of deny stamps for one sandbox can never
//! push other sandboxes into `relay_busy`. A full cache refuses (fail closed).
//!
//! The cache cannot be rewound by a clock step or a restart:
//! - **One lock.** The clock reading, the freshness check, the sweep, the lookup, the horizon
//!   write and the insert all run under one mutex, so nothing evicts an id between another
//!   request's freshness check and its lookup.
//! - **`eff_now = max(wall, high_water)`.** Freshness is judged against the highest wall time
//!   ever read, so a clock stepped back does not make an evicted stamp fresh again; the upper
//!   bound uses the real clock.
//! - **A monotonic hold.** An id is dropped only when its wall expiry (`ts + max_skew_past + 5 s`)
//!   has passed *and* `max_skew_past + max_skew_future + 5 s` of monotonic time have passed since
//!   it was inserted.
//! - **A reserved horizon.** Before a stamp above the durable horizon is accepted, the horizon is
//!   written (`ts + 2`); at start, nothing at or below it is accepted, whatever the next
//!   process's skew settings are (`marks.rs`).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use fort_core::attest::{Freshness, Verified};
use fort_core::ids::{DecisionId, SandboxId};
use fort_core::{Clock, MonotonicInstant, TimestampMs};

use super::RelayError;
use super::marks::{Fault, MarkStore, Marks};

/// The deny cache's size and per-sandbox cap (plan decision 4).
pub(crate) const DENY_TOTAL: usize = 10_000;
pub(crate) const DENY_PER_SANDBOX: u32 = 100;

/// The margin past the freshness window.
const MARGIN: Duration = Duration::from_secs(5);
/// How far past an accepted `ts` the durable horizon is reserved, seconds.
const HORIZON_STEP: i64 = 2;
/// The wall mark is rewritten when it has advanced this much, ms.
const WALL_STEP_MS: i64 = 1_000;
/// How far behind the high-water mark the wall clock must be to be logged, ms.
const BEHIND_LOG_MS: i64 = 1_000;

/// The cache's settings (`[attest]`).
#[derive(Clone, Copy)]
pub(crate) struct Config {
    pub capacity: u64,
    pub past: Duration,
    pub future: Duration,
}

struct Entry {
    /// The sandbox of a deny stamp; `None` for an allow.
    deny_sid: Option<SandboxId>,
    /// The wall expiry: `ts + max_skew_past + 5 s`.
    expiry: TimestampMs,
}

/// What `lookup` decided: the entry to insert and the marks that must be durable first.
pub(crate) struct Plan {
    did: DecisionId,
    entry: Entry,
    ts: i64,
    pub write: Option<Marks>,
}

/// The state, a plain value so tests drive it with raw clock readings.
pub(crate) struct Inner {
    cfg: Config,
    hold: Duration,
    ids: HashMap<DecisionId, Entry>,
    /// Stage 1: waiting for the monotonic hold, in insertion (so hold) order.
    by_hold: VecDeque<(MonotonicInstant, DecisionId)>,
    /// Stage 2: hold over, waiting for the wall expiry. `(expiry, did)` is unique per did.
    by_expiry: BTreeSet<(TimestampMs, DecisionId)>,
    allows: u64,
    denies: usize,
    per_sid: HashMap<SandboxId, u32>,
    /// What is on disk, as the writer last reported it.
    durable: Marks,
    /// The highest wall time read, ms; only ever raised.
    high_water_ms: i64,
    /// Refuse `ts <= guard` (seconds).
    guard: i64,
    behind: bool,
}

impl Inner {
    pub fn new(cfg: Config, durable: Marks, high_water_ms: i64, guard: i64) -> Self {
        Self {
            cfg,
            hold: cfg.past.saturating_add(cfg.future).saturating_add(MARGIN),
            ids: HashMap::new(),
            by_hold: VecDeque::new(),
            by_expiry: BTreeSet::new(),
            allows: 0,
            denies: 0,
            per_sid: HashMap::new(),
            durable,
            high_water_ms,
            guard,
            behind: false,
        }
    }

    /// Phase 1: raises the high-water mark, judges freshness against `eff_now` (and the real
    /// clock for the upper bound), applies the start guard and sweeps. Never looks the id up.
    pub fn fresh(
        &mut self,
        v: &Verified,
        wall: TimestampMs,
        mono: MonotonicInstant,
    ) -> Result<(), RelayError> {
        let w = wall.as_millis();
        self.note_wall(w);
        let eff_now = TimestampMs::from_millis(self.high_water_ms);
        let ts = v.ts();
        let future = i64::try_from(self.cfg.future.as_secs()).unwrap_or(i64::MAX);
        let upper = w.div_euclid(1000).saturating_add(future);
        let window = Freshness {
            max_past: self.cfg.past,
            max_future: self.cfg.future,
        };
        if !window.accepts(ts, eff_now) || ts > upper || ts <= self.guard {
            return Err(RelayError::AttestStale);
        }
        self.sweep(eff_now, mono);
        Ok(())
    }

    /// Phase 2: the replay and capacity checks, and what must be durable before the insert.
    pub fn lookup(&self, v: &Verified) -> Result<Plan, RelayError> {
        let did = *v.did();
        if self.ids.contains_key(&did) {
            return Err(RelayError::AttestReplay);
        }
        let deny_sid = match v {
            Verified::Allow(_) => {
                if self.allows >= self.cfg.capacity {
                    return Err(RelayError::Busy);
                }
                None
            }
            Verified::HandshakeDenial(stamp) => {
                let n = self.per_sid.get(&stamp.sid).copied().unwrap_or(0);
                if self.denies >= DENY_TOTAL || n >= DENY_PER_SANDBOX {
                    return Err(RelayError::Busy);
                }
                Some(stamp.sid.clone())
            }
        };
        let ts = v.ts();
        let expiry = TimestampMs::from_millis(ts.saturating_mul(1000))
            .saturating_add(self.cfg.past)
            .saturating_add(MARGIN);
        let raise = ts > self.durable.horizon;
        let due = self.high_water_ms.saturating_sub(self.durable.wall_ms) >= WALL_STEP_MS;
        let write = (raise || due).then(|| Marks {
            wall_ms: self.high_water_ms,
            horizon: if raise {
                ts.saturating_add(HORIZON_STEP)
            } else {
                self.durable.horizon
            },
        });
        Ok(Plan {
            did,
            entry: Entry { deny_sid, expiry },
            ts,
            write,
        })
    }

    /// Phase 3: records the durable marks the writer reported and inserts the entry. A reported
    /// horizon below the stamp's `ts` (it cannot happen) refuses the stamp.
    pub fn commit(
        &mut self,
        plan: Plan,
        durable: Marks,
        mono: MonotonicInstant,
    ) -> Result<(), RelayError> {
        self.durable = self.durable.max(durable);
        if self.durable.horizon < plan.ts {
            return Err(RelayError::Busy);
        }
        match &plan.entry.deny_sid {
            None => self.allows += 1,
            Some(sid) => {
                self.denies += 1;
                *self.per_sid.entry(sid.clone()).or_insert(0) += 1;
            }
        }
        self.by_hold
            .push_back((mono.saturating_add(self.hold), plan.did));
        self.ids.insert(plan.did, plan.entry);
        Ok(())
    }

    fn note_wall(&mut self, w: i64) {
        self.log_behind(self.high_water_ms.saturating_sub(w));
        self.high_water_ms = self.high_water_ms.max(w);
    }

    /// Logs once when the wall clock falls behind the mark, and once when it is caught up.
    fn log_behind(&mut self, behind_ms: i64) {
        let now_behind = behind_ms >= BEHIND_LOG_MS;
        match (self.behind, now_behind) {
            (false, true) => warn_behind(behind_ms / 1000),
            (true, false) => info_caught_up(),
            _ => {}
        }
        self.behind = now_behind;
    }

    /// Drops every id whose monotonic hold and wall expiry have both passed.
    fn sweep(&mut self, eff_now: TimestampMs, mono: MonotonicInstant) {
        while let Some(&(hold_end, did)) = self.by_hold.front() {
            if hold_end > mono {
                break;
            }
            self.by_hold.pop_front();
            match self.ids.get(&did).map(|e| e.expiry) {
                Some(expiry) if expiry > eff_now => {
                    self.by_expiry.insert((expiry, did));
                }
                Some(_) => self.drop_id(did),
                None => {}
            }
        }
        while let Some(&(expiry, did)) = self.by_expiry.first() {
            if expiry > eff_now {
                break;
            }
            self.by_expiry.pop_first();
            self.drop_id(did);
        }
    }

    fn drop_id(&mut self, did: DecisionId) {
        let Some(e) = self.ids.remove(&did) else {
            return;
        };
        match e.deny_sid {
            None => self.allows = self.allows.saturating_sub(1),
            Some(sid) => {
                self.denies = self.denies.saturating_sub(1);
                if let Some(n) = self.per_sid.get_mut(&sid) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        self.per_sid.remove(&sid);
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// What is on disk, as the writer last reported it.
    pub fn durable(&self) -> Marks {
        self.durable
    }
}

fn warn_behind(behind_secs: i64) {
    tracing::warn!(
        behind_secs,
        "wall clock is behind the relay's high-water mark; attestations are refused until it \
         catches up"
    );
}

fn info_caught_up() {
    tracing::info!("wall clock has caught up with the relay's high-water mark");
}

pub(crate) struct ReplayCache {
    inner: tokio::sync::Mutex<Inner>,
    store: Arc<MarkStore>,
    /// Test only: `(reached, go)`: `admit` signals `reached` and waits for `go` after the
    /// freshness check and before the lookup, holding the lock.
    #[cfg(test)]
    pause: std::sync::Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
}

impl ReplayCache {
    /// Reads the marks and writes the first mark. On a fault the cache refuses everything and
    /// the fault is returned for the server to report; the relay does not serve.
    pub fn start(cfg: Config, store: Arc<MarkStore>, clock: &dyn Clock) -> (Self, Option<Fault>) {
        let wall_ms = clock.now().as_millis();
        let marks = store.load().and_then(|m| {
            let persisted = m.unwrap_or(Marks::EMPTY);
            let first = Marks {
                wall_ms: persisted.wall_ms.max(wall_ms),
                horizon: persisted.horizon,
            };
            store.write_blocking(first).map(|d| (persisted, d))
        });
        let (inner, fault) = match marks {
            Ok((persisted, durable)) => {
                let future = i64::try_from(cfg.future.as_secs()).unwrap_or(i64::MAX);
                let high = durable.wall_ms.max(wall_ms);
                let guard = persisted
                    .horizon
                    .max(high.div_euclid(1000).saturating_add(future));
                (Inner::new(cfg, durable, high, guard), None)
            }
            Err(fault) => (
                Inner::new(cfg, Marks::EMPTY, wall_ms, i64::MAX),
                Some(fault),
            ),
        };
        let cache = Self {
            inner: tokio::sync::Mutex::new(inner),
            store,
            #[cfg(test)]
            pause: std::sync::Mutex::new(None),
        };
        (cache, fault)
    }

    /// Admits `v`'s decision id once: a used id is `AttestReplay`; a full cache, or marks that
    /// cannot be written, are `Busy`; a stamp outside the window, or not past the start guard,
    /// is `AttestStale`.
    pub async fn admit(&self, v: &Verified, clock: &dyn Clock) -> Result<(), RelayError> {
        let mut g = self.inner.lock().await;
        g.fresh(v, clock.now(), clock.monotonic())?;
        #[cfg(test)]
        self.pause_here().await;
        let plan = g.lookup(v)?;
        let durable = match plan.write {
            None => g.durable(),
            Some(want) => match self.store.write(want).await {
                Ok(done) => done,
                Err(fault) => {
                    tracing::error!(cause = fault.cause(), "request refused: marks not written");
                    return Err(RelayError::Busy);
                }
            },
        };
        g.commit(plan, durable, clock.monotonic())
    }

    /// The marks file, for the start-fault log.
    pub fn path(&self) -> &std::path::Path {
        self.store.path()
    }

    #[cfg(test)]
    pub fn pause_before_lookup(&self) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let (reached, go) = (
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(tokio::sync::Notify::new()),
        );
        *self
            .pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((reached.clone(), go.clone()));
        (reached, go)
    }

    #[cfg(test)]
    pub fn store(&self) -> &Arc<MarkStore> {
        &self.store
    }

    #[cfg(test)]
    async fn pause_here(&self) {
        let hook = self
            .pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some((reached, go)) = hook {
            reached.notify_one();
            go.notified().await;
        }
    }
}

#[cfg(test)]
#[path = "replay_tests.rs"]
mod tests;
