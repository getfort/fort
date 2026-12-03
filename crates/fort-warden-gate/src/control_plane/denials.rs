//! Denial records (ICP-008; design/07 §4): up to `rate` individual `runtime_validate_denied`
//! entries per second per `(rpc, caller kind)`, the rest summarised by `flush`, which the
//! interceptor wiring calls every `denial_summary_interval`. Every denial is counted. Recording
//! never blocks `check()`.
//!
//! The second is a fixed window that starts at a key's first denial, so a burst straddling its
//! end can write up to `2 × rate` individual entries within a moment; the ledger stays bounded.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use fort_core::control_plane::GuardReason;
use fort_core::ledger_payload::{CallerKind, EntryBody, RuntimeValidateDenied};
use fort_core::time::MonotonicInstant;

/// A rate bucket: the RPC and the caller's kind.
pub(super) type Key = (&'static str, CallerKind);

const SECOND: Duration = Duration::from_secs(1);

pub(super) struct DenialRecorder {
    rate: u32,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The start of each key's current second, and the entries written in it.
    second: HashMap<Key, (MonotonicInstant, u32)>,
    /// Counts by reason code awaiting the summary.
    pending: BTreeMap<Key, BTreeMap<String, u32>>,
    /// When the oldest pending denial was counted.
    since: Option<MonotonicInstant>,
    total: u64,
}

impl DenialRecorder {
    pub(super) fn new(rate: u32) -> Self {
        Self {
            rate,
            state: Mutex::new(State::default()),
        }
    }

    /// Counts a denial and records it individually while `key` is under the rate; `write`
    /// returns `false` when the ledger refused the entry, which then joins the summary.
    pub(super) fn denied(
        &self,
        key: Key,
        reason: GuardReason,
        now: MonotonicInstant,
        write: impl Fn(EntryBody) -> bool,
    ) {
        let mut s = self.lock();
        s.total = s.total.saturating_add(1);
        let (start, n) = s.second.entry(key).or_insert((now, 0));
        if now.saturating_duration_since(*start) >= SECOND {
            (*start, *n) = (now, 0);
        }
        let code = reason.code();
        if *n < self.rate {
            *n += 1;
            let one = BTreeMap::from([(code.clone(), 1)]);
            if write(entry(key, one, None)) {
                return;
            }
        }
        let count = s.pending.entry(key).or_default().entry(code).or_default();
        *count = count.saturating_add(1);
        s.since.get_or_insert(now);
    }

    /// Writes one summary per pending key, covering the time since the oldest pending denial;
    /// refused summaries stay pending. The caller's timer sets the cadence.
    pub(super) fn flush(&self, now: MonotonicInstant, write: impl Fn(EntryBody) -> bool) {
        let mut s = self.lock();
        let Some(since) = s.since else { return };
        let window = now.saturating_duration_since(since);
        let window_ms = u32::try_from(window.as_millis()).unwrap_or(u32::MAX);
        let pending = std::mem::take(&mut s.pending);
        for (key, counts) in pending {
            if !write(entry(key, counts.clone(), Some(window_ms))) {
                s.pending.insert(key, counts);
            }
        }
        if s.pending.is_empty() {
            s.since = None;
        }
        // Old buckets would only grow the map; a key past its second starts afresh anyway.
        s.second
            .retain(|_, (start, _)| now.saturating_duration_since(*start) < SECOND);
    }

    /// Denials counted since start.
    pub(super) fn total(&self) -> u64 {
        self.lock().total
    }

    // A poisoned lock still holds consistent counts: every update is a single field write.
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn entry(key: Key, counts: BTreeMap<String, u32>, window_ms: Option<u32>) -> EntryBody {
    EntryBody::RuntimeValidateDenied(RuntimeValidateDenied {
        rpc: key.0.to_owned(),
        caller_kind: key.1,
        counts_by_reason: counts,
        window_ms,
    })
}
