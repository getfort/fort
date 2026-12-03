//! `GetStats`' 24-hour counters (design/06 §2.3): approvals decided and expired, gate decisions
//! by outcome and `loss` entries, over ledger entries whose own timestamp is in `(now - 24 h, now]`, to
//! one 5-minute bucket.
//!
//! The window keeps one [`Tally`] per bucket and one seq cursor per stream, read incrementally.
//! A scan that cannot finish clears everything and the counters read as unavailable until a
//! full scan succeeds: a failure never shows as a number. A clock step back by more than one
//! bucket (measured from the high-water time) rebuilds the window, because the buckets that
//! expired at the later time and their cursors are gone.

use std::collections::{BTreeMap, HashMap};

use fort_core::TimestampMs;
use fort_core::ledger::payload::{EntryBody, EntryKind, McpItemKind};
use fort_core::ledger::{DecisionVerdict, Seq, StreamId};
use fort_core::reason::ReasonClass;
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use fort_store::types::{EntryQuery, MAX_ENTRY_PAGE};

/// The bucket width, ms.
const BUCKET_MS: i64 = 5 * 60 * 1000;
/// The window length, ms.
const WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
/// The kinds the window counts.
const WATCHED: [EntryKind; 5] = [
    EntryKind::ToolCallDecided,
    EntryKind::McpDecided,
    EntryKind::ApprovalDecided,
    EntryKind::ApprovalExpired,
    EntryKind::Loss,
];

/// What one entry, or one window, adds up to.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tally {
    pub(crate) approvals_decided: u64,
    pub(crate) approvals_expired: u64,
    pub(crate) allow: u64,
    pub(crate) ask: u64,
    pub(crate) deny: u64,
    /// Denies whose reason code is class `fail` (`arc_fail_*`).
    pub(crate) fail: u64,
    /// `loss` entries, one per entry (not the records each one counts).
    pub(crate) loss_records: u64,
}

impl Tally {
    /// One count per `call` item of a decision (a batch counts once per call).
    pub(crate) fn of(body: &EntryBody) -> Self {
        let mut t = Self::default();
        match body {
            EntryBody::ApprovalDecided(_) => t.approvals_decided = 1,
            EntryBody::ApprovalExpired(_) => t.approvals_expired = 1,
            EntryBody::Loss(_) => t.loss_records = 1,
            EntryBody::ToolCallDecided(m) | EntryBody::McpDecided(m) => {
                for i in m.items.iter().filter(|i| i.kind == McpItemKind::Call) {
                    match i.verdict {
                        DecisionVerdict::Allow => t.allow += 1,
                        DecisionVerdict::Ask => t.ask += 1,
                        DecisionVerdict::Deny => {
                            let fail = i
                                .reason_code
                                .as_ref()
                                .is_some_and(|c| c.class() == ReasonClass::Fail);
                            if fail {
                                t.fail += 1;
                            } else {
                                t.deny += 1;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        t
    }

    fn add(&mut self, o: &Self) {
        self.approvals_decided = self.approvals_decided.saturating_add(o.approvals_decided);
        self.approvals_expired = self.approvals_expired.saturating_add(o.approvals_expired);
        self.allow = self.allow.saturating_add(o.allow);
        self.ask = self.ask.saturating_add(o.ask);
        self.deny = self.deny.saturating_add(o.deny);
        self.fail = self.fail.saturating_add(o.fail);
        self.loss_records = self.loss_records.saturating_add(o.loss_records);
    }
}

/// The bucket an entry stamped `ts` is in, as its start.
fn bucket_of(ts: TimestampMs) -> i64 {
    ts.as_millis().div_euclid(BUCKET_MS) * BUCKET_MS
}

/// The last 24 hours of watched entries.
#[derive(Debug, Default)]
pub(crate) struct Window {
    /// Bucket start (ms) to its tally.
    buckets: BTreeMap<i64, Tally>,
    /// The last seq of each stream already tallied.
    seen: HashMap<StreamId, u64>,
    /// The buckets and cursors are complete.
    ready: bool,
    /// The latest `now` the buckets were pruned and the cursors advanced at since the window
    /// was last built; a clock step back is measured from it.
    high_water: Option<TimestampMs>,
}

impl Window {
    /// The totals at `now`, or `None` while the window is unavailable. A bucket counts when it
    /// has started and its end is inside the window; one stamped after `now` (a clock step
    /// back) waits until `now` reaches it.
    pub(crate) fn sum(&self, now: TimestampMs) -> Option<Tally> {
        if !self.ready {
            return None;
        }
        let now = now.as_millis();
        let mut total = Tally::default();
        for (start, t) in &self.buckets {
            if *start <= now && start.saturating_add(BUCKET_MS) > now.saturating_sub(WINDOW_MS) {
                total.add(t);
            }
        }
        Some(total)
    }

    /// Brings the window to `now`: rebuilds it after a clock step back, runs a full scan if it
    /// is not ready, otherwise reads what each stream gained. Any failure leaves it unready.
    pub(crate) async fn refresh(&mut self, ledger: &dyn LedgerRepo, now: TimestampMs) {
        let stepped_back = self
            .high_water
            .is_some_and(|h| now.as_millis() < h.as_millis().saturating_sub(BUCKET_MS));
        if stepped_back {
            self.reset();
        }
        let done = if self.ready {
            self.incremental(ledger).await
        } else {
            self.full(ledger, now).await
        };
        match done {
            Ok(()) => {
                self.high_water = Some(self.high_water.map_or(now, |h| h.max(now)));
                self.prune(now);
            }
            Err(e) => {
                tracing::warn!(error = %e, "24-hour stats window not available");
                self.reset();
            }
        }
    }

    fn reset(&mut self) {
        self.buckets.clear();
        self.seen.clear();
        self.ready = false;
        self.high_water = None;
    }

    /// Drops the buckets that ended before the window.
    fn prune(&mut self, now: TimestampMs) {
        let edge = now.as_millis().saturating_sub(WINDOW_MS);
        self.buckets
            .retain(|start, _| start.saturating_add(BUCKET_MS) > edge);
    }

    /// Tallies `body` into the bucket of `ts`.
    fn count(&mut self, ts: TimestampMs, body: &EntryBody) {
        self.buckets
            .entry(bucket_of(ts))
            .or_default()
            .add(&Tally::of(body));
    }

    /// Every watched entry of the last 24 hours, below the stream heads read first. There is
    /// no upper time bound: an entry stamped in the future is below its head, the cursors move
    /// past it, and the summation (not the scan) leaves it out until its time.
    async fn full(&mut self, ledger: &dyn LedgerRepo, now: TimestampMs) -> Result<(), StoreError> {
        let heads: HashMap<StreamId, u64> = ledger
            .streams()
            .await?
            .into_iter()
            .map(|s| (s.stream_id, s.head.seq.map_or(0, Seq::get)))
            .collect();
        let mut fresh = Self::default();
        let mut q = EntryQuery {
            kinds: WATCHED.to_vec(),
            from: Some(TimestampMs::from_millis(
                now.as_millis().saturating_sub(WINDOW_MS),
            )),
            limit: MAX_ENTRY_PAGE,
            ..EntryQuery::default()
        };
        loop {
            let page = ledger.query(&q).await?;
            for e in &page.entries {
                let below = heads
                    .get(&e.core.stream_id)
                    .is_some_and(|h| e.core.seq.get() <= *h);
                if below {
                    fresh.count(e.core.ts, &e.core.body);
                }
            }
            match page.next {
                Some(next) => q.after = Some(next),
                None => break,
            }
        }
        self.buckets = fresh.buckets;
        self.seen = heads;
        self.ready = true;
        Ok(())
    }

    /// What each stream gained since its cursor, up to the head `streams()` reported.
    async fn incremental(&mut self, ledger: &dyn LedgerRepo) -> Result<(), StoreError> {
        for stream in ledger.streams().await? {
            let head = stream.head.seq.map_or(0, Seq::get);
            let from = self.seen.get(&stream.stream_id).copied().unwrap_or(0);
            if head <= from {
                continue;
            }
            let start =
                Seq::new(from.saturating_add(1)).map_err(|_| StoreError::Constraint("from_seq"))?;
            let mut q = EntryQuery {
                streams: Some(vec![stream.stream_id.clone()]),
                kinds: WATCHED.to_vec(),
                from_seq: Some(start),
                limit: MAX_ENTRY_PAGE,
                ..EntryQuery::default()
            };
            // Tallied aside and committed with the cursor in one step: a call dropped between
            // two pages (a request deadline) leaves neither, so nothing is counted twice.
            let mut gained = BTreeMap::<i64, Tally>::new();
            loop {
                let page = ledger.query(&q).await?;
                for e in page.entries.iter().filter(|e| e.core.seq.get() <= head) {
                    gained
                        .entry(bucket_of(e.core.ts))
                        .or_default()
                        .add(&Tally::of(&e.core.body));
                }
                match page.next {
                    Some(next) => q.after = Some(next),
                    None => break,
                }
            }
            for (start, t) in &gained {
                self.buckets.entry(*start).or_default().add(t);
            }
            self.seen.insert(stream.stream_id, head);
        }
        Ok(())
    }
}
