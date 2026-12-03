//! OCSF dedupe by `metadata.uid` (LED-004; plan D1). Per uid, under one lock, so no two
//! requests can claim the same uid: the in-memory cache of committed uids, then the claims of
//! jobs still queued, then `LedgerRepo::ocsf_seen`.
//!
//! A uid is claimed by one request at a time. A retry that meets a claimed uid waits until the
//! claim leaves `pending`: if the holder's job committed, the uid is a duplicate (acknowledged
//! only now, after the first copy is on disk); if it failed or was released, the retry claims it.
//! Two separate operations end a claim: [`Dedupe::release`] frees one uid and never touches the
//! job's completion cell; [`Dedupe::complete`], called only by the job's collector with the
//! writer's answer, frees every uid of the job and publishes the outcome once.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use fort_core::ledger::IngestError;
use fort_store::repos::LedgerRepo;
use tokio::sync::watch;
use tokio::time::Instant;

/// The store's record of committed uids (`LedgerRepo::ocsf_seen`); a fake in unit tests.
#[async_trait]
pub(crate) trait SeenLookup: Send + Sync {
    /// The subset of `uids` already committed; `Err` on any store error.
    async fn seen(&self, uids: &[String]) -> Result<Vec<String>, ()>;
}

#[async_trait]
impl SeenLookup for Arc<dyn LedgerRepo> {
    async fn seen(&self, uids: &[String]) -> Result<Vec<String>, ()> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        self.ocsf_seen(uids).await.map_err(|_| ())
    }
}

/// What became of a job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Not answered yet.
    Pending,
    /// The writer committed it, with this many entries.
    Committed(u32),
    /// The writer refused it at sealing, or ended without answering.
    Failed,
}

/// One request's completion signal: moves from `Pending` to a terminal value exactly once, and
/// only through [`Dedupe::complete`].
#[derive(Debug)]
pub(crate) struct Cell {
    tx: watch::Sender<Outcome>,
}

impl Cell {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            tx: watch::Sender::new(Outcome::Pending),
        })
    }

    /// The job's outcome, as it changes.
    pub(crate) fn subscribe(&self) -> watch::Receiver<Outcome> {
        self.tx.subscribe()
    }
}

#[derive(Default)]
struct State {
    /// Uids known committed, evicted first in first out at `cap`.
    cache: HashSet<String>,
    order: VecDeque<String>,
    /// Each claimed uid and the request's cell that holds it.
    pending: HashMap<String, Arc<Cell>>,
}

/// The claim protocol (plan D1).
pub(crate) struct Dedupe {
    /// Serialises sort, look-up and claim; fair, so waiters are served in order.
    gate: tokio::sync::Mutex<()>,
    /// Never held across an `.await`.
    state: Mutex<State>,
    /// The claim generation, bumped whenever an entry leaves `pending`.
    changed: watch::Sender<u64>,
    lookup: Box<dyn SeenLookup>,
    cap: usize,
}

/// A successful claim.
pub(crate) struct Claimed {
    /// Uids this request now holds.
    pub(crate) fresh: HashSet<String>,
    /// Uids already committed.
    pub(crate) dups: HashSet<String>,
    /// Holds the fresh uids until the job is queued.
    pub(crate) guard: ClaimGuard,
}

/// How each uid sorted in one pass.
#[derive(Default)]
struct Sorted {
    dups: HashSet<String>,
    unknown: Vec<String>,
    busy: bool,
}

impl Dedupe {
    /// A dedupe over `lookup` keeping at most `cap` committed uids in memory (`0` disables
    /// the cache; the store look-up still runs).
    pub(crate) fn new(lookup: Box<dyn SeenLookup>, cap: usize) -> Arc<Self> {
        Arc::new(Self {
            gate: tokio::sync::Mutex::new(()),
            state: Mutex::new(State::default()),
            changed: watch::Sender::new(0),
            lookup,
            cap,
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wakes every waiter; called with `state` held, after it changed.
    fn bump(&self) {
        self.changed.send_modify(|g| *g = g.wrapping_add(1));
    }

    /// Claims `uids` (unique) for one request, waiting while another request holds any of them,
    /// at most until `deadline` (`Timeout`). A store error is `Unavailable`. On `Err`, nothing
    /// is claimed.
    pub(crate) async fn claim(
        self: &Arc<Self>,
        uids: Vec<String>,
        deadline: Instant,
    ) -> Result<Claimed, IngestError> {
        tokio::time::timeout_at(deadline, self.claim_loop(uids))
            .await
            .map_err(|_| IngestError::Timeout)?
    }

    async fn claim_loop(self: &Arc<Self>, uids: Vec<String>) -> Result<Claimed, IngestError> {
        loop {
            let gate = self.gate.lock().await;
            let (mut rx, sorted) = {
                let st = self.lock();
                // Subscribed under `state`, so no later bump is missed.
                let rx = self.changed.subscribe();
                (rx, sort(&st, &uids))
            };
            if sorted.busy {
                drop(gate);
                rx.changed().await.map_err(|_| IngestError::Unavailable)?;
                continue;
            }
            let seen = self
                .lookup
                .seen(&sorted.unknown)
                .await
                .map_err(|()| IngestError::Unavailable)?;
            let claimed = self.take(sorted, &seen);
            drop(gate);
            return Ok(claimed);
        }
    }

    /// Step 5: the store's seen uids become duplicates, every other unknown uid is claimed with
    /// one new cell. Synchronous: the only place claims are made.
    fn take(self: &Arc<Self>, sorted: Sorted, seen: &[String]) -> Claimed {
        let Sorted {
            mut dups, unknown, ..
        } = sorted;
        let seen: HashSet<&String> = seen.iter().collect();
        let cell = Cell::new();
        let mut held = Vec::new();
        let mut st = self.lock();
        for uid in unknown {
            if seen.contains(&uid) {
                self.remember(&mut st, &uid);
                dups.insert(uid);
            } else {
                st.pending.insert(uid.clone(), Arc::clone(&cell));
                held.push(uid);
            }
        }
        drop(st);
        let fresh = held.iter().cloned().collect();
        let guard = ClaimGuard {
            dedupe: Arc::clone(self),
            cell,
            uids: held,
            armed: true,
        };
        Claimed { fresh, dups, guard }
    }

    /// Puts a committed uid in the cache, evicting the oldest past `cap`.
    fn remember(&self, st: &mut State, uid: &str) {
        if self.cap == 0 || st.cache.contains(uid) {
            return;
        }
        st.cache.insert(uid.to_owned());
        st.order.push_back(uid.to_owned());
        while st.order.len() > self.cap {
            if let Some(old) = st.order.pop_front() {
                st.cache.remove(&old);
            }
        }
    }

    /// Frees one uid held by `cell` (a record turned into loss, or a request that gave up). The
    /// cell, and every other uid of its job, are untouched.
    pub(crate) fn release(&self, cell: &Arc<Cell>, uid: &str) {
        let mut st = self.lock();
        if st.pending.get(uid).is_some_and(|c| Arc::ptr_eq(c, cell)) {
            st.pending.remove(uid);
            self.bump();
        }
    }

    /// Ends a queued job with the writer's answer: every uid still held by `cell` leaves
    /// `pending` (into the cache when committed), then the outcome is published, once. Only the
    /// job's collector calls it.
    pub(crate) fn complete(&self, cell: &Arc<Cell>, uids: &[String], outcome: Outcome) {
        let mut st = self.lock();
        for uid in uids {
            if st.pending.get(uid).is_some_and(|c| Arc::ptr_eq(c, cell)) {
                st.pending.remove(uid);
                if matches!(outcome, Outcome::Committed(_)) {
                    self.remember(&mut st, uid);
                }
            }
        }
        self.bump();
        drop(st);
        cell.tx.send_if_modified(|o| {
            let first = *o == Outcome::Pending && outcome != Outcome::Pending;
            if first {
                *o = outcome;
            }
            first
        });
    }

    #[cfg(test)]
    pub(crate) fn cached(&self, uid: &str) -> bool {
        self.lock().cache.contains(uid)
    }

    #[cfg(test)]
    pub(crate) fn cache_len(&self) -> usize {
        self.lock().cache.len()
    }

    #[cfg(test)]
    pub(crate) fn holder(&self, uid: &str) -> Option<Arc<Cell>> {
        self.lock().pending.get(uid).cloned()
    }
}

/// Step 2: each uid is a duplicate (cached), busy (another request holds it) or unknown.
fn sort(st: &State, uids: &[String]) -> Sorted {
    let mut out = Sorted::default();
    for uid in uids {
        if st.cache.contains(uid) {
            out.dups.insert(uid.clone());
        } else if st.pending.contains_key(uid) {
            out.busy = true;
        } else {
            out.unknown.push(uid.clone());
        }
    }
    out
}

/// A request's claims until its job is queued. Dropped while armed, it releases every uid it
/// still holds; the cell is not completed (nobody else waits on it).
pub(crate) struct ClaimGuard {
    dedupe: Arc<Dedupe>,
    cell: Arc<Cell>,
    uids: Vec<String>,
    armed: bool,
}

impl ClaimGuard {
    /// Frees one uid (its record became loss); the job goes on.
    pub(crate) fn release(&mut self, uid: &str) {
        self.dedupe.release(&self.cell, uid);
        self.uids.retain(|u| u != uid);
    }

    /// The uids still held.
    pub(crate) fn uids(&self) -> &[String] {
        &self.uids
    }

    /// The job's outcome, as it changes.
    pub(crate) fn subscribe(&self) -> watch::Receiver<Outcome> {
        self.cell.subscribe()
    }

    /// Disarms the guard: the cell and the remaining uids pass to the collector.
    pub(crate) fn hand_over(mut self) -> (Arc<Cell>, Vec<String>) {
        self.armed = false;
        (Arc::clone(&self.cell), std::mem::take(&mut self.uids))
    }
}

impl Drop for ClaimGuard {
    fn drop(&mut self) {
        if self.armed {
            for uid in &self.uids {
                self.dedupe.release(&self.cell, uid);
            }
        }
    }
}

#[cfg(test)]
#[path = "dedupe_tests.rs"]
mod tests;
