//! `request_id`s of `ToolService`'s writes (design/06: a write's `request_id` is idempotent for
//! 24 h): `RestartTool` holds the tool server, `PutToolSecret` what it writes. An id is held for
//! its target before the write is sent, so concurrent duplicates never both write; a duplicate
//! answers only once the first call has settled, with its result. Only expired ids are dropped,
//! so a full record refuses new ids rather than forget one.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use fort_core::runtime::OpId;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::error::ApiError;

/// This many ids, each for this long.
const REQUESTS: usize = 10_000;
const REQUEST_TTL: Duration = Duration::from_hours(24);

/// A write's result once it is known.
type Settled<R> = Option<Result<R, ApiError>>;

/// Settles one held id (the first call's side).
pub(crate) struct Done<R>(watch::Sender<Settled<R>>);

impl<R> Done<R> {
    /// Hands `r` to every duplicate waiting on this id.
    pub(crate) fn settle(&self, r: Result<R, ApiError>) {
        self.0.send_replace(Some(r));
    }
}

/// Waits for a held id's result (a duplicate's side).
pub(crate) struct Outcome<R>(watch::Receiver<Settled<R>>);

impl<R: Clone> Outcome<R> {
    /// The first call's result; a call that ended without settling is `Internal`.
    pub(crate) async fn settled(mut self) -> Result<R, ApiError> {
        match self.0.wait_for(Option::is_some).await {
            Ok(r) => r.clone().unwrap_or(Err(ApiError::Internal)),
            Err(_) => Err(ApiError::Internal),
        }
    }
}

/// What [`Requests::reserve`] found.
pub(crate) enum Reserved<R> {
    /// A new id, now held for this target.
    New(Done<R>),
    /// This id already wrote (or is writing) this target.
    Repeat(Outcome<R>),
    /// This id was used for another target.
    Mismatch,
    /// Every slot holds an unexpired id: none is dropped before its 24 h, so a new one waits.
    Full,
}

struct Held<T, R> {
    target: T,
    at: Instant,
    outcome: watch::Receiver<Settled<R>>,
}

/// `request_id` → what it holds, and the ids in arrival order.
type Seen<T, R> = (HashMap<OpId, Held<T, R>>, VecDeque<OpId>);

/// The record.
pub(crate) struct Requests<T, R>(Mutex<Seen<T, R>>);

impl<T, R> Default for Requests<T, R> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<T: PartialEq, R> Requests<T, R> {
    /// Holds `id` for `target` unless an unexpired request already holds it, in one step.
    pub(crate) fn reserve(&self, id: OpId, target: T) -> Reserved<R> {
        let mut g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (map, order) = &mut *g;
        while let Some(old) = order.front().copied() {
            let expired = map.get(&old).is_none_or(|h| h.at.elapsed() >= REQUEST_TTL);
            if !expired {
                break;
            }
            map.remove(&old);
            order.pop_front();
        }
        match map.get(&id) {
            Some(h) if h.target == target => Reserved::Repeat(Outcome(h.outcome.clone())),
            Some(_) => Reserved::Mismatch,
            None if map.len() >= REQUESTS => Reserved::Full,
            None => {
                let (tx, outcome) = watch::channel(None);
                let at = Instant::now();
                map.insert(
                    id,
                    Held {
                        target,
                        at,
                        outcome,
                    },
                );
                order.push_back(id);
                Reserved::New(Done(tx))
            }
        }
    }

    /// Ids held, as the eviction order counts them.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .len()
    }

    /// Releases `id` after a write that did not happen, so the client may retry it.
    pub(crate) fn forget(&self, id: &OpId) {
        let mut g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (map, order) = &mut *g;
        map.remove(id);
        order.retain(|held| held != id);
    }
}
