//! Bounded, expiring CSRF contexts for the local pages (design/18 §6): a pre-sign-in context
//! lasts ten minutes and is used once; a setup context lasts as long as its ticket. Keys are
//! cookie SHA-256s, so a cookie value is never held. At the cap the oldest is dropped.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fort_core::clock::Clock;
use fort_core::time::MonotonicInstant;
use zeroize::Zeroizing;

struct Context {
    csrf: Zeroizing<[u8; 32]>,
    label: String,
    created: MonotonicInstant,
    until: MonotonicInstant,
}

/// One map of contexts.
pub(crate) struct Contexts {
    cap: usize,
    clock: Arc<dyn Clock>,
    map: Mutex<HashMap<[u8; 32], Context>>,
}

impl Contexts {
    pub(crate) fn new(cap: usize, clock: Arc<dyn Clock>) -> Self {
        Self {
            cap: cap.max(1),
            clock,
            map: Mutex::new(HashMap::new()),
        }
    }

    fn map(&self) -> MutexGuard<'_, HashMap<[u8; 32], Context>> {
        self.map.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stores `csrf` under `key` for `ttl`, after sweeping expired ones and, at the cap,
    /// dropping the oldest.
    pub(crate) fn put(
        &self,
        key: [u8; 32],
        csrf: Zeroizing<[u8; 32]>,
        label: String,
        ttl: Duration,
    ) {
        let now = self.clock.monotonic();
        let mut map = self.map();
        map.retain(|_, c| now < c.until);
        if map.len() >= self.cap
            && let Some(k) = map.iter().min_by_key(|(_, c)| c.created).map(|(k, _)| *k)
        {
            map.remove(&k);
        }
        map.insert(
            key,
            Context {
                csrf,
                label,
                created: now,
                until: now.saturating_add(ttl),
            },
        );
    }

    /// The live context's CSRF token and label at `key`.
    pub(crate) fn get(&self, key: &[u8; 32]) -> Option<(Zeroizing<[u8; 32]>, String)> {
        let now = self.clock.monotonic();
        self.map()
            .get(key)
            .filter(|c| now < c.until)
            .map(|c| (c.csrf.clone(), c.label.clone()))
    }

    /// Removes and returns the live context's CSRF token and label at `key` (one use).
    pub(crate) fn take_labelled(&self, key: &[u8; 32]) -> Option<(Zeroizing<[u8; 32]>, String)> {
        let now = self.clock.monotonic();
        self.map()
            .remove(key)
            .filter(|c| now < c.until)
            .map(|c| (c.csrf, c.label))
    }

    /// Drops the context at `key`.
    pub(crate) fn remove(&self, key: &[u8; 32]) {
        self.map().remove(key);
    }
}
