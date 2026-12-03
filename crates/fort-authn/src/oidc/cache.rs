//! Recently verified callers, for a state.db outage (design/05 §4: "cached verified tokens keep
//! working for ≤ 300 s"). An entry maps the SHA-256 of one exact token to the principal the
//! store last resolved it to, and is good until the earlier of the token's `exp` and 300 s after
//! that store lookup. It is read only when the store is unavailable, after the token itself has
//! passed every check; a disabled principal's entries are dropped and never re-added by a lookup
//! that started before the disable.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use fort_core::identity::PrincipalId;
use fort_core::time::{MonotonicInstant, TimestampMs};
use sha2::{Digest, Sha256};

/// How long after the last successful store lookup an entry may be used.
pub(crate) const MAX_STALE: Duration = Duration::from_mins(5);
/// Most entries, and most remembered disables.
const CAPACITY: usize = 4096;

/// The cache key: SHA-256 of the token. The token itself is never kept.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct TokenKey([u8; 32]);

impl TokenKey {
    pub(crate) fn of(token: &str) -> Self {
        Self(Sha256::digest(token.as_bytes()).into())
    }
}

#[derive(Clone, Copy)]
struct Entry {
    principal: PrincipalId,
    /// The token's `exp`.
    exp: TimestampMs,
    /// 300 s after the store lookup, on the monotonic clock (a wall-clock step cannot stretch it).
    fresh_until: MonotonicInstant,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<TokenKey, Entry>,
    /// The epoch at which each principal was last forgotten.
    forgotten: HashMap<PrincipalId, u64>,
    /// Bumped by every [`VerifiedCache::forget`].
    epoch: u64,
    /// The epoch of the newest disable marker evicted: a lookup that started before it might
    /// predate that disable, so it is not remembered.
    floor: u64,
}

/// See the module docs. A poisoned lock reads as empty and remembers nothing (fail closed).
#[derive(Default)]
pub(crate) struct VerifiedCache {
    inner: Mutex<Inner>,
}

/// A store lookup in flight: remembers the epoch it started at.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Lookup(u64);

impl VerifiedCache {
    /// Call before the store lookup whose result [`Self::remember`] will record.
    pub(crate) fn begin(&self) -> Lookup {
        Lookup(self.inner.lock().map_or(u64::MAX, |i| i.epoch))
    }

    /// Records a successful store lookup that started at `started`, unless the principal was
    /// forgotten since.
    pub(crate) fn remember(
        &self,
        key: TokenKey,
        principal: PrincipalId,
        exp: TimestampMs,
        now: MonotonicInstant,
        started: Lookup,
    ) {
        let Ok(mut i) = self.inner.lock() else {
            return;
        };
        if started.0 == u64::MAX
            || started.0 < i.floor
            || i.forgotten.get(&principal).is_some_and(|&e| e > started.0)
        {
            return;
        }
        if i.entries.len() >= CAPACITY && !i.entries.contains_key(&key) {
            evict(&mut i.entries, now);
        }
        let fresh_until = now.saturating_add(MAX_STALE);
        i.entries.insert(
            key,
            Entry {
                principal,
                exp,
                fresh_until,
            },
        );
    }

    /// The principal for `key` if its entry is still good at `wall` / `now`.
    pub(crate) fn get(
        &self,
        key: TokenKey,
        wall: TimestampMs,
        now: MonotonicInstant,
    ) -> Option<PrincipalId> {
        let mut i = self.inner.lock().ok()?;
        let e = *i.entries.get(&key)?;
        if wall < e.exp && now < e.fresh_until {
            Some(e.principal)
        } else {
            i.entries.remove(&key);
            None
        }
    }

    /// Drops every entry of `principal` and keeps lookups already in flight from re-adding one.
    pub(crate) fn forget(&self, principal: PrincipalId) {
        let Ok(mut i) = self.inner.lock() else {
            return;
        };
        i.epoch = i.epoch.saturating_add(1);
        let epoch = i.epoch;
        i.entries.retain(|_, e| e.principal != principal);
        if i.forgotten.len() >= CAPACITY && !i.forgotten.contains_key(&principal) {
            // Drop the oldest disable marker, and stop remembering any lookup that started
            // before it (one may still be in flight).
            if let Some((p, e)) = i
                .forgotten
                .iter()
                .min_by_key(|(_, e)| **e)
                .map(|(p, e)| (*p, *e))
            {
                i.forgotten.remove(&p);
                i.floor = i.floor.max(e);
            }
        }
        i.forgotten.insert(principal, epoch);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.lock().map_or(0, |i| i.entries.len())
    }
}

/// Makes room for one entry: expired ones first, else the one that goes stale soonest.
fn evict(entries: &mut HashMap<TokenKey, Entry>, now: MonotonicInstant) {
    entries.retain(|_, e| now < e.fresh_until);
    if entries.len() >= CAPACITY
        && let Some(k) = entries
            .iter()
            .min_by_key(|(_, e)| e.fresh_until)
            .map(|(k, _)| *k)
    {
        entries.remove(&k);
    }
}

#[cfg(test)]
#[path = "cache_tests.rs"]
mod tests;
