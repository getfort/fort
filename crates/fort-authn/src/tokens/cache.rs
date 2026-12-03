//! The verified-token cache (design/05 §2.4): HMAC-SHA256(pepper, token) → ids and expiry, 300 s,
//! 4,096 entries, LRU. Every eviction bumps an epoch; a verification inserts only if the epoch it
//! read before its lookup is unchanged, so it cannot re-cache a just-revoked token (AUTH-007).

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use fort_core::PrincipalId;
use fort_core::identity::TokenId;
use fort_core::time::TimestampMs;

const TTL: Duration = Duration::from_mins(5);
const CAPACITY: usize = 4096;

type Key = [u8; 32];

/// One verified token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) token_id: TokenId,
    pub(crate) principal_id: PrincipalId,
    pub(crate) expires_at: TimestampMs,
    pub(crate) inserted_at: TimestampMs,
}

impl Entry {
    /// Past its 300 s, past the token's expiry, or inserted "after" `now` (a clock step back).
    fn stale(&self, now: TimestampMs) -> bool {
        self.expires_at <= now
            || now
                .duration_since(self.inserted_at)
                .is_none_or(|age| age >= TTL)
    }
}

/// The cache. Callers hold it behind one `std::sync::Mutex`, never across an await. The LRU
/// order is a map from a use counter to the key, so a hit or an insert costs O(log n), never a
/// scan of every key under the lock (SPA-344).
#[derive(Debug, Default)]
pub(crate) struct VerifiedCache {
    map: HashMap<Key, (Entry, u64)>,
    /// Least recently inserted or used first.
    order: BTreeMap<u64, Key>,
    seq: u64,
    epoch: u64,
    /// `order` entries visited or changed so far (tests bound the work per operation).
    pub(crate) touched: usize,
}

impl VerifiedCache {
    /// The eviction epoch, read before a verification's store lookup.
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    fn touch(&mut self, n: usize) {
        self.touched = self.touched.wrapping_add(n);
    }

    /// Moves `key` (now at `old`, if anywhere) to the back.
    fn move_to_back(&mut self, key: Key, old: Option<u64>) -> u64 {
        if let Some(old) = old {
            self.order.remove(&old);
            self.touch(1);
        }
        self.seq = self.seq.wrapping_add(1);
        self.order.insert(self.seq, key);
        self.touch(1);
        self.seq
    }

    /// The live entry for `key`; a stale one is removed and misses. A hit moves to the back.
    pub(crate) fn get(&mut self, key: &Key, now: TimestampMs) -> Option<Entry> {
        let (entry, at) = self.map.get(key).cloned()?;
        if entry.stale(now) {
            self.map.remove(key);
            self.order.remove(&at);
            self.touch(1);
            return None;
        }
        let seq = self.move_to_back(*key, Some(at));
        if let Some(slot) = self.map.get_mut(key) {
            slot.1 = seq;
        }
        Some(entry)
    }

    /// Inserts unless an eviction happened since `seen_epoch`; past capacity the front goes.
    pub(crate) fn insert(&mut self, key: Key, entry: Entry, seen_epoch: u64) {
        if self.epoch != seen_epoch {
            return;
        }
        let old = self.map.get(&key).map(|(_, at)| *at);
        let seq = self.move_to_back(key, old);
        self.map.insert(key, (entry, seq));
        while self.map.len() > CAPACITY {
            let Some((_, front)) = self.order.pop_first() else {
                break;
            };
            self.touch(1);
            self.map.remove(&front);
        }
    }

    /// Removes every entry of token `id`.
    pub(crate) fn evict_token(&mut self, id: &TokenId) {
        self.evict(|e| &e.token_id == id);
    }

    /// Removes every entry of principal `id` (disabled or deleted).
    pub(crate) fn evict_principal(&mut self, id: &PrincipalId) {
        self.evict(|e| &e.principal_id == id);
    }

    fn evict(&mut self, hit: impl Fn(&Entry) -> bool) {
        let gone: Vec<u64> = self
            .map
            .values()
            .filter(|(e, _)| hit(e))
            .map(|(_, at)| *at)
            .collect();
        self.map.retain(|_, (e, _)| !hit(e));
        for at in &gone {
            self.order.remove(at);
        }
        self.touch(gone.len());
        self.epoch = self.epoch.wrapping_add(1);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
#[path = "cache_tests.rs"]
mod tests;
