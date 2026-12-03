//! Attempt budgets for local sign-in, setup and password change (design/18 §2, AUTH-018), each
//! charged before any hash: per source address and per account, in fixed 60 s windows, closed
//! for the cooldown once spent. Both maps are capped; at the cap the eviction rule of
//! [`crate::ratelimit`] applies, so a flood of other keys never drops a closed budget while an
//! open one exists (SPA-344). No account is locked for good by public failures.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fort_core::clock::Clock;
use fort_core::time::MonotonicInstant;

use crate::ratelimit::{Window, evict_one};

const WINDOW: Duration = Duration::from_mins(1);
/// Most keys tracked per map.
pub(crate) const MAX_KEYS: usize = 10_000;

/// The budget key of a peer: IPv4 (v4-mapped IPv6 included) by exact address, IPv6 by /64, so
/// a dual-stack listener never puts every IPv4 client in one bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Source {
    V4(std::net::Ipv4Addr),
    V6Prefix(u64),
}

impl Source {
    pub(crate) fn of(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => Self::V6Prefix(prefix64(v6)),
        }
    }
}

fn prefix64(v6: Ipv6Addr) -> u64 {
    let s = v6.segments();
    (u64::from(s[0]) << 48) | (u64::from(s[1]) << 32) | (u64::from(s[2]) << 16) | u64::from(s[3])
}

/// One map of budgets.
struct Budget<K> {
    limit: u32,
    windows: Mutex<HashMap<K, Window>>,
}

impl<K: Clone + Eq + Hash> Budget<K> {
    fn new(limit: u32) -> Self {
        Self {
            limit: limit.max(1),
            windows: Mutex::new(HashMap::new()),
        }
    }

    fn windows(&self) -> MutexGuard<'_, HashMap<K, Window>> {
        self.windows.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Charges one attempt; false if the budget is closed or this attempt spends it past the
    /// limit (which closes it for `cooldown`).
    fn charge(&self, key: &K, now: MonotonicInstant, cooldown: Duration) -> bool {
        let mut map = self.windows();
        if !map.contains_key(key) && map.len() >= MAX_KEYS {
            evict_one(&mut map, now);
        }
        let fresh = |locked_until| Window {
            start: now,
            failures: 0,
            locked_until,
        };
        let w = map.entry(key.clone()).or_insert(fresh(None));
        if w.locked_until.is_some_and(|until| now < until) {
            return false;
        }
        if now.saturating_duration_since(w.start) >= WINDOW {
            *w = fresh(None);
        }
        w.failures = w.failures.saturating_add(1);
        if w.failures > self.limit {
            w.locked_until = Some(now.saturating_add(cooldown));
            return false;
        }
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.windows().len()
    }
}

/// The per-source and per-account budgets.
pub(crate) struct Budgets {
    clock: Arc<dyn Clock>,
    cooldown: Duration,
    sources: Budget<Source>,
    accounts: Budget<String>,
}

impl Budgets {
    pub(crate) fn new(
        clock: Arc<dyn Clock>,
        source_per_minute: u32,
        account_per_minute: u32,
        cooldown: Duration,
    ) -> Self {
        Self {
            clock,
            cooldown,
            sources: Budget::new(source_per_minute),
            accounts: Budget::new(account_per_minute),
        }
    }

    /// Charges the source, then the account (the username text, known or not). False if
    /// either refuses; both are charged either way, so rotating one never resets the other.
    pub(crate) fn charge(&self, source: IpAddr, account: &str) -> bool {
        let now = self.clock.monotonic();
        let by_source = self.sources.charge(&Source::of(source), now, self.cooldown);
        let by_account = self
            .accounts
            .charge(&account.to_owned(), now, self.cooldown);
        by_source && by_account
    }

    /// Keys held (tests check the bound).
    #[cfg(test)]
    pub(crate) fn held(&self) -> (usize, usize) {
        (self.sources.len(), self.accounts.len())
    }
}
