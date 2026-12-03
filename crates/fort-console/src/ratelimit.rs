//! The per-peer rate limit on `/auth/login` (SPA-414, design/17 §3.1 step 3). Every request
//! stores a pending login, so every request counts, not only failures. One fixed 60-second
//! window per peer; an IPv6 peer is its /64, so a host cannot dodge the limit by rotating
//! addresses. At most [`MAX_PEERS`] peers are tracked; at the cap the peer whose window started
//! first is dropped (as `fort-authn`'s failed-authentication limit does).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fort_core::clock::Clock;
use fort_core::time::MonotonicInstant;

/// The length of one window.
const WINDOW: Duration = Duration::from_mins(1);
/// Most peers tracked at once.
pub(crate) const MAX_PEERS: usize = 10_000;

/// Who is counted: an IPv4 address, or the /64 of an IPv6 one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Peer {
    V4(Ipv4Addr),
    V6([u8; 8]),
}

impl Peer {
    fn of(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(a) => Self::V4(a),
            IpAddr::V6(a) => {
                let o = a.octets();
                Self::V6([o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]])
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Window {
    start: MonotonicInstant,
    count: u32,
}

/// `console.login_rate_limit` requests per minute per peer.
pub(crate) struct LoginLimiter {
    limit: u32,
    clock: Arc<dyn Clock>,
    peers: Mutex<HashMap<Peer, Window>>,
}

impl LoginLimiter {
    /// `limit` requests per minute (validated by the config, 5 to 1,000; 0 counts as 1).
    pub(crate) fn new(limit: u32, clock: Arc<dyn Clock>) -> Self {
        Self {
            limit: limit.max(1),
            clock,
            peers: Mutex::new(HashMap::new()),
        }
    }

    fn peers(&self) -> MutexGuard<'_, HashMap<Peer, Window>> {
        self.peers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts one request from `ip`. `Err(seconds)`: the peer is over its limit and should
    /// retry in that many seconds (at least 1); the refused request is not counted.
    pub(crate) fn admit(&self, ip: IpAddr) -> Result<(), u64> {
        let now = self.clock.monotonic();
        let key = Peer::of(ip);
        let mut peers = self.peers();
        if !peers.contains_key(&key) && peers.len() >= MAX_PEERS {
            let oldest = peers.iter().min_by_key(|(_, w)| w.start).map(|(k, _)| *k);
            if let Some(k) = oldest {
                peers.remove(&k);
            }
        }
        let w = peers.entry(key).or_insert(Window {
            start: now,
            count: 0,
        });
        let age = now.saturating_duration_since(w.start);
        if age >= WINDOW {
            *w = Window {
                start: now,
                count: 0,
            };
        }
        if w.count >= self.limit {
            let left = WINDOW.saturating_sub(now.saturating_duration_since(w.start));
            return Err(left.as_secs().saturating_add(1).clamp(1, 60));
        }
        w.count += 1;
        Ok(())
    }

    /// How many peers are tracked.
    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.peers().len()
    }
}

#[cfg(test)]
#[path = "ratelimit_tests.rs"]
mod tests;
