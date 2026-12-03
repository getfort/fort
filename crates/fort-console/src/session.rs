//! In-memory sessions (design/17 §3.2, D9, CON-002, CON-008). A session is found by the SHA-256
//! of its cookie value, never by the value itself. Expiry, sign-out and eviction use only the
//! lock-free fields and the map lock, so no IdP call can delay them; the tokens sit behind their
//! own lock, which also makes refresh single-flight.

mod admit;
mod cap;
mod generation;
mod local;
pub(crate) use generation::UiGeneration;
pub(crate) use local::{Credential, LOCAL_RECHECK};

pub(crate) use admit::{Admitted, Forward, Refusal};

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use fort_authn::local::LocalAuth;
use fort_core::clock::Clock;
use fort_core::identity::PrincipalId;
use fort_core::ledger_payload::ConsoleLogoutReason;
use fort_core::time::{MonotonicInstant, TimestampMs};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::metrics::ConsoleMetrics;
use crate::rand::{b64, prefix8};
use crate::record::Recorder;
use crate::tokens::{TokenChecks, Verified};

/// The longest a deadline task sleeps before looking at the clock again.
const MAX_NAP: Duration = Duration::from_secs(1);

/// The tokens a session injects and refreshes. No `Debug`.
pub(crate) struct Tokens {
    pub(crate) bearer: Zeroizing<String>,
    pub(crate) id_token: Option<Zeroizing<String>>,
    pub(crate) refresh_token: Option<Zeroizing<String>>,
    pub(crate) bearer_expires_at: TimestampMs,
}

/// One session. No `Debug`: it holds tokens or a local handle, and the CSRF value.
pub(crate) struct Entry {
    pub(crate) id_sha256: [u8; 32],
    pub(crate) principal: PrincipalId,
    pub(crate) sub: String,
    pub(crate) display: String,
    pub(crate) csrf: Zeroizing<[u8; 32]>,
    pub(crate) ui_generation: UiGeneration,
    created: MonotonicInstant,
    created_ms: TimestampMs,
    /// Monotonic nanoseconds of the last admitted API call.
    last_seen: AtomicU64,
    last_seen_ms: AtomicI64,
    pub(crate) token: CancellationToken,
    pub(crate) cred: Credential,
}

impl Entry {
    /// Builds a session from a verified sign-in. It is not stored yet.
    pub(crate) fn new(
        id_sha256: [u8; 32],
        csrf: Zeroizing<[u8; 32]>,
        ui_generation: UiGeneration,
        v: Verified,
        clock: &dyn Clock,
    ) -> Self {
        let (mono, now) = (clock.monotonic(), clock.now());
        Self {
            id_sha256,
            principal: v.principal,
            sub: v.sub,
            display: v.display,
            csrf,
            ui_generation,
            created: mono,
            created_ms: now,
            last_seen: AtomicU64::new(mono.0),
            last_seen_ms: AtomicI64::new(now.as_millis()),
            token: CancellationToken::new(),
            cred: Credential::Oidc(tokio::sync::Mutex::new(Tokens {
                bearer: v.bearer,
                id_token: v.id_token,
                refresh_token: v.refresh_token,
                bearer_expires_at: v.bearer_expires_at,
            })),
        }
    }

    /// The first 8 hex characters of the id's SHA-256 (ledger and logs only).
    pub(crate) fn prefix(&self) -> String {
        prefix8(&self.id_sha256)
    }

    /// The CSRF token as the SPA receives it.
    pub(crate) fn csrf_text(&self) -> String {
        b64(self.csrf.as_ref())
    }

    fn touch(&self, clock: &dyn Clock) {
        self.last_seen.store(clock.monotonic().0, Ordering::Relaxed);
        self.last_seen_ms
            .store(clock.now().as_millis(), Ordering::Relaxed);
    }
}

/// Why a session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EndReason {
    Logout,
    Idle,
    Max,
    RefreshFailed,
    Rejected,
    Evicted,
}

impl EndReason {
    fn ledger(self) -> ConsoleLogoutReason {
        match self {
            Self::Logout => ConsoleLogoutReason::Logout,
            Self::Idle => ConsoleLogoutReason::Idle,
            Self::Max => ConsoleLogoutReason::Max,
            Self::RefreshFailed => ConsoleLogoutReason::RefreshFailed,
            Self::Rejected => ConsoleLogoutReason::Rejected,
            Self::Evicted => ConsoleLogoutReason::Evicted,
        }
    }
}

/// What `GET /auth/session` shows.
pub(crate) struct Info {
    pub(crate) session_generation: String,
    pub(crate) display: String,
    pub(crate) expires_at_ms: i64,
    pub(crate) idle_expires_at_ms: i64,
    pub(crate) csrf: String,
}

/// Limits and collaborators of the store.
pub(crate) struct StoreParts {
    pub(crate) idle: Duration,
    pub(crate) max: Duration,
    pub(crate) capacity: usize,
    /// `console.max_sessions_per_principal`.
    pub(crate) per_principal: usize,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) metrics: Arc<ConsoleMetrics>,
    pub(crate) recorder: Recorder,
    /// The OIDC token checks; `None` on a local-only console.
    pub(crate) checks: Option<Arc<TokenChecks>>,
    /// Local sign-in, when `auth.local.enabled`.
    pub(crate) local: Option<Arc<LocalAuth>>,
}

pub(crate) struct Inner {
    parts: StoreParts,
    map: Mutex<HashMap<[u8; 32], Arc<Entry>>>,
    #[cfg(test)]
    pub(crate) pause: Mutex<Option<Arc<admit::Pause>>>,
}

/// The sessions; clones share them.
#[derive(Clone)]
pub(crate) struct SessionStore(pub(crate) Arc<Inner>);

impl SessionStore {
    pub(crate) fn new(parts: StoreParts) -> Self {
        Self(Arc::new(Inner {
            parts,
            map: Mutex::new(HashMap::new()),
            #[cfg(test)]
            pause: Mutex::new(None),
        }))
    }

    fn map(&self) -> MutexGuard<'_, HashMap<[u8; 32], Arc<Entry>>> {
        self.0.map.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many sessions are live.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map().len()
    }

    /// The live session with this id hash.
    pub(crate) fn lookup(&self, id_sha256: &[u8; 32]) -> Option<Arc<Entry>> {
        self.map().get(id_sha256).cloned()
    }

    /// Whether `e` has run out at `now`, and why.
    fn expired(&self, e: &Entry, now: MonotonicInstant) -> Option<EndReason> {
        let p = &self.0.parts;
        if now.saturating_duration_since(e.created) > p.max {
            return Some(EndReason::Max);
        }
        let seen = MonotonicInstant(e.last_seen.load(Ordering::Relaxed));
        (now.saturating_duration_since(seen) > p.idle).then_some(EndReason::Idle)
    }

    /// Stores `e`, after sweeping expired sessions, ending the principal's own oldest session at
    /// their cap and, at capacity, the one seen least recently. Starts its deadline task.
    pub(crate) fn insert(&self, e: Arc<Entry>) {
        let now = self.0.parts.clock.monotonic();
        // One critical section: sweeping, eviction and the insert, so concurrent sign-ins can
        // never leave more than `max_sessions`.
        let (ended, n) = {
            let mut map = self.map();
            // Expired sessions, and any whose token fort-authn already cancelled (a revoked
            // local session), go first, so a dead entry never costs a live one its place.
            let expired: Vec<(Arc<Entry>, EndReason)> = map
                .values()
                .filter_map(|o| {
                    let why = self.expired(o, now);
                    let why = why.or_else(|| o.token.is_cancelled().then_some(EndReason::Rejected));
                    why.map(|why| (o.clone(), why))
                })
                .collect();
            let mut ended = Vec::new();
            for (old, why) in expired {
                if remove_locked(&mut map, &old) {
                    ended.push((old, why));
                }
            }
            // SPA-414: a principal at their cap loses their own oldest session, so the global
            // rule below only ever ends other people's sessions when the store is truly full.
            for old in cap::evict_own(&mut map, e.principal, self.0.parts.per_principal) {
                ended.push((old, EndReason::Evicted));
            }
            while map.len() >= self.0.parts.capacity {
                let oldest = map
                    .values()
                    .min_by_key(|o| o.last_seen.load(Ordering::Relaxed))
                    .cloned();
                let Some(oldest) = oldest else { break };
                remove_locked(&mut map, &oldest);
                tracing::info!(
                    sessions = map.len(),
                    "console session store full; oldest session ended"
                );
                ended.push((oldest, EndReason::Evicted));
            }
            map.insert(e.id_sha256, e.clone());
            (ended, map.len())
        };
        self.0.parts.metrics.set_sessions(n);
        for (old, why) in &ended {
            self.ended(old, *why);
        }
        tokio::spawn(deadline(Arc::downgrade(&self.0), e));
    }

    /// Ends `e` if it is still the stored session for its id: removes it, cancels its token
    /// (its streams end) and records `console_logout` best effort. `true` if this call ended it.
    pub(crate) fn end(&self, e: &Arc<Entry>, why: EndReason) -> bool {
        let (removed, n) = {
            let mut map = self.map();
            let removed = remove_locked(&mut map, e);
            (removed, map.len())
        };
        self.0.parts.metrics.set_sessions(n);
        if removed {
            self.ended(e, why);
        }
        removed
    }

    /// The log line and the best-effort ledger entry of a session that was just removed.
    fn ended(&self, e: &Entry, why: EndReason) {
        tracing::info!(session = %e.prefix(), reason = ?why, "console session ended");
        self.release_local(e);
        let recorder = &self.0.parts.recorder;
        recorder.logout(e.principal, e.ledger_ref(), why.ledger());
    }

    /// What `GET /auth/session` returns for `e`.
    pub(crate) fn info(&self, e: &Entry) -> Info {
        let p = &self.0.parts;
        let ms = |d: Duration| i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
        Info {
            session_generation: e.ui_generation.text(),
            display: e.display.clone(),
            expires_at_ms: e.created_ms.as_millis().saturating_add(ms(p.max)),
            idle_expires_at_ms: e
                .last_seen_ms
                .load(Ordering::Relaxed)
                .saturating_add(ms(p.idle)),
            csrf: e.csrf_text(),
        }
    }

    /// Whether `e` is live now (stored, not ended, not run out); a session that ran out is
    /// ended here.
    pub(crate) fn live(&self, e: &Arc<Entry>) -> bool {
        let now = self.0.parts.clock.monotonic();
        if let Some(why) = self.expired(e, now) {
            self.end(e, why);
            return false;
        }
        !e.token.is_cancelled()
            && self
                .lookup(&e.id_sha256)
                .is_some_and(|s| Arc::ptr_eq(&s, e))
    }
}

/// Removes `e` from `map` if it is the stored session for its id, and cancels its token either
/// way; `true` if it was removed. Called with the map lock held.
fn remove_locked(map: &mut HashMap<[u8; 32], Arc<Entry>>, e: &Arc<Entry>) -> bool {
    let ours = map.get(&e.id_sha256).is_some_and(|s| Arc::ptr_eq(s, e));
    if ours {
        map.remove(&e.id_sha256);
    }
    e.token.cancel();
    ours
}

/// Ends `e` at its idle or max deadline even when no request arrives (an open stream sends
/// none). Wakes at the deadline or within [`MAX_NAP`] and decides only from the injected clock.
async fn deadline(store: Weak<Inner>, e: Arc<Entry>) {
    let mut checked = None;
    loop {
        let Some(inner) = store.upgrade() else { return };
        let s = SessionStore(inner);
        let now = s.0.parts.clock.monotonic();
        if let Some(why) = s.expired(&e, now) {
            s.end(&e, why);
            return;
        }
        // A local entry is re-verified every LOCAL_RECHECK, so a revocation that bypassed
        // fort-authn still ends an open stream (CON-008).
        let due = checked
            .is_none_or(|at: MonotonicInstant| now.saturating_duration_since(at) >= LOCAL_RECHECK);
        if due {
            if matches!(s.verify_local(&e).await, Some(Err(()))) {
                return;
            }
            checked = Some(now);
        }
        let seen = MonotonicInstant(e.last_seen.load(Ordering::Relaxed));
        let p = &s.0.parts;
        let idle_left = p.idle.saturating_sub(now.saturating_duration_since(seen));
        let max_left = p
            .max
            .saturating_sub(now.saturating_duration_since(e.created));
        let nap = idle_left
            .min(max_left)
            .min(MAX_NAP)
            .max(Duration::from_millis(10));
        drop(s);
        tokio::select! {
            () = e.token.cancelled() => return,
            () = tokio::time::sleep(nap) => {}
        }
    }
}

/// Installs a pause point in `admit` (tests only).
#[cfg(test)]
pub(crate) fn admit_pause(store: &SessionStore) -> Arc<admit::Pause> {
    let p = Arc::new(admit::Pause::default());
    *store.0.pause.lock().unwrap_or_else(PoisonError::into_inner) = Some(p.clone());
    p
}

/// Removes the pause point (tests only).
#[cfg(test)]
pub(crate) fn clear_pause(store: &SessionStore) {
    *store.0.pause.lock().unwrap_or_else(PoisonError::into_inner) = None;
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
