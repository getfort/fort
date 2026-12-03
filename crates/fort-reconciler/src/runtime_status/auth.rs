//! The `gateway_extension_auth` degraded state (design/06 §3.16): entered after
//! [`super::ENTER_AFTER`] consecutive denials, left on a validated result or by the quiet exit.

use fort_core::TimestampMs;
use fort_core::ledger::U53;
use fort_core::ledger::payload::{DegradedReason, EntryBody, RuntimeDegraded, RuntimeRecovered};

use super::{Auth, Delayed, ENTER_AFTER, HELD_COUNTS_FOR, QUIET_FOR, RuntimeStatus, Seen};
use crate::model::AuthExit;

impl RuntimeStatus {
    /// One interceptor-bound write's result; returns the entry to append, if the state changed.
    pub(crate) fn observe_write(&self, seen: Seen) -> Option<EntryBody> {
        let now = self.clock.now();
        let mut s = self.lock();
        let a = &mut s.auth;
        match seen {
            Seen::Neutral => None,
            Seen::AuthDenied => {
                a.last_denial = Some(now);
                a.quiet_since = None;
                if a.streak == 0 {
                    a.streak_since = Some(now);
                }
                a.streak = a.streak.saturating_add(1);
                if a.degraded_since.is_some() || a.streak < ENTER_AFTER {
                    return None;
                }
                let since = a.streak_since.unwrap_or(now);
                a.degraded_since = Some(since);
                a.exit = None;
                a.held.clear();
                a.current.clear();
                a.restarted.clear();
                tracing::error!(
                    count = a.streak,
                    "gateway extension auth degraded: writes are denied"
                );
                Some(EntryBody::RuntimeDegraded(RuntimeDegraded {
                    reason: DegradedReason::GatewayExtensionAuth,
                    since: ms(since),
                    count: a.streak,
                }))
            }
            Seen::Validated => {
                a.streak = 0;
                a.streak_since = None;
                leave(a, now, true)
            }
        }
    }

    /// The quiet exit (§3.16): while degraded, once nothing has been delayed and no denial has
    /// arrived for [`QUIET_FOR`], the state ends with `confirmed: false`. `delayed` is `None` when
    /// it could not be read, which counts as delayed (stay degraded).
    pub(crate) fn quiet_tick(&self, delayed: Option<Delayed>) -> Option<EntryBody> {
        let now = self.clock.now();
        let mut s = self.lock();
        let a = &mut s.auth;
        a.degraded_since.as_ref()?;
        let held = a
            .current
            .values()
            .filter_map(|id| a.held.get(id))
            .any(|t| now.duration_since(*t).is_none_or(|d| d < HELD_COUNTS_FOR));
        let busy = delayed.is_none_or(|d| d.agents_denied || d.ops_open);
        if held || busy {
            a.quiet_since = None;
            return None;
        }
        let from = *a.quiet_since.get_or_insert(now);
        let denial_quiet = a
            .last_denial
            .is_none_or(|t| now.duration_since(t).is_some_and(|d| d >= QUIET_FOR));
        let quiet = now.duration_since(from).is_some_and(|d| d >= QUIET_FOR);
        if quiet && denial_quiet {
            a.streak = 0;
            return leave(a, now, false);
        }
        None
    }
}

/// Ends the degraded state, if it is on.
fn leave(a: &mut Auth, now: TimestampMs, confirmed: bool) -> Option<EntryBody> {
    let since = a.degraded_since.take()?;
    a.exit = Some(AuthExit { confirmed, at: now });
    a.quiet_since = None;
    let duration = now.duration_since(since).unwrap_or_default();
    let duration_ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
    Some(EntryBody::RuntimeRecovered(RuntimeRecovered {
        reason: DegradedReason::GatewayExtensionAuth,
        since: ms(since),
        duration_ms: U53::new(duration_ms).unwrap_or(U53::from(u32::MAX)),
        confirmed,
    }))
}

/// A timestamp as ledger ms.
fn ms(t: TimestampMs) -> U53 {
    u64::try_from(t.as_millis())
        .ok()
        .and_then(|n| U53::new(n).ok())
        .unwrap_or(U53::from(0_u32))
}
