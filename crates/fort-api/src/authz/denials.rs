//! Denial evidence (design/06 §2.6): every denial is counted in `fort_authz_denied_total`; the
//! first `api.access_denied_ledger_per_minute` per principal per minute become `system`
//! `api_access_denied` entries with `count: 1`, and the rest one summary per principal per
//! minute. The request is already refused, so a ledger that cannot take an entry changes
//! nothing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_core::identity::{AuthVia, Caller, CallerPrincipal, Permission};
use fort_core::ledger::payload::{ApiAccessDenied, EntryBody};
use fort_core::ledger::{Actor, DecisionSink, LedgerRecord, StreamRef};
use fort_core::{ActorRef, Clock, PrincipalId, TimestampMs};

use crate::services::http::ApiMetrics;

/// A window's length.
const WINDOW: Duration = Duration::from_mins(1);
/// At most this many principals are tracked; the oldest window is flushed first.
const MAX_WINDOWS: usize = 10_000;

/// One denial, as recorded.
#[derive(Clone, Debug)]
struct Denied {
    rpc: String,
    permission: String,
    scope: String,
}

struct Window {
    start: TimestampMs,
    principal_id: Option<PrincipalId>,
    actor: ActorRef,
    written: u32,
    suppressed: u32,
    last: Denied,
}

/// Counts denials and writes their ledger entries.
pub struct DenialLog {
    sink: Arc<dyn DecisionSink>,
    clock: Arc<dyn Clock>,
    per_minute: u32,
    metrics: Arc<ApiMetrics>,
    windows: Mutex<HashMap<ActorRef, Window>>,
}

impl std::fmt::Debug for DenialLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DenialLog")
            .field("per_minute", &self.per_minute)
            .finish_non_exhaustive()
    }
}

/// The caller as the ledger names it.
fn actor_of(caller: &Caller) -> (Option<PrincipalId>, ActorRef) {
    match (caller.principal, &caller.via) {
        (CallerPrincipal::Principal { id, .. }, _) => (Some(id), ActorRef::principal(id)),
        (CallerPrincipal::BreakGlass, AuthVia::BreakGlass { uid, .. }) => {
            (None, ActorRef::break_glass(*uid))
        }
        (CallerPrincipal::BreakGlass, _) => (None, ActorRef::break_glass(0)),
    }
}

impl DenialLog {
    /// A log writing to `sink`, `per_minute` entries per principal per minute.
    pub fn new(
        sink: Arc<dyn DecisionSink>,
        clock: Arc<dyn Clock>,
        per_minute: u32,
        metrics: Arc<ApiMetrics>,
    ) -> Self {
        Self {
            sink,
            clock,
            per_minute,
            metrics,
            windows: Mutex::new(HashMap::new()),
        }
    }

    /// Records one denial of `perm` at `scope` (`global` | `project:<id>`) for `rpc`.
    pub fn record(&self, caller: &Caller, rpc: &str, perm: Permission, scope: &str) {
        self.metrics.denied(perm);
        let now = self.clock.now();
        let (principal_id, actor) = actor_of(caller);
        let denied = Denied {
            rpc: rpc.to_owned(),
            permission: perm.as_str().to_owned(),
            scope: scope.to_owned(),
        };
        let mut out = Vec::new();
        if let Ok(mut windows) = self.windows.lock() {
            if let Some(w) = windows.get(&actor)
                && now.duration_since(w.start).unwrap_or_default() >= WINDOW
                && let Some(old) = windows.remove(&actor)
            {
                out.extend(summary(&old));
            }
            if !windows.contains_key(&actor) && windows.len() >= MAX_WINDOWS {
                out.extend(evict_oldest(&mut windows));
            }
            let w = windows.entry(actor.clone()).or_insert_with(|| Window {
                start: now,
                principal_id,
                actor,
                written: 0,
                suppressed: 0,
                last: denied.clone(),
            });
            if w.written < self.per_minute {
                w.written += 1;
                out.push((w.principal_id, w.actor.clone(), denied, 1));
            } else {
                w.suppressed += 1;
                w.last = denied;
            }
        }
        self.write(now, out);
    }

    /// Writes the summary of every window that has closed; drops closed windows.
    pub fn flush(&self) {
        let now = self.clock.now();
        let mut out = Vec::new();
        if let Ok(mut windows) = self.windows.lock() {
            windows.retain(|_, w| {
                let open = now.duration_since(w.start).unwrap_or_default() < WINDOW;
                if !open {
                    out.extend(summary(w));
                }
                open
            });
        }
        self.write(now, out);
    }

    /// Writes the summary of every window, the open ones too, and drops them all: the last flush
    /// at shutdown, so no suppressed denial is lost when fortd stops.
    pub fn flush_all(&self) {
        let now = self.clock.now();
        let mut out = Vec::new();
        if let Ok(mut windows) = self.windows.lock() {
            out.extend(windows.drain().filter_map(|(_, w)| summary(&w)));
        }
        self.write(now, out);
    }

    fn write(&self, now: TimestampMs, out: Vec<Entry>) {
        for (principal_id, actor, d, count) in out {
            let body = EntryBody::ApiAccessDenied(ApiAccessDenied {
                principal_id,
                actor,
                rpc: d.rpc,
                permission: d.permission,
                scope: d.scope,
                count,
            });
            let rec = LedgerRecord::new(StreamRef::System, now, Actor::System {}, None, body, None);
            // The request is already refused; an entry the ledger cannot take is only logged.
            if rec
                .map_err(drop)
                .and_then(|r| self.sink.try_record(r).map_err(drop))
                .is_err()
            {
                tracing::debug!("api_access_denied not recorded");
            }
        }
    }
}

type Entry = (Option<PrincipalId>, ActorRef, Denied, u32);

fn summary(w: &Window) -> Option<Entry> {
    (w.suppressed > 0).then(|| {
        (
            w.principal_id,
            w.actor.clone(),
            w.last.clone(),
            w.suppressed,
        )
    })
}

fn evict_oldest(windows: &mut HashMap<ActorRef, Window>) -> Option<Entry> {
    let oldest = windows
        .iter()
        .min_by_key(|(_, w)| w.start)
        .map(|(k, _)| k.clone())?;
    windows.remove(&oldest).and_then(|w| summary(&w))
}

#[cfg(test)]
#[path = "denials_tests.rs"]
mod tests;
