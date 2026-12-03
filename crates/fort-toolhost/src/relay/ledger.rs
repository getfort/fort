//! The relay's ledger records (design/10 §3.7, TLH-012, TLH-015).
//!
//! `relay_rejected` is one `system` record per reason per interval with the accumulated count. A
//! record the ledger cannot take keeps its count pending, and the next flush retries it with
//! whatever arrived meanwhile, so nothing is lost while the ledger is full and memory stays one
//! counter per reason.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use fort_core::TimestampMs;
use fort_core::ids::{AgentId, DecisionId, SandboxId};
use fort_core::ledger::{Actor, DecisionSink, LedgerError, LedgerRecord, StreamRef};
use fort_core::ledger_payload::{
    EntryBody, RelayRejected, RelayRejection, RelayUnavailable, ToolCallResult,
};
use fort_core::policy_ir::ServerName;

struct Pending {
    count: u32,
    sandbox_id: Option<String>,
    since: TimestampMs,
}

pub(crate) struct Rejections {
    interval: Duration,
    sink: Arc<dyn DecisionSink>,
    pending: Mutex<BTreeMap<RelayRejection, Pending>>,
    /// One warning per outage.
    warned: AtomicBool,
}

impl Rejections {
    pub fn new(interval: Duration, sink: Arc<dyn DecisionSink>) -> Self {
        Self {
            interval,
            sink,
            pending: Mutex::new(BTreeMap::new()),
            warned: AtomicBool::new(false),
        }
    }

    /// Counts one rejection; `sid` only from verified claims (a replay).
    pub fn reject(&self, reason: RelayRejection, sid: Option<&SandboxId>, now: TimestampMs) {
        let mut p = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let e = p.entry(reason).or_insert(Pending {
            count: 0,
            sandbox_id: None,
            since: now,
        });
        e.count = e.count.saturating_add(1);
        if e.sandbox_id.is_none() {
            e.sandbox_id = sid.map(|s| s.as_str().to_owned());
        }
    }

    /// Writes one record per reason whose window has passed; a failed write stays pending.
    pub fn flush(&self, now: TimestampMs) {
        self.write(now, false);
    }

    /// At shutdown: every pending count, whatever its window.
    pub fn flush_all(&self, now: TimestampMs) {
        self.write(now, true);
    }

    fn write(&self, now: TimestampMs, all: bool) {
        let mut p = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let due: Vec<RelayRejection> = p
            .iter()
            .filter(|(_, e)| all || now >= e.since.saturating_add(self.interval))
            .map(|(r, _)| *r)
            .collect();
        for reason in due {
            let Some(e) = p.get(&reason) else { continue };
            let body = EntryBody::RelayRejected(RelayRejected {
                reason,
                sandbox_id: e.sandbox_id.clone(),
                count: e.count,
            });
            let written =
                LedgerRecord::new(StreamRef::System, now, Actor::Runtime {}, None, body, None)
                    .ok()
                    .is_some_and(|rec| self.sink.try_record(rec).is_ok());
            if written {
                p.remove(&reason);
                self.warned.store(false, Ordering::Relaxed);
            } else if !self.warned.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    ?reason,
                    "relay_rejected not recorded yet; the count is kept"
                );
            }
        }
    }
}

/// One forwarded request's result, for its agent's stream.
pub(crate) struct ResultFacts {
    pub agent: AgentId,
    pub decision_id: DecisionId,
    pub server: ServerName,
    pub method: String,
    pub status: u16,
    pub duration: Duration,
    pub req_bytes: u64,
    pub resp_bytes: u64,
    pub rev: u32,
}

pub(crate) fn result_record(f: ResultFacts, now: TimestampMs) -> Result<LedgerRecord, LedgerError> {
    let clamp = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
    let body = EntryBody::ToolCallResult(ToolCallResult {
        decision_id: f.decision_id,
        server: f.server,
        method: f.method,
        status: f.status,
        duration_ms: u32::try_from(f.duration.as_millis()).unwrap_or(u32::MAX),
        req_bytes: clamp(f.req_bytes),
        resp_bytes: clamp(f.resp_bytes),
        rev: f.rev,
    });
    LedgerRecord::new(
        StreamRef::Agent(f.agent),
        now,
        Actor::Runtime {},
        None,
        body,
        None,
    )
}

/// `relay_unavailable`, once per outage.
pub(crate) fn unavailable(sink: &dyn DecisionSink, cause: &str, now: TimestampMs) {
    let body = EntryBody::RelayUnavailable(RelayUnavailable {
        cause: cause.to_owned(),
    });
    let rec = LedgerRecord::new(StreamRef::System, now, Actor::System {}, None, body, None);
    if rec.ok().is_none_or(|r| sink.try_record(r).is_err()) {
        tracing::warn!(cause, "relay_unavailable not recorded");
    }
}
