//! The console's Prometheus metrics (design/17 §2.3) and the rate-limited refusal log
//! (§3.3 step 2). Labels are fixed strings only, never request data.

use std::fmt::Write as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use fort_core::MonotonicInstant;

/// Why the guard refused a request (`fort_console_rejected_total{reason}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejected {
    /// The `Origin` header is missing or not the console's origin.
    Origin,
    /// The `x-fort-csrf` header is missing or wrong.
    Csrf,
    /// No session cookie, or one for no live session.
    NoSession,
    /// The session ran out (idle, max, refresh).
    Expired,
    /// Not binary gRPC-web.
    ContentType,
}

impl Rejected {
    const ALL: [Self; 5] = [
        Self::Origin,
        Self::Csrf,
        Self::NoSession,
        Self::Expired,
        Self::ContentType,
    ];

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Origin => "origin",
            Self::Csrf => "csrf",
            Self::NoSession => "no_session",
            Self::Expired => "expired",
            Self::ContentType => "content_type",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// The sign-in results counted in `fort_console_logins_total{result}`.
pub const LOGIN_RESULTS: [&str; 9] = [
    "ok",
    "login_state_mismatch",
    "login_expired",
    "login_refused",
    "idp_unavailable",
    "login_rejected",
    "ledger_unavailable",
    "login_rate_limited",
    "internal",
];

/// How often one refusal reason is logged at most.
const LOG_EVERY: Duration = Duration::from_mins(1);

/// Counters and the session gauge.
#[derive(Debug, Default)]
pub struct ConsoleMetrics {
    sessions: AtomicI64,
    logins: [AtomicU64; LOGIN_RESULTS.len()],
    rejected: [AtomicU64; Rejected::ALL.len()],
    ledger_failures: AtomicU64,
    last_logged: Mutex<[Option<MonotonicInstant>; Rejected::ALL.len()]>,
}

impl ConsoleMetrics {
    /// Sets `fort_console_sessions`.
    pub fn set_sessions(&self, n: usize) {
        self.sessions
            .store(i64::try_from(n).unwrap_or(i64::MAX), Ordering::Relaxed);
    }

    /// Counts one sign-in outcome; an unknown result counts as `internal`.
    pub fn login(&self, result: &str) {
        let i = LOGIN_RESULTS
            .iter()
            .position(|r| *r == result)
            .unwrap_or(LOGIN_RESULTS.len() - 1);
        if let Some(c) = self.logins.get(i) {
            c.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The count of one sign-in result.
    pub fn logins(&self, result: &str) -> u64 {
        LOGIN_RESULTS
            .iter()
            .position(|r| *r == result)
            .and_then(|i| self.logins.get(i))
            .map_or(0, |c| c.load(Ordering::Relaxed))
    }

    /// Counts a refusal and logs it at info, at most once a minute per reason. The log line
    /// carries the reason only (SEC-002).
    pub fn reject(&self, why: Rejected, now: MonotonicInstant) {
        if let Some(c) = self.rejected.get(why.index()) {
            c.fetch_add(1, Ordering::Relaxed);
        }
        let mut last = self
            .last_logged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = last.get_mut(why.index()) {
            let due = slot.is_none_or(|t| now.saturating_duration_since(t) >= LOG_EVERY);
            if due {
                *slot = Some(now);
                tracing::info!(reason = why.as_str(), "console request refused");
            }
        }
    }

    /// The count of one refusal reason.
    pub fn rejected(&self, why: Rejected) -> u64 {
        self.rejected
            .get(why.index())
            .map_or(0, |c| c.load(Ordering::Relaxed))
    }

    /// Counts a best-effort ledger write that failed.
    pub fn ledger_failure(&self) {
        self.ledger_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Prometheus text, for fortd's metrics listener (fortd mounts it, SPA-541).
    pub fn render(&self) -> String {
        let mut out = String::new();
        let sessions = self.sessions.load(Ordering::Relaxed);
        let _ = writeln!(out, "# TYPE fort_console_sessions gauge");
        let _ = writeln!(out, "fort_console_sessions {sessions}");
        let _ = writeln!(out, "# TYPE fort_console_logins_total counter");
        for (r, c) in LOGIN_RESULTS.iter().zip(&self.logins) {
            let n = c.load(Ordering::Relaxed);
            let _ = writeln!(out, "fort_console_logins_total{{result=\"{r}\"}} {n}");
        }
        let _ = writeln!(out, "# TYPE fort_console_rejected_total counter");
        for (r, c) in Rejected::ALL.iter().zip(&self.rejected) {
            let (r, n) = (r.as_str(), c.load(Ordering::Relaxed));
            let _ = writeln!(out, "fort_console_rejected_total{{reason=\"{r}\"}} {n}");
        }
        let n = self.ledger_failures.load(Ordering::Relaxed);
        let _ = writeln!(out, "# TYPE fort_console_ledger_failures_total counter");
        let _ = writeln!(out, "fort_console_ledger_failures_total {n}");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_renders() {
        let m = ConsoleMetrics::default();
        m.login("ok");
        m.login("nonsense");
        m.reject(Rejected::Csrf, MonotonicInstant(0));
        m.reject(Rejected::Csrf, MonotonicInstant(1));
        m.set_sessions(3);
        assert_eq!(m.logins("ok"), 1);
        assert_eq!(m.logins("internal"), 1);
        assert_eq!(m.rejected(Rejected::Csrf), 2);
        let text = m.render();
        assert!(text.contains("fort_console_sessions 3"));
        assert!(text.contains("fort_console_rejected_total{reason=\"csrf\"} 2"));
    }
}
