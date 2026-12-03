//! `fort_runtime_write_denied_total{reason}`: gateway writes of fortd's own that were refused
//! (design/06 §3.12.6, §4). fortd renders the counters on `/metrics`.

use std::sync::atomic::{AtomicU64, Ordering};

/// Denied runtime writes, by reason.
#[derive(Debug, Default)]
pub struct RuntimeCounters {
    gateway_extension_auth: AtomicU64,
    interceptor: AtomicU64,
    role: AtomicU64,
    unauthenticated: AtomicU64,
}

impl RuntimeCounters {
    /// `(reason, count)` for each reason: `gateway_extension_auth`, `interceptor`, `role`,
    /// `unauthenticated`.
    pub fn write_denied(&self) -> [(&'static str, u64); 4] {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        [
            ("gateway_extension_auth", get(&self.gateway_extension_auth)),
            ("interceptor", get(&self.interceptor)),
            ("role", get(&self.role)),
            ("unauthenticated", get(&self.unauthenticated)),
        ]
    }

    /// Counts one denied write; an unknown reason counts as `role`.
    pub(super) fn add(&self, reason: &str) {
        let counter = match reason {
            "gateway_extension_auth" => &self.gateway_extension_auth,
            "interceptor" => &self.interceptor,
            "unauthenticated" => &self.unauthenticated,
            _ => &self.role,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}
