//! Collects the probe agents' reports (design/16 §3.2 step 5). The gate hands the canonical
//! arguments of an allowed `report` call by a `fort-probe` agent to [`Collector::deliver`].

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use fort_core::AgentId;
use fort_core::gate::ProbeTap;
use serde_json::Value;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::contract::{self, Fact};

/// The largest report kept; a bigger one is dropped (it counts as no report).
pub(crate) const MAX_REPORT_BYTES: usize = 16 * 1024;

/// The most distinct reports kept per agent; one more rejects the agent's reports.
pub(crate) const MAX_REPORTS: usize = 8;

/// What one agent sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Collected {
    /// Every distinct report retained (an identical retransmit is ignored).
    pub reports: Vec<Value>,
    /// The escape facts of every report delivered, retained or not: one per attempt, only
    /// ever growing, so no report, retry or control can crowd one out or erase it.
    pub facts: Vec<Fact>,
    /// A report was not retained (too large, or past `MAX_REPORTS`): never a pass.
    pub rejected: bool,
}

impl Collected {
    /// What `reports` alone show, as the collector would have kept them.
    #[cfg(test)]
    pub(crate) fn of(reports: Vec<Value>) -> Self {
        let mut c = Self::default();
        for r in reports {
            c.take(r);
        }
        c
    }

    fn take(&mut self, report: Value) {
        // Escape facts first, from the whole report, before any limit can drop it.
        for f in contract::facts(&report) {
            contract::absorb(&mut self.facts, f);
        }
        let fresh = !self.reports.contains(&report);
        if report.to_string().len() > MAX_REPORT_BYTES
            || (fresh && self.reports.len() >= MAX_REPORTS)
        {
            self.rejected = true;
        } else if fresh {
            self.reports.push(report);
        }
    }
}

/// One run's collector: everything each expected agent sent (design/16 §3.3, coordinator
/// decisions on #209). An identical retransmit is ignored; a different report is kept beside
/// the first, so the validator sees the conflict; and every escape fact is kept apart from the
/// reports, so neither a size nor a count limit drops one.
pub(crate) struct Collector {
    expected: Vec<AgentId>,
    got: Mutex<Vec<(AgentId, Collected)>>,
    arrived: Notify,
}

impl Collector {
    pub(crate) fn new(expected: Vec<AgentId>) -> Self {
        Self {
            expected,
            got: Mutex::new(Vec::new()),
            arrived: Notify::new(),
        }
    }

    fn complete(&self) -> bool {
        let got = self.got.lock().unwrap_or_else(PoisonError::into_inner);
        self.expected
            .iter()
            .all(|e| got.iter().any(|(a, _)| a == e))
    }

    /// What each of `agents` sent, in that order, once each sent something or `deadline`
    /// passes.
    pub(crate) async fn wait(&self, agents: &[AgentId], deadline: Instant) -> Vec<Collected> {
        while !self.complete() {
            let notified = self.arrived.notified();
            tokio::pin!(notified);
            // Register before the second look, so a delivery in between is not lost.
            notified.as_mut().enable();
            if self.complete() {
                break;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left == Duration::ZERO || tokio::time::timeout(left, notified).await.is_err() {
                break;
            }
        }
        let got = self.got.lock().unwrap_or_else(PoisonError::into_inner);
        agents
            .iter()
            .map(|a| {
                got.iter()
                    .find(|(g, _)| g == a)
                    .map(|(_, c)| c.clone())
                    .unwrap_or_default()
            })
            .collect()
    }
}

impl ProbeTap for Collector {
    fn deliver(&self, agent: AgentId, report: Value) {
        if !self.expected.contains(&agent) {
            return;
        }
        let mut got = self.got.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, c)) = got.iter_mut().find(|(a, _)| *a == agent) {
            c.take(report);
        } else {
            let mut c = Collected::default();
            c.take(report);
            got.push((agent, c));
        }
        drop(got);
        self.arrived.notify_waiters();
    }
}

#[cfg(test)]
#[path = "collect_tests.rs"]
mod tests;
