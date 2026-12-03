//! `[probe]`, owned by design/16 §5: the escape test's timeouts and plan size.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::Checker;

/// `[probe]`: `fort doctor --probe`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ProbeConfig {
    /// How long the probe sandboxes may take to become Ready, 30..=600 s.
    pub ready_timeout_secs: u32,
    /// The whole run, and the `RunProbe` server deadline: `ready_timeout_secs + 120 ..= 900`
    /// (the 60 s replay window, the run's 41.5 s bounded tail and the start-up; design/16 §5).
    pub run_timeout_secs: u32,
    /// The most targets per list of the probe plan, 1..=16.
    pub max_targets: u32,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            ready_timeout_secs: 120,
            run_timeout_secs: 240,
            max_targets: 8,
        }
    }
}

impl ProbeConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        c.range("probe.ready_timeout_secs", self.ready_timeout_secs, 30, 600);
        c.range(
            "probe.run_timeout_secs",
            self.run_timeout_secs,
            self.ready_timeout_secs.saturating_add(120),
            900,
        );
        c.range("probe.max_targets", self.max_targets, 1, 16);
    }
}

#[cfg(test)]
#[path = "probe_tests.rs"]
mod tests;
