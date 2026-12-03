//! `[policy]`, owned by design/01 §5. Only the keys with a consumer are here.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::Checker;
use crate::duration::ConfigDuration as D;

/// `[policy]`: the apply-time hostname check (design/01 §3.4).
///
/// Until `fortd`'s composition passes this section to the check (M08i2), `dns_timeout` is
/// validated but has no effect in production.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    /// How long one hostname lookup may take; 100 ms – 10 s (design/01 §5).
    pub dns_timeout: D,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            dns_timeout: D::from_secs(2),
        }
    }
}

impl PolicyConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        c.dur(
            "policy.dns_timeout",
            self.dns_timeout,
            D::from_millis(100),
            D::from_secs(10),
        );
    }
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
