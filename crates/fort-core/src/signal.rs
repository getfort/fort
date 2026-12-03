//! The `Signal` seam (architecture §I): detectors, scanners and alarms that can only raise risk.
//!
//! A signal's outcome is `None`, `Ask`, `Stop` or `Error`. There is no `Allow`, so no signal can
//! turn a deny into an allow (ENF-004); an `Error` (or a timeout) raises the decision to ask,
//! which is fail closed for signals (design/02 §4.2 step 4). The registry is empty in v0.

use async_trait::async_trait;

use crate::approval::StopReason;
use crate::ids::{AgentId, BundleHash, Generation, ascii_name, validated_string};
use crate::mcp::{CanonicalCall, ServerRef};

/// What the gate tells signals and the limiter about a request (design/02 §2.3). Core-only fields;
/// the gate builds it after the stop check from its own state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionContext {
    /// The calling agent.
    pub agent: AgentId,
    /// Its generation.
    pub generation: Generation,
    /// The active bundle the decision evaluates (R58).
    pub bundle_hash: BundleHash,
    /// The tool server addressed.
    pub server: ServerRef,
    /// One per `tools/call` item; empty for transport operations.
    pub calls: Vec<CanonicalCall>,
    /// The A2A caller chain, outermost first; always empty in v0 (design/13 §1.3).
    pub chain: Vec<AgentId>,
}

validated_string!(
    /// A signal's id: `^[a-z0-9_]{1,40}$` (it appears in `arc_stop_signal_<id>`).
    SignalId,
    "must match ^[a-z0-9_]{1,40}$",
    |s| ascii_name(s, 40, is_id_char, is_id_char)
);

fn is_id_char(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_'
}

/// What a signal concluded. Deliberately has no `Allow` (ENF-004).
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub enum SignalOutcome {
    /// Nothing to add; the decision proceeds.
    None,
    /// Raise to an approval.
    Ask {
        /// Shown to the approver.
        reason: String,
    },
    /// Stop the agent. The gate records `signal <id>: <reason>` through
    /// [`StopReason::sanitized`], so the stop is engaged whatever the reason.
    Stop {
        /// Recorded with the stop, if given.
        reason: Option<StopReason>,
    },
    /// The signal failed; the gate raises the decision to ask (design/02 §4.2 step 4).
    Error,
}

/// A risk signal consulted by the gate. No-op in v0.
#[async_trait]
pub trait Signal: Send + Sync {
    /// The signal's id.
    fn id(&self) -> SignalId;
    /// Assesses one request.
    async fn assess(&self, c: &DecisionContext) -> SignalOutcome;
}

/// ENF-004 at the type level: `SignalOutcome` has no `Allow` variant, so this does not compile.
///
/// ```compile_fail
/// let _ = fort_core::signal::SignalOutcome::Allow;
/// ```
///
/// The same path with a real variant compiles, so the failure above is the missing variant:
///
/// ```
/// let _ = fort_core::signal::SignalOutcome::None;
/// ```
// contract: ENF-004
#[cfg(doctest)]
pub fn enf_004_signal_outcome_cannot_allow() {}

#[cfg(test)]
#[path = "signal_tests.rs"]
mod tests;
