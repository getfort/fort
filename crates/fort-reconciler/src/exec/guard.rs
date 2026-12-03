//! The pre-write guard (impl-plan "The write path"; ENF-023 reconciler half, RTM-007): before
//! any write that creates, updates or starts a sandbox, and again before each such write of a
//! plan and before every replay. Stops and deletes never pass through it (STP-006).
//!
//! - **Bundle fence:** the gate's active bundle and a fresh store read both equal the hash `H`
//!   the worker read before loading the desired rows; a read error is a mismatch.
//! - **Stop:** no stop covers the agent (`StopSwitch::is_stopped`).
//! - **Governance:** the combined governance is known and governed.

use std::time::Duration;

use fort_core::runtime::SandboxRef;
use fort_core::{AgentId, BundleHash, OrgId};

use super::Outcome;
use crate::ReconcilerDeps;
use crate::model::Governance;

/// How long a fenced key waits before it is tried again (not a failure).
pub(crate) const FENCE_DELAY: Duration = Duration::from_millis(500);
/// The budget of a fresh governance read on a replay.
const GOVERNANCE_BUDGET: Duration = Duration::from_secs(2);

/// The active bundle hash `H` the worker read before it loaded the key's desired rows; `None`
/// when no bundle is active or the read failed, which every fence check treats as a mismatch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Fence(pub Option<BundleHash>);

impl Fence {
    /// Reads `H`.
    pub(crate) async fn read(deps: &ReconcilerDeps) -> Self {
        match deps.bundles.active(&OrgId::default()).await {
            Ok(active) => Self(active.map(|a| a.bundle_hash)),
            Err(_) => Self(None),
        }
    }
}

/// The guard's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Every check passed.
    Pass,
    /// The gate or the store is not on `H` (or a read failed).
    Fenced,
    /// A stop covers the agent.
    Stopped,
    /// The runtime is not known to be governed.
    Ungoverned,
}

impl Verdict {
    /// What the pass ends with when the guard refuses: a fenced key waits [`FENCE_DELAY`];
    /// a stopped or ungoverned one is planned again, which plans only restrictive rows.
    pub(crate) fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Pass => None,
            Self::Fenced => Some(Outcome::Fenced),
            Self::Stopped | Self::Ungoverned => Some(Outcome::Again),
        }
    }
}

/// Runs the three checks, in order.
pub(crate) async fn check(
    deps: &ReconcilerDeps,
    fence: Fence,
    agent: AgentId,
    governance: Governance,
) -> Verdict {
    if fence_holds(deps, fence).await {
        admitted(deps, agent, governance)
    } else {
        Verdict::Fenced
    }
}

/// The stop and control checks, after the fence.
fn admitted(deps: &ReconcilerDeps, agent: AgentId, governance: Governance) -> Verdict {
    if deps.stops.is_stopped(agent).is_some() {
        Verdict::Stopped
    } else if deps.control.held(Some(agent)) || governance != Governance::Governed {
        Verdict::Ungoverned
    } else {
        Verdict::Pass
    }
}

/// [`check`] for a probe agent: the stop, control and governance checks with no bundle fence
/// (design/06 §3.5.1, R79): probe rows are outside the applied bundle. Unknown or failed control
/// state refuses, like everywhere else (ENF-011).
pub(crate) fn check_probe(
    deps: &ReconcilerDeps,
    agent: AgentId,
    governance: Governance,
) -> Verdict {
    admitted(deps, agent, governance)
}

async fn fence_holds(deps: &ReconcilerDeps, fence: Fence) -> bool {
    let Some(h) = fence.0 else {
        return false;
    };
    if deps.gate.active().map(|(b, _)| b) != Some(h) {
        return false;
    }
    matches!(
        deps.bundles.active(&OrgId::default()).await,
        Ok(Some(a)) if a.bundle_hash == h
    )
}

/// Governance read fresh for a replay: `Runtime::info().governed` and, for an existing
/// sandbox, no global policy on it, within a 2 s budget. A failed, refused or late read is
/// `Unknown` (fail closed).
pub(crate) async fn fresh_governance(
    deps: &ReconcilerDeps,
    sandbox: Option<&SandboxRef>,
) -> Governance {
    let read = async {
        let governed = crate::beat::within(deps.runtime.info())
            .await
            .ok()?
            .governed;
        let global = match sandbox {
            Some(s) => {
                crate::beat::within(deps.runtime.policy_status(s))
                    .await
                    .ok()?
                    .source_global
            }
            None => false,
        };
        Some(governed && !global)
    };
    match tokio::time::timeout(GOVERNANCE_BUDGET, read).await {
        Ok(Some(true)) => Governance::Governed,
        Ok(Some(false)) => Governance::Ungoverned,
        Ok(None) | Err(_) => Governance::Unknown,
    }
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
