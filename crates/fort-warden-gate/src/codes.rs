//! `ReasonCode` constructors for gate outcomes (design/02 §8.1, R33). Every code the gate emits
//! comes from here or from `fort_core::reason::codes`, both built on `ReasonCode`'s own
//! constructors, so none can leave the ENF-010 pattern.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the pipeline (M04b, M04c) emits these")
)]

use fort_core::ApprovalId;
use fort_core::approval::StopScope;
use fort_core::limiter::LimitReason;
use fort_core::policy_ir::ReasonSlug;
use fort_core::reason::{ReasonCode, codes};
use fort_core::signal::SignalId;
use fort_warden_policy::EngineFailure;

/// `arc_deny_<reason>` of a matched deny rule; a reserved form becomes `arc_fail_internal`.
pub(crate) fn policy_deny(reason: &ReasonSlug) -> ReasonCode {
    ReasonCode::deny(reason)
}

/// `arc_fail_policy_<failure>`: the engine could not decide (POL-018, ENF-011).
pub(crate) fn engine_failure(failure: EngineFailure) -> ReasonCode {
    match failure {
        EngineFailure::Eval => codes::FAIL_POLICY_EVAL,
        EngineFailure::Request => codes::FAIL_POLICY_REQUEST,
        EngineFailure::Internal => codes::FAIL_POLICY_INTERNAL,
        EngineFailure::Unsupported => codes::FAIL_POLICY_UNSUPPORTED,
    }
}

/// `arc_ask_<approval id>`: the approval this call waits for.
pub(crate) fn ask(approval: ApprovalId) -> ReasonCode {
    ReasonCode::ask(approval)
}

/// `arc_deny_declined_<approval id>`: a human denied the identical call (ENF-018).
pub(crate) fn declined(approval: ApprovalId) -> ReasonCode {
    ReasonCode::declined(approval)
}

/// `arc_deny_limit_<reason>` (reserved; no limiter refuses in v0).
pub(crate) fn limit(reason: &LimitReason) -> ReasonCode {
    ReasonCode::limit(reason)
}

/// `arc_stop_agent` or `arc_stop_all` (ENF-003).
pub(crate) fn stop(scope: StopScope) -> ReasonCode {
    match scope {
        StopScope::Agent(_) => codes::STOP_AGENT,
        StopScope::All => codes::STOP_ALL,
    }
}

/// `arc_stop_signal_<signal id>` (reserved; no signal stops in v0).
pub(crate) fn stop_signal(signal: &SignalId) -> ReasonCode {
    ReasonCode::stop_signal(signal)
}

#[cfg(test)]
#[path = "codes_tests.rs"]
mod tests;
