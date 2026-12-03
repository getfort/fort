//! Apply step-up values in and out of the proto (design/03 §3.18).

use fort_core::approval::{ChallengeState, StepUpFailure};
use fort_core::stepup::ApplyPurpose;
use fort_proto::v1 as pb;
use fort_store::types::{ApplyStepUp, TimestampMs};

use crate::error::ApiError;

/// The purpose a request names; unspecified or unknown is `INVALID_ARGUMENT`.
pub(crate) fn purpose_in(p: i32) -> Result<ApplyPurpose, ApiError> {
    match pb::ApplyStepUpPurpose::try_from(p) {
        Ok(pb::ApplyStepUpPurpose::Apply) => Ok(ApplyPurpose::Apply),
        Ok(pb::ApplyStepUpPurpose::Preapprove) => Ok(ApplyPurpose::Preapprove),
        _ => Err(ApiError::invalid("purpose", "must be APPLY or PREAPPROVE")),
    }
}

/// The purpose as the proto names it.
pub(crate) const fn purpose_out(p: ApplyPurpose) -> pb::ApplyStepUpPurpose {
    match p {
        ApplyPurpose::Apply => pb::ApplyStepUpPurpose::Apply,
        ApplyPurpose::Preapprove => pb::ApplyStepUpPurpose::Preapprove,
    }
}

/// A challenge's state as the API shows it at `now`, with its failure. A waiting challenge past
/// its expiry is `FAILED expired`, so a lost write never shows `WAITING` forever; one abandoned
/// at a restart is `CANCELLED` (the proto's word).
pub(crate) fn state_view(c: &ApplyStepUp, now: TimestampMs) -> (pb::ChallengeState, String) {
    let failed = |f: StepUpFailure| (pb::ChallengeState::Failed, f.as_str().to_owned());
    match c.state {
        ChallengeState::Waiting if now >= c.expires_at => failed(StepUpFailure::Expired),
        ChallengeState::Waiting => (pb::ChallengeState::Waiting, String::new()),
        ChallengeState::Completed => (pb::ChallengeState::Completed, String::new()),
        ChallengeState::Failed => failed(c.failure.unwrap_or(StepUpFailure::Expired)),
        ChallengeState::Abandoned | ChallengeState::Cancelled => {
            (pb::ChallengeState::Cancelled, String::new())
        }
    }
}
