//! The fake's O1 step-up: its script, the three step-up RPCs and the refusal of an apply that
//! names no challenge (API-013). A child of `control`, which owns the fake's state.

use fort_proto::v1::*;
use tonic::{Code, Request, Response, Status};

use super::{Ctl, FakeApi, ok, status_with};

/// What the fake says about an apply step-up.
pub struct StepUpScript {
    /// `ErrorDetail.reason` of the refusal: "" for a caller who can sign in,
    /// `step_up_unavailable`, or `summary_too_large`.
    pub reason: &'static str,
    /// The states `GetApplyStepUp` answers in turn (the last stays).
    pub states: Vec<ChallengeState>,
    /// A server that also refuses a dry run (which the real one never does): the CLI must
    /// still not begin a step-up for it.
    pub refuse_dry_run: bool,
    /// When set, an apply that names a challenge is refused `STEP_UP_INVALID` with this reason.
    pub invalid_reason: Option<&'static str>,
}

/// The `BUNDLE_INVALID` refusal the script asks for, with its diagnostics (`Ctl::apply_invalid`).
fn invalid_refusal(c: &Ctl) -> Option<Status> {
    let diagnostics = c.apply_invalid.clone()?;
    let detail = ErrorDetail {
        code: ErrorCode::BundleInvalid.into(),
        message: "bundle invalid".into(),
        diagnostics,
        ..ErrorDetail::default()
    };
    Some(status_with(Code::InvalidArgument, &detail))
}

/// The refusal of `req` when the script wants one first: `BUNDLE_INVALID` (the server checks the
/// bundle before anything else), or a step-up for a real apply that names no challenge (or any
/// apply, when the server is scripted to refuse dry runs too).
pub(super) fn step_up_refusal(c: &Ctl, req: &ApplyBundleRequest) -> Option<Status> {
    if let Some(refusal) = invalid_refusal(c) {
        return Some(refusal);
    }
    if let (Some(su), false) = (c.step_up.as_ref(), req.step_up_challenge_id.is_empty()) {
        let detail = ErrorDetail {
            code: ErrorCode::StepUpInvalid.into(),
            message: "the step-up does not authorise this apply".to_owned(),
            reason: su.invalid_reason?.to_owned(),
            ..ErrorDetail::default()
        };
        return Some(status_with(Code::PermissionDenied, &detail));
    }
    let su = c
        .step_up
        .as_ref()
        .filter(|su| (!req.dry_run || su.refuse_dry_run) && req.step_up_challenge_id.is_empty())?;
    let detail = ErrorDetail {
        code: ErrorCode::StepUpRequired.into(),
        message: "this apply widens what agents may do and needs a sign-in step-up".to_owned(),
        reason: su.reason.to_owned(),
        ..ErrorDetail::default()
    };
    Some(status_with(Code::FailedPrecondition, &detail))
}

impl FakeApi {
    pub(super) fn begin_step_up(
        &self,
        r: Request<BeginApplyStepUpRequest>,
    ) -> Result<Response<BeginApplyStepUpResponse>, Status> {
        self.ctl("BeginApplyStepUp", &r)?;
        if let Some(refusal) = self.with(|c| invalid_refusal(c)) {
            return Err(refusal);
        }
        let req = r.into_inner();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
        let base = req.expected_active_bundle_hash.clone();
        // A named local approver: no device flow, the console link only (M08h5).
        let local = !req.approver.is_empty();
        self.with(|c| c.begins.push(req));
        ok(BeginApplyStepUpResponse {
            challenge_id: "01JB8Z5Q3W4X6Y7Z8A9BCDEFCH".into(),
            verification_uri: if local {
                String::new()
            } else {
                "https://idp.example.com/device".into()
            },
            verification_uri_complete: if local {
                "https://fort.example/auth/local/apply/01JB8Z5Q3W4X6Y7Z8A9BCDEFCH".into()
            } else {
                String::new()
            },
            user_code: if local {
                String::new()
            } else {
                "ABCD-EFGH".into()
            },
            expires_time: Some(prost_types::Timestamp {
                seconds: now + 600,
                nanos: 0,
            }),
            poll_interval: Some(prost_types::Duration {
                seconds: 1,
                nanos: 0,
            }),
            summary: Some(ApplyStepUpSummary {
                bundle_hash: "sha256:bbbb".into(),
                base_bundle_hash: base,
                widenings: vec![ApplyStepUpWidening {
                    d_code: "D101".into(),
                    scope: "sre".into(),
                    subject: "a1".into(),
                    detail: "adds an egress allow".into(),
                }],
                requirements: vec!["policy:apply@global".into()],
                ..ApplyStepUpSummary::default()
            }),
        })
    }
    pub(super) fn get_step_up(
        &self,
        r: Request<GetApplyStepUpRequest>,
    ) -> Result<Response<GetApplyStepUpResponse>, Status> {
        self.ctl("GetApplyStepUp", &r)?;
        let req = r.into_inner();
        self.with(|c| {
            let n = c.gets.len();
            c.gets.push(req.clone());
            let state = c
                .step_up
                .as_ref()
                .and_then(|s| s.states.get(n).or(s.states.last()).copied())
                .unwrap_or(ChallengeState::Waiting);
            ok(GetApplyStepUpResponse {
                challenge_id: req.challenge_id,
                state: state.into(),
                valid_until: (state == ChallengeState::Completed).then_some(
                    prost_types::Timestamp {
                        seconds: 1_800_000_000,
                        nanos: 0,
                    },
                ),
                ..GetApplyStepUpResponse::default()
            })
        })
    }
    pub(super) fn cancel_step_up(
        &self,
        r: Request<CancelApplyStepUpRequest>,
    ) -> Result<Response<CancelApplyStepUpResponse>, Status> {
        self.ctl("CancelApplyStepUp", &r)?;
        let req = r.into_inner();
        self.with(|c| c.cancels.push(req));
        ok(CancelApplyStepUpResponse {
            state: ChallengeState::Cancelled.into(),
        })
    }
}
