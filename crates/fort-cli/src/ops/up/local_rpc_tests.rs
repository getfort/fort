//! The typed `finalize` answer (M25e, gate 2 round 6): activation and repeat finalization are
//! told apart, a stale epoch is its own branch with the code kept, and every other failure stays
//! a failure. Also: an unknown delivery state is an error, never a usable state.

#![allow(clippy::unwrap_used)]

use std::time::Duration;

use fort_proto::v1::{ErrorCode, ErrorDetail};
use prost::Message;
use tonic::Status;

use super::*;

/// A status shaped as fort-api builds it, with `reason` in its `ErrorDetail`.
fn status(code: Code, reason: &str) -> CallError {
    let detail = ErrorDetail {
        code: ErrorCode::Internal.into(),
        message: "refused".to_owned(),
        reason: reason.to_owned(),
        ..ErrorDetail::default()
    };
    let rpc = tonic_types::pb::Status {
        code: code as i32,
        message: "refused".to_owned(),
        details: vec![prost_types::Any {
            type_url: "type.googleapis.com/fort.v1.ErrorDetail".to_owned(),
            value: detail.encode_to_vec(),
        }],
    };
    CallError::Status(Status::with_details(
        code,
        "refused",
        rpc.encode_to_vec().into(),
    ))
}

fn answer(already_active: bool) -> FinalizeLocalDeliveryResponse {
    FinalizeLocalDeliveryResponse { already_active }
}

#[test]
fn finalize_outcome_activation() {
    assert_eq!(
        finalize_outcome(Ok(answer(false))),
        Ok(Finalized::Activated)
    );
}

#[test]
fn finalize_outcome_repeat_is_already_active() {
    assert_eq!(
        finalize_outcome(Ok(answer(true))),
        Ok(Finalized::AlreadyActive)
    );
}

#[test]
fn finalize_outcome_stale_epoch_is_typed() {
    let e =
        finalize_outcome(Err(status(Code::FailedPrecondition, STALE_EPOCH_REASON))).unwrap_err();
    assert!(e.stale_epoch());
    assert_eq!(e.code, Some(Code::FailedPrecondition));
    assert_eq!(e.reason, STALE_EPOCH_REASON);
}

#[test]
fn finalize_outcome_other_failures_never_activate() {
    let no_detail = CallError::Status(Status::new(Code::FailedPrecondition, "x"));
    let garbage = CallError::Status(Status::with_details(
        Code::FailedPrecondition,
        "x",
        vec![0xff, 0x01].into(),
    ));
    let cases = [
        (
            "local accounts off",
            status(Code::FailedPrecondition, "local_accounts_off"),
        ),
        ("no detail", no_detail),
        ("undecodable detail", garbage),
        ("not found", status(Code::NotFound, STALE_EPOCH_REASON)),
        ("denied", status(Code::PermissionDenied, "")),
        ("unavailable", status(Code::Unavailable, "")),
        ("unreachable", CallError::Unreachable),
        ("timeout", CallError::Timeout(Duration::from_secs(5))),
    ];
    for (name, e) in cases {
        let got = finalize_outcome(Err(e));
        let err = got.expect_err(name);
        assert!(!err.stale_epoch(), "{name} must not read as a stale epoch");
    }
    // No status at all keeps no code.
    let e = finalize_outcome(Err(CallError::Unreachable)).unwrap_err();
    assert_eq!(e.code, None);
    assert!(!FinalizeError::other("x").stale_epoch());
}

#[test]
fn delivery_state_maps_every_state_and_refuses_unknown() {
    let known = [
        (State::DeliveryPending, DeliveryState::DeliveryPending),
        (State::SetupRequired, DeliveryState::SetupRequired),
        (State::Active, DeliveryState::Active),
        (State::ResetRequired, DeliveryState::ResetRequired),
        (State::Disabled, DeliveryState::Disabled),
        (State::NotFound, DeliveryState::NotFound),
    ];
    for (wire, want) in known {
        let got = delivery_from(i32::from(wire), 3).unwrap();
        assert_eq!(
            got,
            Delivery {
                state: want,
                epoch: 3
            }
        );
    }
    assert!(delivery_from(i32::from(State::Unspecified), 3).is_err());
    assert!(delivery_from(99, 3).is_err());
}
