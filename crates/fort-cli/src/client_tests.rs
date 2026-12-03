#![allow(clippy::unwrap_used)]

use super::*;

/// A status shaped exactly as fort-api's `From<ApiError> for Status` builds it.
pub(crate) fn api_status(code: Code, ec: ErrorCode, message: &str) -> Status {
    let detail = ErrorDetail {
        code: ec.into(),
        message: message.to_owned(),
        ..ErrorDetail::default()
    };
    let rpc = tonic_types::pb::Status {
        code: code as i32,
        message: message.to_owned(),
        details: vec![prost_types::Any {
            type_url: ERROR_DETAIL_TYPE_URL.to_owned(),
            value: detail.encode_to_vec(),
        }],
    };
    Status::with_details(code, message, rpc.encode_to_vec().into())
}

#[test]
fn token_expired_is_read_from_the_typed_code() {
    let expired = api_status(
        Code::Unauthenticated,
        ErrorCode::TokenExpired,
        "token expired",
    );
    assert!(token_expired(&expired));
    let other = api_status(
        Code::Unauthenticated,
        ErrorCode::Unauthenticated,
        "unauthenticated",
    );
    assert!(!token_expired(&other));
    // No detail, or an undecodable one: not expired.
    assert!(!token_expired(&Status::unauthenticated("token_expired")));
    let garbage = Status::with_details(Code::Unauthenticated, "x", vec![0xff, 0x01].into());
    assert!(!token_expired(&garbage));
}

#[test]
fn status_error_uses_the_detail_or_a_fixed_text() {
    let s = api_status(Code::NotFound, ErrorCode::NotFound, "not found");
    assert_eq!(
        status_error(&s),
        CliError::Rpc {
            code: Code::NotFound,
            message: "not found".into()
        }
    );
    // The raw status text never reaches the user.
    let raw = Status::internal("panicked at src/secret.rs: token arc_pat_x");
    let e = status_error(&raw);
    assert!(!e.to_string().contains("arc_pat"));
    assert_eq!(e.exit_code(), crate::exit::ERROR);
}

#[test]
fn status_error_exits_6_for_a_payload_too_large_request() {
    use crate::exit;
    // fort-api: an over-size request is RESOURCE_EXHAUSTED + PAYLOAD_TOO_LARGE, which is invalid
    // input (exit 6), not "unavailable"; rate limiting stays 7 (design/06 §2.11).
    let too_large = api_status(
        Code::ResourceExhausted,
        ErrorCode::PayloadTooLarge,
        "payload too large",
    );
    let e = status_error(&too_large);
    assert_eq!(e.exit_code(), exit::INVALID);
    assert_eq!(e.to_string(), "payload too large");
    let rate = api_status(
        Code::ResourceExhausted,
        ErrorCode::RateLimited,
        "too many requests",
    );
    let e = status_error(&rate);
    assert_eq!(e.exit_code(), exit::UNAVAILABLE);
    assert_eq!(e.to_string(), "too many requests");
    // Without a typed code the CLI cannot tell the two apart: the conservative 7.
    let bare = Status::resource_exhausted("slow down");
    assert_eq!(status_error(&bare).exit_code(), exit::UNAVAILABLE);
    assert!(!status_error(&bare).to_string().contains("slow down"));
    let garbage = Status::with_details(Code::ResourceExhausted, "x", vec![0xff, 0x01].into());
    assert_eq!(status_error(&garbage).exit_code(), exit::UNAVAILABLE);
    let unavailable = api_status(Code::Unavailable, ErrorCode::LedgerUnavailable, "try later");
    assert_eq!(status_error(&unavailable).exit_code(), exit::UNAVAILABLE);
    // The same typed code under OUT_OF_RANGE is already invalid input.
    let out_of_range = api_status(
        Code::OutOfRange,
        ErrorCode::PayloadTooLarge,
        "payload too large",
    );
    assert_eq!(status_error(&out_of_range).exit_code(), exit::INVALID);
}
