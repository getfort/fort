//! The status mapping table, deny reasons, the scrub rule and the backoff (design/06 §3.12.6).

use std::time::Duration;

use fort_core::runtime::{RejectReason, RuntimeError};
use tonic::{Code, Status};
use tonic_types::{ErrorDetails, StatusExt as _};
use zeroize::Zeroizing;

use super::errors::{
    REDACTED, REQUEST_OUTCOME_UNCERTAIN, deny_reason, loggable_reason, map, openshell_reason,
    retryable, scrub, truncate,
};
use super::retry::{backoff, retry_in_place};

fn secrets(values: &[&str]) -> Vec<Zeroizing<String>> {
    values
        .iter()
        .map(|v| Zeroizing::new((*v).to_owned()))
        .collect()
}

fn rejected(code: &str, message: &str) -> RuntimeError {
    RuntimeError::Rejected {
        reason: RejectReason {
            code: code.to_owned(),
            message: message.to_owned(),
        },
    }
}

/// `error.message` of the M0 L-I11 capture (`tests/fixtures/openshell/l-i11-create.txt`).
pub(crate) fn l_i11_message() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/openshell/l-i11-create.txt");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["error"]["message"].as_str().unwrap().to_owned()
}

#[test]
fn errors_map_table() {
    let m = |code: Code, msg: &str| map(&Status::new(code, msg), &[]);
    for (code, name) in [
        (Code::InvalidArgument, "INVALID_ARGUMENT"),
        (Code::FailedPrecondition, "FAILED_PRECONDITION"),
        (Code::OutOfRange, "OUT_OF_RANGE"),
    ] {
        assert_eq!(m(code, "why"), rejected(name, "why"));
    }
    let denied = |r: &str| RuntimeError::Denied {
        reason: r.to_owned(),
    };
    assert_eq!(m(Code::PermissionDenied, "no"), denied("role"));
    assert_eq!(m(Code::Unauthenticated, "x"), denied("unauthenticated"));
    assert_eq!(m(Code::NotFound, ""), RuntimeError::NotFound);
    assert_eq!(m(Code::AlreadyExists, ""), RuntimeError::AlreadyExists);
    assert_eq!(m(Code::Aborted, ""), RuntimeError::Conflict);
    for code in [
        Code::Unavailable,
        Code::DeadlineExceeded,
        Code::ResourceExhausted,
        Code::Unknown,
    ] {
        assert!(
            matches!(m(code, ""), RuntimeError::Unavailable { .. }),
            "{code:?}"
        );
    }
    for (code, name) in [
        (Code::Cancelled, "CANCELLED"),
        (Code::Unimplemented, "UNIMPLEMENTED"),
        (Code::Internal, "INTERNAL"),
        (Code::DataLoss, "DATA_LOSS"),
        (Code::Ok, "OK"),
    ] {
        let detail = name.to_owned();
        assert_eq!(
            m(code, "x"),
            RuntimeError::Protocol { detail },
            "fails closed"
        );
    }
    let long = "é".repeat(300);
    let RuntimeError::Rejected { reason } = m(Code::InvalidArgument, &long) else {
        panic!("rejected")
    };
    assert_eq!(reason.message.chars().count(), 256, "cut at 256 characters");
}

#[test]
fn errors_extension_auth_fixture() {
    let message = l_i11_message();
    let denied = map(&Status::permission_denied(&message), &[]);
    let want = RuntimeError::Denied {
        reason: "gateway_extension_auth".to_owned(),
    };
    assert_eq!(denied, want);
    let unavailable = message.replace("has expired", "is unavailable");
    assert_eq!(map(&Status::permission_denied(unavailable), &[]), want);
}

#[test]
fn errors_deny_reasons() {
    let l_f7 = "gateway interceptor 'fort' failed closed: interceptor transport error: \
                Connection refused (os error 111)";
    assert_eq!(deny_reason(l_f7), "interceptor");
    assert_eq!(deny_reason("fort: no_write_intent"), "interceptor");
    assert_eq!(deny_reason("caller lacks role workspace_admin"), "role");
    assert_eq!(
        deny_reason("not fort: prefixed"),
        "role",
        "a prefix, not anywhere"
    );
}

#[test]
fn errors_retryable_set() {
    let all = (0..=16).map(Code::from_i32);
    let retried: Vec<Code> = all.into_iter().filter(|c| retryable(*c)).collect();
    let want = [
        Code::Unknown,
        Code::DeadlineExceeded,
        Code::ResourceExhausted,
        Code::Unavailable,
    ];
    assert_eq!(
        retried, want,
        "ABORTED, denials and rejections are never retried"
    );
}

#[test]
fn errors_scrub_and_truncate() {
    let msg = "key k9Z rejected";
    assert_eq!(
        scrub(msg, &secrets(&["x"])),
        REDACTED,
        "short: dropped by rule"
    );
    assert_eq!(scrub("unrelated", &secrets(&["k9Z"])), REDACTED);
    let long = "MARKER-0123456789";
    let raw = format!("bad credential {long}");
    assert_eq!(scrub(&raw, &secrets(&[long])), REDACTED, "raw");
    let quoted = "ab\"cdefghij";
    let escaped = r#"bad value "ab\"cdefghij""#;
    assert_eq!(
        scrub(escaped, &secrets(&[quoted])),
        REDACTED,
        "JSON-escaped"
    );
    let kept = "provider type is unknown";
    assert_eq!(
        scrub(kept, &secrets(&[long, quoted])),
        kept,
        "no false positive"
    );
    assert_eq!(
        scrub(kept, &secrets(&["", long])),
        kept,
        "empty secrets ignored"
    );
    let RuntimeError::Rejected { reason } = map(&Status::invalid_argument(&raw), &secrets(&[long]))
    else {
        panic!("rejected")
    };
    assert_eq!(
        reason,
        RejectReason {
            code: "INVALID_ARGUMENT".to_owned(),
            message: REDACTED.to_owned(),
        }
    );
    assert_eq!(truncate("añb", 2), "añ");
    assert_eq!(truncate("ab", 5), "ab");
}

#[test]
fn retry_backoff_bounds() {
    let (initial, max) = (Duration::from_millis(200), Duration::from_secs(5));
    for n in 1..=12u32 {
        let base = initial.saturating_mul(1 << (n - 1)).min(max);
        for _ in 0..50 {
            let d = backoff(initial, max, n);
            assert!(
                d >= base.mul_f64(0.8) && d <= base.mul_f64(1.2),
                "{n}: {d:?}"
            );
        }
    }
    assert!(backoff(initial, max, 40) <= max.mul_f64(1.2), "capped");
}

/// A status with an `ErrorInfo` reason in `domain`, as the gateway's `rpc_error` builds it.
fn with_reason(code: Code, reason: &str, domain: &str) -> Status {
    let details = ErrorDetails::with_error_info(reason, domain, std::collections::HashMap::new());
    Status::with_error_details(
        code,
        "request is admitted but has no confirmed success",
        details,
    )
}

// SPA-620: OpenShell's answer to a request_id it admitted and never confirmed is an unknown
// outcome (`Timeout`), never a rejection; the same code without that reason still rejects.
#[test]
fn uncertain_is_timeout() {
    let uncertain = with_reason(
        Code::FailedPrecondition,
        REQUEST_OUTCOME_UNCERTAIN,
        "openshell.nvidia.com",
    );
    assert_eq!(map(&uncertain, &[]), RuntimeError::Timeout);
    let plain = Status::failed_precondition("workspace is not ready");
    assert!(matches!(map(&plain, &[]), RuntimeError::Rejected { .. }));
    let foreign = with_reason(
        Code::FailedPrecondition,
        REQUEST_OUTCOME_UNCERTAIN,
        "example.com",
    );
    assert!(matches!(map(&foreign, &[]), RuntimeError::Rejected { .. }));
    let mismatch = with_reason(
        Code::FailedPrecondition,
        "REQUEST_ID_PAYLOAD_MISMATCH",
        "openshell.nvidia.com",
    );
    assert!(matches!(map(&mismatch, &[]), RuntimeError::Rejected { .. }));
}

#[test]
fn openshell_reason_reads_only_its_domain() {
    let ours = with_reason(
        Code::Unavailable,
        "MUTATION_LOCK_TIMEOUT",
        "openshell.nvidia.com",
    );
    assert_eq!(
        openshell_reason(&ours).as_deref(),
        Some("MUTATION_LOCK_TIMEOUT")
    );
    let other = with_reason(Code::Unavailable, "MUTATION_LOCK_TIMEOUT", "example.com");
    assert_eq!(openshell_reason(&other), None);
    assert_eq!(openshell_reason(&Status::unavailable("down")), None);
}

// SPA-620: a write the gateway answered with its own reason is not sent again under the same
// request_id (it was admitted, so only REQUEST_OUTCOME_UNCERTAIN could come back); a read, or a
// write that never got such an answer, is retried as before.
#[test]
fn answered_reason_is_not_retried_in_place() {
    let lock = with_reason(
        Code::Unavailable,
        "MUTATION_LOCK_TIMEOUT",
        "openshell.nvidia.com",
    );
    assert!(!retry_in_place(true, &lock), "a write");
    assert!(retry_in_place(false, &lock), "a read");
    let blip = Status::unavailable("transient blip");
    assert!(
        retry_in_place(true, &blip),
        "no reason: never reached admission"
    );
    let deadline = Status::deadline_exceeded("client deadline");
    assert!(retry_in_place(true, &deadline), "no answer at all");
    let foreign = with_reason(Code::Unavailable, "MUTATION_LOCK_TIMEOUT", "example.com");
    assert!(retry_in_place(true, &foreign), "another domain's reason");
}

// SPA-620: only a reason that is a code is logged; free text in the reason field logs as
// `other`, so nothing the gateway echoes reaches the log through it.
#[test]
fn loggable_reason_is_a_code() {
    assert_eq!(
        loggable_reason("REQUEST_OUTCOME_UNCERTAIN"),
        "REQUEST_OUTCOME_UNCERTAIN"
    );
    assert_eq!(
        loggable_reason("MUTATION_LOCK_TIMEOUT"),
        "MUTATION_LOCK_TIMEOUT"
    );
    assert_eq!(loggable_reason("key=sk-secret"), "other");
    assert_eq!(loggable_reason("lower_case"), "other");
    assert_eq!(loggable_reason(""), "other");
    assert_eq!(loggable_reason(&"A".repeat(65)), "other");
    let longest = "A".repeat(64);
    assert_eq!(loggable_reason(&longest), longest);
}
