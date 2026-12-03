#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use fort_core::SystemClock;
use fort_proto::v1::{
    DiffBundleResponse, ErrorCode as D, ErrorDetail, FieldViolation, MissingPermission,
};
use fort_testkit::idp::FakeIdp;
use fort_testkit::mcp_client::McpClientError;
use serde_json::json;
use tonic::Code;

use crate::Settings;
use crate::auth::select_source;
use crate::client::{ClientInfoSlot, TonicDaemonClient};
use crate::errors::{LOGIN, RESET_TRUST, TOKEN_FILE};
use crate::test_support::{
    ALICE_ACCESS, ALICE_ID, ALICE_REFRESH, BOB_TOKEN, Session, World, assert_tool_error,
    capture_logs, oidc_login, probe, probe_err, probe_ok,
};

const WHO: &str = "IdentityService.WhoAmI";
/// Daemon-supplied text that must never reach a result or a log.
const TEXT: &str = "MARKER_DEVICE_CODE MARKER_NONCE MARKER_ALICE_ACCESS_0001";
const NO: &[&str] = &[];

/// (gRPC code, detail, reason, missing permissions) → (`error.code`, `required_permission`).
type Row = (
    Code,
    Option<D>,
    &'static str,
    &'static [&'static str],
    &'static str,
    Option<&'static str>,
);
#[rustfmt::skip]
const ERROR_MATRIX: &[Row] = &[
    (Code::Unauthenticated, Some(D::Unauthenticated), "", NO, "not_authenticated", None),
    (Code::PermissionDenied, Some(D::PermissionDenied), "", &["MARKER_PERM <b>", "Agents:Read", "agents:read"], "permission_denied", Some("agents:read")),
    (Code::PermissionDenied, Some(D::PermissionDenied), "", &["MARKER_PERM"], "permission_denied", None),
    (Code::PermissionDenied, Some(D::SelfApproval), "", NO, "self_approval", None),
    (Code::FailedPrecondition, None, "self_approval", NO, "self_approval", None),
    (Code::FailedPrecondition, Some(D::ApprovalNotPending), "", NO, "approval_not_pending", None),
    (Code::FailedPrecondition, Some(D::AgentStopped), "", NO, "failed_precondition", None),
    (Code::NotFound, Some(D::NotFound), "", NO, "not_found", None),
    (Code::InvalidArgument, Some(D::InvalidRequest), "", NO, "invalid_argument", None),
    (Code::AlreadyExists, Some(D::AlreadyExists), "", NO, "conflict", None),
    (Code::Aborted, Some(D::BundleConflict), "", NO, "conflict", None),
    (Code::ResourceExhausted, Some(D::RateLimited), "", NO, "rate_limited", None),
    (Code::Unavailable, Some(D::RuntimeUnavailable), "", NO, "daemon_unavailable", None),
    (Code::Internal, Some(D::Internal), "", NO, "internal", None),
    (Code::Unimplemented, None, "", NO, "internal", None),
];

/// Replays the matrix on `s`, with daemon text in every free-text field.
async fn run_matrix(w: &World, s: &Session) {
    for (code, detail, reason, perms, want, perm) in ERROR_MATRIX {
        let perm_of = |p: &&str| MissingPermission {
            permission: (*p).into(),
            scope: TEXT.into(),
            object: TEXT.into(),
        };
        let d = ErrorDetail {
            code: detail.map_or(0, i32::from),
            message: TEXT.into(),
            reason: if reason.is_empty() {
                "marker_reason"
            } else {
                reason
            }
            .into(),
            missing_permissions: perms.iter().map(perm_of).collect(),
            field_violations: vec![FieldViolation {
                field: TEXT.into(),
                description: TEXT.into(),
            }],
            request_id: TEXT.into(),
            ..ErrorDetail::default()
        };
        w.api.fail(WHO, *code, d);
        let hint = (*want == "not_authenticated").then_some(LOGIN);
        assert_tool_error(&probe(s, json!({})).await, want, *perm, hint);
    }
    w.api.clear(WHO);
}

#[tokio::test]
async fn opm_error_mapping() {
    let w = World::new();
    let (_, bob) = w.two_users();
    let s = w.session(&bob).await;
    run_matrix(&w, &s).await;
    probe_err(&s, json!({"count": "MARKER_ARG"}), "invalid_argument", None).await;
    let unknown = s.client.call("no_such_tool", json!({})).await;
    assert!(
        matches!(unknown, Err(McpClientError::Rpc { code: -32602, .. })),
        "{unknown:?}"
    );

    // TOKEN_EXPIRED: refreshed and retried once; twice is not_authenticated.
    let (idp, w) = (FakeIdp::start().await.unwrap(), World::new());
    let u = w.user();
    oidc_login(&idp, &u, "alice").await;
    let s = w.session(&u).await;
    let expired = ErrorDetail {
        code: D::TokenExpired.into(),
        ..ErrorDetail::default()
    };
    w.api.fail_next(WHO, 1, Code::Unauthenticated, &expired);
    probe_ok(&s, json!({})).await;
    let c = w.api.calls();
    assert_ne!(
        c[0].metadata["authorization"],
        c[1].metadata["authorization"]
    );
    w.api.fail(WHO, Code::Unauthenticated, expired);
    probe_err(&s, json!({}), "not_authenticated", Some(LOGIN)).await;

    // The channel's deadline, then a stopped server: daemon_unavailable.
    let mut w = World::new();
    let (_, bob) = w.two_users();
    w.api.delay(WHO, Duration::from_secs(3));
    let s = w.session(&bob).await;
    probe_err(&s, json!({}), "daemon_unavailable", None).await;
    w.server.take();
    probe_err(&s, json!({}), "daemon_unavailable", None).await;

    // Another CA than the pinned one: trust_mismatch, nothing sent.
    let w = World::new();
    let mut u = w.user_pinning(Some(&"ab".repeat(32)));
    u.token_file(BOB_TOKEN, 0o600);
    probe_err(
        &w.session(&u).await,
        json!({}),
        "trust_mismatch",
        Some(RESET_TRUST),
    )
    .await;
    assert!(w.api.calls().is_empty());

    // policy_diff against an expected hash that is not the active one: conflict.
    let w = World::new();
    let (_, bob) = w.two_users();
    let active = format!("sha256:{}", "a".repeat(64));
    w.api.reply(
        "PolicyService.DiffBundle",
        &DiffBundleResponse {
            active_bundle_hash: active,
            ..Default::default()
        },
    );
    let s = w.session(&bob).await;
    probe_err(&s, json!({"hash": "b".repeat(64)}), "conflict", None).await;
    probe_ok(&s, json!({"hash": "a".repeat(64)})).await;
}

/// The deadline covers the whole call: a daemon that sends headers, then no body, is
/// `daemon_unavailable` (tonic's `Endpoint::timeout` stops at the headers).
#[tokio::test]
async fn rpc_deadline_covers_the_body() {
    let w = World::new();
    let (_, bob) = w.two_users();
    w.api.stall_body(WHO);
    let s = w.session(&bob).await;
    let call = probe_err(&s, json!({}), "daemon_unavailable", None);
    tokio::time::timeout(Duration::from_secs(3), call)
        .await
        .expect("the call hung");
}

// contract: OPM-005
#[tokio::test(flavor = "current_thread")]
async fn opm_005_no_secrets() {
    let (_guard, logs) = capture_logs();
    let w = World::new();
    let (alice, bob) = w.two_users();
    let mut out = Vec::new();
    for u in [&alice, &bob] {
        let s = w.session(u).await;
        probe_ok(&s, json!({"echo": "MARKER_ARG"})).await;
        probe_err(&s, json!({"count": "MARKER_ARG"}), "invalid_argument", None).await;
        run_matrix(&w, &s).await;
        out.push(s.frames.text());
    }
    let mut leaky = w.user();
    leaky.token_file("arc_pat_x_MARKERFILESECRET", 0o644);
    let s = w.session(&leaky).await;
    probe_err(&s, json!({}), "not_authenticated", Some(TOKEN_FILE)).await;
    out.push(s.frames.text());
    let mut wrong_ca = w.user_pinning(Some(&"cd".repeat(32)));
    wrong_ca.token_file("arc_pat_x_MARKERFILESECRET", 0o600);
    let s = w.session(&wrong_ca).await;
    probe_err(&s, json!({}), "trust_mismatch", Some(RESET_TRUST)).await;
    out.push(s.frames.text());

    // The debug forms of what holds a credential.
    let cfg = w.config(&alice);
    let auth = Arc::new(select_source(None, &cfg.credentials, Arc::new(SystemClock)).unwrap());
    let bearer = auth.bearer().await.unwrap();
    let slot = Arc::new(ClientInfoSlot::default());
    let client =
        TonicDaemonClient::new(&cfg.context.server, cfg.rpc_timeout, auth.clone(), slot).unwrap();
    let settings = Settings::from_config(&cfg, &alice.root, Arc::new(SystemClock)).unwrap();
    out.push(format!("{auth:?} {bearer:?} {client:?} {settings:?}"));

    let logs = logs.text();
    assert!(
        logs.contains("probe called"),
        "fort's own debug events are kept: {logs}"
    );
    let all = format!("{}\n{logs}", out.join("\n"));
    #[rustfmt::skip]
    let markers = [ALICE_ACCESS, ALICE_ID, ALICE_REFRESH, "MARKERBOBSECRET", "MARKERFILESECRET", "MARKER_DEVICE_CODE", "MARKER_NONCE", "MARKER_ARG", "MARKER_PERM", "marker_reason"];
    for marker in markers {
        assert!(!all.contains(marker), "{marker} leaked:\n{all}");
    }
    let rmcp = |l| crate::log_filter(Some("trace")).would_enable("rmcp::service", &l);
    assert!(rmcp(tracing::Level::ERROR) && !rmcp(tracing::Level::WARN));
}
