//! `approval approve` and `deny` (design/03 §2.7, §3.4): `BeginDecision` starts an OIDC device
//! flow step-up, the person signs in in their browser, and the CLI long-polls `GetChallenge`
//! until fortd reports the result. Ctrl-C cancels the challenge (`CancelChallenge`).

use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_proto::v1::{
    BeginDecisionRequest, BeginDecisionResponse, CancelChallengeRequest, ChallengeState, Decision,
    GetChallengeRequest, GetChallengeResponse, GrantScope,
};

use super::{ApprovalCmd, client, display};
use crate::client::Conn;
use crate::cmd::bundle::failed;
use crate::output::{Printer, Table, clean};
use crate::{CliError, Ctx, GRACEFUL_INTERRUPT, Settings, exit, interrupted};

/// One long poll; fortd caps it at 25 s (design/06 §2.4).
const POLL: Duration = Duration::from_secs(25);

/// How long Ctrl-C during `BeginDecision` waits for its challenge, to cancel it.
const LATE_BEGIN: Duration = Duration::from_secs(1);

/// How long a cancel on Ctrl-C may take.
const CANCEL: Duration = Duration::from_secs(3);

/// Lowers [`GRACEFUL_INTERRUPT`] however the poll ends.
struct Graceful;

impl Graceful {
    fn raise() -> Self {
        GRACEFUL_INTERRUPT.store(true, Ordering::SeqCst);
        Self
    }
}

impl Drop for Graceful {
    fn drop(&mut self) {
        GRACEFUL_INTERRUPT.store(false, Ordering::SeqCst);
    }
}

/// Runs `approve` or `deny`.
pub(super) async fn run(
    c: &ApprovalCmd,
    conn: &mut Conn,
    s: &Settings,
    p: &Printer,
    ctx: &Ctx,
) -> Result<(), CliError> {
    let msg = match c {
        ApprovalCmd::Approve {
            id,
            for_run,
            comment,
        } => BeginDecisionRequest {
            approval_id: id.clone(),
            decision: Decision::Approve.into(),
            grant_scope: if *for_run {
                GrantScope::Run
            } else {
                GrantScope::Once
            }
            .into(),
            comment: comment.clone().unwrap_or_default(),
        },
        ApprovalCmd::Deny { id, comment } => BeginDecisionRequest {
            approval_id: id.clone(),
            decision: Decision::Deny.into(),
            grant_scope: GrantScope::Unspecified.into(),
            comment: comment.clone().unwrap_or_default(),
        },
        _ => return Err(CliError::Internal("not a decision")),
    };
    // Ctrl-C from here on cancels the challenge, also one still being made.
    let _graceful = Graceful::raise();
    let begun = begin(conn, msg).await?;
    if !p.is_table() {
        p.stream_item(&begun, |_| String::new())?;
    }
    ctx.note(&instructions(&begun));
    // The long poll waits up to 25 s server-side before it answers.
    conn.set_timeout(s.timeout + POLL + Duration::from_secs(5));
    let done = poll(conn, &begun, ctx).await?;
    // Both results are items of one stream in JSON and YAML (NDJSON, `---` documents).
    if !p.is_table() {
        return p.stream_item(&done, |_| String::new());
    }
    // An approve below the quorum recorded one more approval and decided nothing.
    if let Some(text) = done.approval.as_ref().and_then(super::needs_more) {
        return p.line_or(&text, &done);
    }
    p.message(&done, |r| {
        Table::new(&["ID", "STATE", "DECIDED VIA"]).row(
            r.approval
                .iter()
                .flat_map(|a| [a.id.clone(), super::state_name(a), a.decided_via.clone()]),
        )
    })
}

/// `BeginDecision`. On Ctrl-C the request may still create a challenge: it is awaited
/// briefly and cancelled.
async fn begin(
    conn: &mut Conn,
    msg: BeginDecisionRequest,
) -> Result<BeginDecisionResponse, CliError> {
    let mut call = Box::pin(conn.unary(
        msg,
        |ch, r| async move { client(ch).begin_decision(r).await },
    ));
    let first = tokio::select! {
        r = &mut call => Some(r),
        () = interrupted() => None,
    };
    if let Some(r) = first {
        return r;
    }
    let late = tokio::time::timeout(LATE_BEGIN, &mut call).await;
    drop(call);
    if let Ok(Ok(started)) = late {
        cancel(conn, &started.challenge_id).await;
    }
    Err(CliError::Interrupted)
}

/// What the person sees on stderr: the binding summary, the call, then where to sign in.
fn instructions(b: &BeginDecisionResponse) -> String {
    let approval = b.approval.as_ref().map(display).unwrap_or_default();
    // `verification_uri_complete` is optional in the device flow (RFC 8628 §3.2).
    let open = if b.verification_uri_complete.is_empty() {
        format!("open {} and enter {}", b.verification_uri, b.user_code)
    } else {
        format!(
            "open {} (code {})",
            b.verification_uri_complete, b.user_code
        )
    };
    let text = format!(
        "{}\n\n{approval}\n\nTo confirm, sign in again: {open}\nWaiting for your sign-in (Ctrl-C cancels)...",
        b.binding_summary
    );
    clean(&text).into_owned()
}

/// Milliseconds since the epoch of `t`.
fn millis(t: &prost_types::Timestamp) -> i64 {
    t.seconds
        .saturating_mul(1000)
        .saturating_add(i64::from(t.nanos / 1_000_000))
}

enum Step {
    Got(Result<GetChallengeResponse, CliError>),
    Interrupted,
}

/// Polls until the challenge completes (the final approval), fails, is cancelled or expires.
async fn poll(
    conn: &mut Conn,
    begun: &BeginDecisionResponse,
    ctx: &Ctx,
) -> Result<GetChallengeResponse, CliError> {
    let _graceful = Graceful::raise();
    let interval = begun
        .poll_interval
        .as_ref()
        .map_or(5_000, |d| d.seconds.saturating_mul(1000));
    let mut expires = begun.expires_time.as_ref().map(millis);
    let wait = prost_types::Duration {
        seconds: i64::try_from(POLL.as_secs()).unwrap_or(25),
        nanos: 0,
    };
    loop {
        if expires.is_some_and(|e| ctx.clock.now().as_millis() > e.saturating_add(interval)) {
            return Err(failed(
                exit::ERROR,
                "the challenge expired before you signed in",
            ));
        }
        let msg = GetChallengeRequest {
            challenge_id: begun.challenge_id.clone(),
            wait: Some(wait),
        };
        let step = tokio::select! {
            r = conn.unary(msg, |ch, r| async move { client(ch).get_challenge(r).await }) => {
                Step::Got(r)
            }
            () = interrupted() => Step::Interrupted,
        };
        let got = match step {
            Step::Got(r) => r?,
            Step::Interrupted => {
                cancel(conn, &begun.challenge_id).await;
                return Err(CliError::Interrupted);
            }
        };
        if let Some(e) = got.expires_time.as_ref() {
            expires = Some(millis(e));
        }
        match ChallengeState::try_from(got.state) {
            Ok(ChallengeState::Waiting) => {}
            Ok(ChallengeState::Completed) => return Ok(got),
            Ok(ChallengeState::Failed) => {
                let why = clean(&got.failure).into_owned();
                return Err(failed(exit::ERROR, format!("the step-up failed: {why}")));
            }
            Ok(ChallengeState::Cancelled) => {
                return Err(failed(exit::ERROR, "the step-up was cancelled"));
            }
            // Anything else is not a result: never read as success.
            _ => {
                return Err(failed(
                    exit::ERROR,
                    "the server sent an unknown challenge state",
                ));
            }
        }
    }
}

/// Cancels the challenge on Ctrl-C, briefly; the command exits 130 whatever the answer.
async fn cancel(conn: &mut Conn, challenge_id: &str) {
    conn.set_timeout(CANCEL);
    let msg = CancelChallengeRequest {
        challenge_id: challenge_id.to_owned(),
    };
    let _ = conn
        .unary(
            msg,
            |ch, r| async move { client(ch).cancel_challenge(r).await },
        )
        .await;
}
