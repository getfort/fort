//! The step-up of `fort apply` (O1, API-013, design/06 §3.13 step 6b, design/03 §3.18).
//!
//! An apply that widens what agents may do is refused with `STEP_UP_REQUIRED` unless a human
//! proved it. A human (OIDC) is walked through it here: `BeginApplyStepUp` starts the device
//! flow, the person signs in in their browser, the CLI long-polls `GetApplyStepUp`, then sends
//! the apply again with the **same** `request_id` and the challenge's id. A service account is
//! told to have a human run `fort apply --pre-approve <dir>`, which does the same walk for a
//! `PREAPPROVE` and prints what was pre-approved; a service account can instead name a local
//! person (`--approver <login>`), who confirms with their password in the console, and the
//! command prints the link to give them. Ctrl-C cancels the challenge. Nothing here completes a
//! challenge: only the IdP, or the local person's password in the console, does, through the
//! daemon.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_proto::v1::{
    ApplyBundleResponse, ApplyStepUpPurpose, BeginApplyStepUpRequest, BeginApplyStepUpResponse,
    BundleSource, CancelApplyStepUpRequest, ChallengeState, ErrorCode, GetApplyStepUpRequest,
    GetApplyStepUpResponse,
};
use tonic::Status;

use super::{failed, policy_client};
use crate::client::{Conn, error_detail};
use crate::cmd::system::when;
use crate::output::{Printer, clean};
use crate::{CliError, Ctx, GRACEFUL_INTERRUPT, Settings, exit, interrupted};

/// One long poll; fortd caps it at 25 s (design/06 §2.4).
const POLL: Duration = Duration::from_secs(25);

/// How long Ctrl-C during `BeginApplyStepUp` waits for its challenge, to cancel it.
const LATE_BEGIN: Duration = Duration::from_secs(1);

/// How long a cancel on Ctrl-C may take.
const CANCEL: Duration = Duration::from_secs(3);

/// `ErrorDetail.reason` of a refusal for a caller who can never sign in (a service account,
/// break-glass, a local account).
const UNAVAILABLE: &str = "step_up_unavailable";

/// `ErrorDetail.reason` of a service account's or break-glass's apply that needs a pre-approval
/// (a human's, or a named local person's).
const PREAPPROVAL: &str = "preapproval_required";

/// What a step-up is for: the bundle, the active bundle it applies over, and where it came from.
pub(super) struct Ask<'a> {
    pub(super) bundle: &'a BundleSource,
    pub(super) active: &'a str,
    pub(super) dir: &'a Path,
    pub(super) dry_run: bool,
    /// The local person to ask (`--approver`), or "".
    pub(super) approver: &'a str,
    /// Where a `BUNDLE_INVALID` refusal's diagnostics are shown (SPA-615).
    pub(super) shown: &'a super::refusal::Shown<'a>,
}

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

/// What to do with the server's refusal of an apply. Not a step-up refusal, or a dry run (which
/// returns before step 6b and never starts one): the refusal as it is. A caller who can sign in
/// (`STEP_UP_REQUIRED` with no reason): the walk, then `resend` with the challenge's id. One who
/// cannot (`step_up_unavailable`): the refusal and the command a human runs. Any other reason
/// (`summary_too_large`): the server's message, nothing begun (exit 6).
pub(super) async fn after_refusal(
    conn: &mut Conn,
    s: &Settings,
    ctx: &Ctx,
    ask: &Ask<'_>,
    refused: Status,
    resend: impl AsyncFnOnce(&mut Conn, &str) -> Result<ApplyBundleResponse, CliError>,
) -> Result<ApplyBundleResponse, CliError> {
    let Some(detail) = error_detail(&refused) else {
        return Err(ask.shown.error(&refused));
    };
    if detail.code != i32::from(ErrorCode::StepUpRequired) || ask.dry_run {
        return Err(ask.shown.error(&refused));
    }
    match detail.reason.as_str() {
        "" => {
            let begun = begin(conn, ask, ApplyStepUpPurpose::Apply).await?;
            ctx.note(&instructions(&begun, ask.approver));
            wait(conn, s, ctx, &begun).await?;
            resend(conn, &begun.challenge_id).await
        }
        UNAVAILABLE | PREAPPROVAL => Err(failed(
            exit::INVALID,
            format!(
                "{}\nhave a human run `fort apply --pre-approve {dir}`, or ask a local person with \
                 `fort apply --pre-approve --approver <login> {dir}`, then run this again",
                clean(&detail.message),
                dir = ask.dir.display()
            ),
        )),
        _ => Err(ask.shown.error(&refused)),
    }
}

/// `fort apply --pre-approve <dir>`: a human pre-approves this bundle on the active bundle for a
/// service account (or break-glass) to apply once, and is told what was approved and until
/// when.
pub(super) async fn pre_approve(
    conn: &mut Conn,
    s: &Settings,
    ctx: &Ctx,
    p: &Printer,
    ask: &Ask<'_>,
) -> Result<(), CliError> {
    let begun = begin(conn, ask, ApplyStepUpPurpose::Preapprove).await?;
    ctx.note(&instructions(&begun, ask.approver));
    let done = wait(conn, s, ctx, &begun).await?;
    let summary = begun.summary.clone().unwrap_or_default();
    let base = if summary.base_bundle_hash.is_empty() {
        "none"
    } else {
        &summary.base_bundle_hash
    };
    let line = format!(
        "Pre-approved bundle {} on {base} until {}",
        summary.bundle_hash,
        when(done.valid_until.as_ref())
    );
    p.line_or(&line, &done)
}

/// `BeginApplyStepUp`. On Ctrl-C the request may still create a challenge: it is awaited
/// briefly and cancelled.
async fn begin(
    conn: &mut Conn,
    ask: &Ask<'_>,
    purpose: ApplyStepUpPurpose,
) -> Result<BeginApplyStepUpResponse, CliError> {
    let msg = BeginApplyStepUpRequest {
        bundle: Some(ask.bundle.clone()),
        expected_active_bundle_hash: ask.active.to_owned(),
        purpose: purpose.into(),
        approver: ask.approver.to_owned(),
    };
    let _graceful = Graceful::raise();
    let mut call = Box::pin(conn.unary_status(msg, |ch, r| async move {
        policy_client(ch).begin_apply_step_up(r).await
    }));
    let first = tokio::select! {
        r = &mut call => Some(r),
        () = interrupted() => None,
    };
    if let Some(r) = first {
        return r?.map_err(|refused| ask.shown.error(&refused));
    }
    let late = tokio::time::timeout(LATE_BEGIN, &mut call).await;
    drop(call);
    if let Ok(Ok(Ok(started))) = late {
        cancel(conn, &started.challenge_id).await;
    }
    Err(CliError::Interrupted)
}

/// What the person sees on stderr: what widens, then where to sign in (or, for a local
/// approver, the link to give them).
fn instructions(b: &BeginApplyStepUpResponse, approver: &str) -> String {
    let summary = b.summary.clone().unwrap_or_default();
    let mut text = String::from("This apply widens what agents may do:\n");
    for w in &summary.widenings {
        let place = [w.scope.as_str(), w.subject.as_str()]
            .iter()
            .filter(|t| !t.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(text, "  {} {place}: {}", w.d_code, w.detail);
    }
    if !summary.requirements.is_empty() {
        let _ = writeln!(text, "It needs: {}", summary.requirements.join(", "));
    }
    if !approver.is_empty() {
        // A local approver: no device code, only the console link. Ask them to open it while
        // signed in to the console (a link from another site does not carry their session).
        let _ = write!(
            text,
            "\nAsk {approver} to open this link while signed in to the console and confirm with \
             their password:\n  {}\nWaiting for {approver} to confirm (Ctrl-C cancels)...",
            b.verification_uri_complete
        );
        return clean(&text).into_owned();
    }
    // `verification_uri_complete` is optional in the device flow (RFC 8628 §3.2).
    let open = if b.verification_uri_complete.is_empty() {
        format!("open {} and enter {}", b.verification_uri, b.user_code)
    } else {
        format!(
            "open {} (code {})",
            b.verification_uri_complete, b.user_code
        )
    };
    let _ = write!(
        text,
        "\nTo confirm, sign in again: {open}\nWaiting for your sign-in (Ctrl-C cancels)..."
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
    Got(Result<GetApplyStepUpResponse, CliError>),
    Interrupted,
}

/// Waits for the human, with the connection's deadline widened to a long poll.
async fn wait(
    conn: &mut Conn,
    s: &Settings,
    ctx: &Ctx,
    begun: &BeginApplyStepUpResponse,
) -> Result<GetApplyStepUpResponse, CliError> {
    conn.set_timeout(s.timeout + POLL + Duration::from_secs(5));
    poll(conn, begun, ctx).await
}

/// Polls until the challenge completes, fails, is cancelled or expires.
async fn poll(
    conn: &mut Conn,
    begun: &BeginApplyStepUpResponse,
    ctx: &Ctx,
) -> Result<GetApplyStepUpResponse, CliError> {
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
        let msg = GetApplyStepUpRequest {
            challenge_id: begun.challenge_id.clone(),
            wait: Some(wait),
        };
        let step = tokio::select! {
            r = conn.unary(msg, |ch, r| async move {
                policy_client(ch).get_apply_step_up(r).await
            }) => Step::Got(r),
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
    let msg = CancelApplyStepUpRequest {
        challenge_id: challenge_id.to_owned(),
    };
    let _ = conn
        .unary(msg, |ch, r| async move {
            policy_client(ch).cancel_apply_step_up(r).await
        })
        .await;
}
