//! The two provider waits (D2): a refresh until the gateway says `refreshed`, and a static
//! rotation's sandbox receipts until each is final. Nothing is reported refreshed or installed
//! unless the gateway said so.

use std::time::Duration;

use fort_core::SandboxId;
use fort_core::provider::{
    ProviderName, RefreshRecovery, RotationReport, SandboxCredentialState as State,
};
use fort_core::runtime::{RuntimeError, WorkspaceRef};
use tokio::time::Instant;

use super::OpenShellRuntime;
use super::errors::{TEXT_MAX, truncate};
use super::observe::protocol;
use super::providers::{recovery, refresh_status};
use super::retry::{Call, run};
use super::sandbox::{self, scope};
use super::workspace::rejected;
use crate::pb::openshell::v1;

/// The statuses OpenShell saves while a refresh is under way: before it contacts the issuer,
/// and while it commits the new credential. Both are in the pinned v0.1.5 gateway (and v0.1.9).
pub(super) const REFRESH_PENDING: [&str; 2] = ["refresh_in_progress", "refresh_committing"];

/// Sleeps one `interval`, or what is left before `deadline` if less.
async fn pause(interval: Duration, deadline: Instant) {
    let left = deadline.saturating_duration_since(Instant::now());
    tokio::time::sleep(interval.min(left)).await;
}

/// Polls `GetProviderRefreshStatus` for `key` until `refreshed` (`Ok`), a recovery that needs a
/// person (`Rejected`), or `refresh_ready_timeout` (`Timeout`).
pub(super) async fn await_refreshed(
    rt: &OpenShellRuntime,
    w: &WorkspaceRef,
    name: &ProviderName,
    key: &str,
) -> Result<(), RuntimeError> {
    let deadline = deadline_after(rt.cfg.refresh_ready_timeout);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(entries) = tokio::time::timeout(left, refresh_status(rt, w, name, key)).await else {
            return Err(RuntimeError::Timeout);
        };
        let entries = entries?;
        if let Some(e) = entries.iter().find(|e| e.credential_key == key) {
            if e.status == "refreshed" {
                return Ok(());
            }
            // OpenShell saves an in-progress status with `Investigate` while a refresh runs, so a
            // crash mid-refresh is never mistaken for a fresh credential (SPA-718; M26a found it
            // on v0.1.9, and the pinned v0.1.5 gateway has the same statuses). That is not an
            // answer yet: the wait goes on, still bounded by `refresh_ready_timeout`, so a
            // refresh that never finishes still fails as a timeout, and `failed` with a recovery
            // is still rejected at once.
            if REFRESH_PENDING.contains(&e.status.as_str()) {
                pause(rt.cfg.refresh_poll_interval, deadline).await;
                if Instant::now() >= deadline {
                    return Err(RuntimeError::Timeout);
                }
                continue;
            }
            if let Some(
                RefreshRecovery::Reauthorize
                | RefreshRecovery::FixConfiguration
                | RefreshRecovery::Investigate,
            ) = recovery(e.recovery_action)
            {
                let msg = format!("credential refresh failed: {}", e.failure_code);
                return Err(rejected("FAILED_PRECONDITION", &truncate(&msg, TEXT_MAX)));
            }
        }
        if Instant::now() >= deadline {
            return Err(RuntimeError::Timeout);
        }
        pause(rt.cfg.refresh_poll_interval, deadline).await;
    }
}

/// A receipt's final outcome.
enum Done {
    /// The gateway's final state.
    State(State),
    /// The targeted incarnation is gone: the receipt is left out.
    Gone,
}

/// One receipt's wait: its target and, once final, its outcome.
struct Wait {
    sandbox: String,
    id: SandboxId,
    receipt: String,
    done: Option<Done>,
}

/// Waits up to `rotation_wait` for every receipt; one still open at the deadline is `Pending`.
pub(super) async fn await_receipts(
    rt: &OpenShellRuntime,
    w: &WorkspaceRef,
    name: &ProviderName,
    receipts: &[v1::ProviderMutationReceipt],
) -> Result<RotationReport, RuntimeError> {
    let mut waits = receipts
        .iter()
        .map(|r| {
            let d = r
                .desired
                .as_ref()
                .ok_or_else(|| protocol("receipt without a target"))?;
            let id = SandboxId::new(d.sandbox_id.clone())
                .map_err(|_| protocol("receipt sandbox id is not valid"))?;
            Ok(Wait {
                sandbox: d.sandbox.clone(),
                id,
                receipt: r.receipt_id.clone(),
                done: None,
            })
        })
        .collect::<Result<Vec<_>, RuntimeError>>()?;
    let deadline = deadline_after(rt.cfg.rotation_wait);
    while Instant::now() < deadline && waits.iter().any(|r| r.done.is_none()) {
        for r in waits.iter_mut().filter(|r| r.done.is_none()) {
            let left = deadline.saturating_duration_since(Instant::now());
            r.done = tokio::time::timeout(left, poll(rt, w, name, r))
                .await
                .ok()
                .flatten();
        }
        if waits.iter().any(|r| r.done.is_none()) {
            pause(rt.cfg.receipt_poll_interval, deadline).await;
        }
    }
    let sandboxes = waits
        .into_iter()
        .filter_map(|r| match r.done {
            Some(Done::Gone) => None,
            Some(Done::State(state)) => Some((r.id, state)),
            None => Some((r.id, State::Pending)),
        })
        .collect();
    Ok(RotationReport { sandboxes })
}

/// One poll: `None` while not final. A receipt `NotFound` is re-checked against the sandbox
/// (D13): gone or a different incarnation leaves it out; the same one is `Failed`; a failed
/// re-check stays open.
async fn poll(
    rt: &OpenShellRuntime,
    w: &WorkspaceRef,
    name: &ProviderName,
    r: &Wait,
) -> Option<Done> {
    let req = v1::GetSandboxProviderStatusRequest {
        workspace_scope: scope(w.as_str()),
        sandbox: r.sandbox.clone(),
        provider: name.to_string(),
        receipt_id: r.receipt.clone(),
    };
    let call = Call::read(rt, "GetSandboxProviderStatus", format!("{w}/{}", r.sandbox));
    let status = run(rt, &call, |mut c| {
        let q = req.clone();
        async move { c.get_sandbox_provider_status(q).await }
    })
    .await;
    match status {
        Ok(resp) => {
            use v1::ProviderReadinessState as S;
            match resp.status.map(|s| S::try_from(s.state)) {
                Some(Ok(S::Ready)) => Some(Done::State(State::Ready)),
                Some(Ok(S::Withheld)) => Some(Done::State(State::Withheld)),
                Some(Ok(S::Failed | S::Revoked)) => Some(Done::State(State::Failed)),
                _ => None,
            }
        }
        Err(RuntimeError::NotFound) => match sandbox::get(rt, w.as_str(), &r.sandbox).await {
            Err(RuntimeError::NotFound) => Some(Done::Gone),
            Ok(s) => match s.metadata {
                Some(m) if m.id == r.id.as_str() => Some(Done::State(State::Failed)),
                Some(_) => Some(Done::Gone),
                None => None,
            },
            Err(_) => None,
        },
        Err(_) => None,
    }
}

/// `now + wait`; a wait too large to represent is a deadline already passed, so the wait
/// times out at once (fail closed) instead of overflowing.
fn deadline_after(wait: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(wait).unwrap_or(now)
}
