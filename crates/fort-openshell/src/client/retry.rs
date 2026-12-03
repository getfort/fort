//! One gateway call with deadline, retries and backoff (design/06 §3.12.6). The caller builds
//! the request once and clones it into each attempt, so every attempt carries the same
//! `request_id` and bytes (RTM-006). An interceptable write registers its intent immediately
//! before every attempt (ICP-004): OpenShell re-runs interceptors on a replay.

use std::future::Future;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fort_core::runtime::{OpId, RuntimeError};
use fort_core::time::MonotonicInstant;
use fort_core::write_intent::{WriteIntent, WriteKind};
use tonic::transport::Channel;
use tonic::{Response, Status};
use zeroize::Zeroizing;

use super::OpenShellRuntime;
use super::errors::{self, LOG_MAX, REDACTED};
use crate::pb::openshell::v1::open_shell_client::OpenShellClient;

/// One call: what it is, how long an attempt may take, and what a write registers.
pub(super) struct Call {
    /// The RPC, e.g. `CreateSandbox`.
    pub rpc: &'static str,
    /// Per attempt: `create_timeout` for `CreateSandbox`, else `rpc_timeout`.
    pub deadline: Duration,
    /// A write: a denial is counted and logged at `error`.
    pub write: bool,
    /// The interceptable writes only.
    pub intent: Option<WriteIntent>,
    /// The write's op.
    pub op: Option<OpId>,
    /// `<workspace>/<name>`, for logs.
    pub target: String,
    /// Copies of the secret values sent, to scrub errors and logs; empty except for providers.
    pub secrets: Vec<Zeroizing<String>>,
}

impl Call {
    /// A read of `target`.
    pub(super) fn read(rt: &OpenShellRuntime, rpc: &'static str, target: String) -> Self {
        Self {
            rpc,
            deadline: rt.cfg.rpc_timeout,
            write: false,
            intent: None,
            op: None,
            target,
            secrets: Vec::new(),
        }
    }

    /// A write of `target` under `op` (no intent: not interceptable).
    pub(super) fn write(
        rt: &OpenShellRuntime,
        rpc: &'static str,
        op: OpId,
        target: String,
    ) -> Self {
        Self {
            write: true,
            op: Some(op),
            ..Self::read(rt, rpc, target)
        }
    }

    /// Names the sandbox a delete is for in the registered intent, when the caller knows its id
    /// (the interceptor's post-commit carries only that id, SPA-619).
    pub(super) fn sandbox(mut self, id: Option<&str>) -> Self {
        if let (Some(intent), Some(id)) = (self.intent.as_mut(), id) {
            id.clone_into(&mut intent.sandbox_id);
        }
        self
    }

    /// Adds the write intent `kind` for `name` in `workspace`.
    pub(super) fn intent(
        mut self,
        kind: WriteKind,
        workspace: &str,
        name: &str,
        fingerprint: String,
    ) -> Self {
        self.intent = self.op.map(|request_id| WriteIntent {
            kind,
            request_id,
            workspace: workspace.to_owned(),
            target: name.to_owned(),
            fingerprint,
            sandbox_id: String::new(),
            registered_at: MonotonicInstant(0),
        });
        self
    }
}

/// Runs `f` until it succeeds, fails for good, or the attempts run out (`Unavailable`).
pub(super) async fn run<T, F, Fut>(
    rt: &OpenShellRuntime,
    call: &Call,
    mut f: F,
) -> Result<T, RuntimeError>
where
    F: FnMut(OpenShellClient<Channel>) -> Fut,
    Fut: Future<Output = Result<Response<T>, Status>>,
{
    let cfg = &rt.cfg;
    let attempts = cfg.retry_max_attempts.max(1);
    for n in 1..=attempts {
        if let Some(intent) = &call.intent
            && rt.intents.register(intent.clone()).is_err()
        {
            tracing::warn!(rpc = call.rpc, target = %call.target, "write-intent registry full; write not attempted");
            return Err(RuntimeError::Unavailable {
                retry_after: cfg.retry_initial_backoff,
            });
        }
        let status = match tokio::time::timeout(call.deadline, f(rt.client.clone())).await {
            Ok(Ok(resp)) => return Ok(resp.into_inner()),
            Ok(Err(status)) => status,
            Err(_) => Status::deadline_exceeded("client deadline"),
        };
        log_status(call, &status);
        if !retry_in_place(call.write, &status) {
            return Err(failed(rt, call, &status));
        }
        if n < attempts {
            let delay = backoff(cfg.retry_initial_backoff, cfg.retry_max_backoff, n);
            tokio::time::sleep(delay).await;
        }
    }
    Err(RuntimeError::Unavailable {
        retry_after: cfg.retry_max_backoff,
    })
}

/// A write the gateway refused with its own reason: that reason and the scrubbed, cut message at
/// `warn` (SPA-620: the ledger keeps neither in v0, SPA-630).
fn log_refusal(call: &Call, status: &Status) {
    let Some(reason) = call
        .write
        .then(|| errors::openshell_reason(status))
        .flatten()
    else {
        return;
    };
    let reason = errors::loggable_reason(&reason);
    let op = call.op.map(|o| o.to_string()).unwrap_or_default();
    let msg = errors::scrub(status.message(), &call.secrets);
    let message = if msg == REDACTED {
        String::new()
    } else {
        errors::truncate(&msg, LOG_MAX)
    };
    tracing::warn!(rpc = call.rpc, op = %op, target = %call.target, reason = %reason, message = %message, "gateway refused a write");
}

/// Whether a failed attempt is sent again under the same `request_id`: a retryable code, unless
/// it is a write the gateway answered with its own reason. That write was admitted under this
/// id, and a same-id retry can only come back `REQUEST_OUTCOME_UNCERTAIN` (SPA-620), so the caller
/// settles it and sends any new attempt under a new op.
pub(super) fn retry_in_place(write: bool, status: &Status) -> bool {
    let answered = write && errors::openshell_reason(status).is_some();
    errors::retryable(status.code()) && !answered
}

/// Maps a final status; a denied write is counted and logged without the gateway's message.
fn failed(rt: &OpenShellRuntime, call: &Call, status: &Status) -> RuntimeError {
    log_refusal(call, status);
    let err = errors::map(status, &call.secrets);
    if let (true, RuntimeError::Denied { reason }) = (call.write, &err) {
        rt.counters.add(reason);
        let op = call.op.map(|o| o.to_string()).unwrap_or_default();
        tracing::error!(rpc = call.rpc, reason = %reason, op = %op, target = %call.target, "runtime write denied");
    }
    err
}

/// The gateway's message at `debug` only, scrubbed and cut; skipped when scrubbing dropped it.
fn log_status(call: &Call, status: &Status) {
    let msg = errors::scrub(status.message(), &call.secrets);
    if msg == REDACTED {
        return;
    }
    tracing::debug!(
        rpc = call.rpc,
        code = errors::code_name(status.code()),
        message = %errors::truncate(&msg, LOG_MAX),
        "gateway call failed"
    );
}

/// `min(initial · 2^(n−1), max)` scaled by a factor in `[0.80, 1.20]`.
pub(super) fn backoff(initial: Duration, max: Duration, n: u32) -> Duration {
    let shift = n.saturating_sub(1).min(31);
    let base = initial.saturating_mul(1u32 << shift).min(max);
    let ms = u64::try_from(base.as_millis()).unwrap_or(u64::MAX);
    let r = jitter();
    Duration::from_millis(ms.saturating_mul(80 + r % 41) / 100)
}

/// A pseudo-random number from std's `RandomState` over a process-wide counter (no new
/// dependency; jitter needs no cryptographic quality).
pub(super) fn jitter() -> u64 {
    static N: AtomicU64 = AtomicU64::new(0);
    std::collections::hash_map::RandomState::new().hash_one(N.fetch_add(1, Ordering::Relaxed))
}
