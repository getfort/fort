//! The pollers of apply step-up challenges (AUTH-019, design/03 §3.18): one task per waiting
//! challenge waits for the IdP's tokens and completes the row through `ApplyStepUpRepo`. They
//! never touch the approval book or `StepUpRepo`, and no client call completes a challenge
//! (a bearer is not proof, APR-001). Every wait races the task's cancel, so a cancel or
//! shutdown ends it at once.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fort_core::approval::{StepUpChallenge, StepUpFailure};
use fort_core::stepup::{PrincipalOidc, StepUpProof};
use fort_core::{ChallengeId, TimestampMs};
use fort_store::StoreError;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::apply_stepup::Inner;

/// How long a failed store attempt waits before the next.
const RETRY: Duration = Duration::from_secs(1);

/// How long past a challenge's expiry a poller may still try to record its end.
const GRACE: Duration = Duration::from_secs(30);

struct Entry {
    cancel: CancellationToken,
    changed: watch::Sender<u64>,
}

/// The live pollers, by challenge.
pub(crate) struct ApplyPollers {
    live: Mutex<HashMap<ChallengeId, Entry>>,
    shutdown: CancellationToken,
}

/// One waiting challenge for its poller.
pub(crate) struct Job {
    pub challenge: StepUpChallenge,
    pub principal: PrincipalOidc,
    /// How long the completed proof may be used.
    pub ttl: Duration,
}

/// Removes the poller's entry and wakes its long-pollers however the task ends.
struct Gone<'a> {
    pollers: &'a ApplyPollers,
    id: ChallengeId,
}

impl Drop for Gone<'_> {
    fn drop(&mut self) {
        if let Some(e) = self.pollers.lock().remove(&self.id) {
            e.changed.send_modify(|n| *n = n.wrapping_add(1));
        }
    }
}

/// Runs `f` unless `cancel` fires first.
async fn or_cancel<T>(cancel: &CancellationToken, f: impl Future<Output = T>) -> Option<T> {
    tokio::select! {
        () = cancel.cancelled() => None,
        v = f => Some(v),
    }
}

/// The time from `now` until `at`.
fn until(now: TimestampMs, at: TimestampMs) -> Duration {
    let ms = at.as_millis().saturating_sub(now.as_millis());
    Duration::from_millis(u64::try_from(ms).unwrap_or(0))
}

impl ApplyPollers {
    pub(crate) fn new(shutdown: CancellationToken) -> Self {
        Self {
            live: Mutex::default(),
            shutdown,
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<ChallengeId, Entry>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The shutdown token the setup tasks race.
    pub(crate) fn shutdown(&self) -> &CancellationToken {
        &self.shutdown
    }

    /// Starts the poller of `job` on `inner`'s tasks; `false` once shutting down.
    pub(crate) fn spawn(&self, inner: Arc<Inner>, job: Job) -> bool {
        if self.shutdown.is_cancelled() {
            return false;
        }
        let id = job.challenge.id;
        let cancel = self.shutdown.child_token();
        let (changed, _) = watch::channel(0);
        self.lock().insert(
            id,
            Entry {
                cancel: cancel.clone(),
                changed,
            },
        );
        let tasks = inner.approvals.parts.tasks.clone();
        tasks.spawn(async move {
            let _gone = Gone {
                pollers: &inner.pollers,
                id,
            };
            run(&inner, &job, &cancel).await;
            inner.approvals.parts.oidc.forget(id);
        });
        true
    }

    /// Cancels `id`'s poller; `true` if one was running.
    pub(crate) fn cancel(&self, id: ChallengeId) -> bool {
        self.lock().get(&id).map(|e| e.cancel.cancel()).is_some()
    }

    /// Wakes when `id`'s poller ends; `None` when none runs.
    pub(crate) fn watch(&self, id: ChallengeId) -> Option<watch::Receiver<u64>> {
        self.lock().get(&id).map(|e| e.changed.subscribe())
    }
}

/// Waits for the proof and completes with it; records why the challenge ended otherwise.
async fn run(inner: &Inner, job: &Job, cancel: &CancellationToken) {
    let c = &job.challenge;
    let oidc = &inner.approvals.parts.oidc;
    let life = until(inner.approvals.clock.now(), c.expires_at).saturating_add(GRACE);
    let awaited = tokio::time::timeout(life, oidc.await_proof(c, &job.principal));
    let Some(proof) = or_cancel(cancel, awaited).await else {
        return;
    };
    let failure = match proof {
        Err(_) => Some(StepUpFailure::Expired),
        Ok(Err(e)) => {
            if let Some(f) = e.failure() {
                Some(f)
            } else {
                // Not the challenge's end (an internal error, a mismatch): it ends at its expiry.
                let wait = until(inner.approvals.clock.now(), c.expires_at);
                if or_cancel(cancel, tokio::time::sleep(wait)).await.is_none() {
                    return;
                }
                Some(StepUpFailure::Expired)
            }
        }
        Ok(Ok(proof)) => match complete(inner, job, &proof, cancel).await {
            Some(outcome) => outcome,
            None => return,
        },
    };
    if let Some(f) = failure {
        fail(inner, c, f, cancel).await;
    }
}

/// Completes with `proof`, retrying a store fault until the challenge expires: `Some(None)`
/// completed (or no longer waiting: nothing to record), `Some(Some(f))` the challenge fails with
/// `f`, `None` cancelled.
async fn complete(
    inner: &Inner,
    job: &Job,
    proof: &StepUpProof,
    cancel: &CancellationToken,
) -> Option<Option<StepUpFailure>> {
    let c = &job.challenge;
    loop {
        let now = inner.approvals.clock.now();
        let done = or_cancel(cancel, inner.repo.complete(c.id, proof, job.ttl, now)).await?;
        return match done {
            // Completed, or no longer waiting (cancelled, expired or abandoned meanwhile): stop,
            // and forget the device code.
            Ok(_) | Err(StoreError::Conflict | StoreError::NotFound) => Some(None),
            // The store refused the row or the proof (a binding mismatch, a non-OIDC proof): the
            // challenge ends, no retry.
            Err(StoreError::Constraint(_)) => Some(Some(StepUpFailure::Ineligible)),
            Err(_) => {
                if inner.approvals.clock.now() >= c.expires_at {
                    return Some(Some(StepUpFailure::Expired));
                }
                or_cancel(cancel, tokio::time::sleep(RETRY)).await?;
                continue;
            }
        };
    }
}

/// Records `f` on the challenge, retrying a store fault until its expiry plus the grace. Another
/// path that already ended it wins.
async fn fail(inner: &Inner, c: &StepUpChallenge, f: StepUpFailure, cancel: &CancellationToken) {
    let deadline = c.expires_at.saturating_add(GRACE);
    loop {
        let now = inner.approvals.clock.now();
        let Some(r) = or_cancel(cancel, inner.repo.fail(c.id, f, now)).await else {
            return;
        };
        match r {
            Ok(()) | Err(StoreError::Conflict | StoreError::NotFound) => return,
            Err(_) if inner.approvals.clock.now() >= deadline => {
                tracing::warn!(challenge = %c.id, "apply step-up failure not recorded");
                return;
            }
            Err(_) => {
                if or_cancel(cancel, tokio::time::sleep(RETRY)).await.is_none() {
                    return;
                }
            }
        }
    }
}
