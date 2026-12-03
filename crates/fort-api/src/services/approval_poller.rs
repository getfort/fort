//! fortd's own step-up pollers (design/03 §3.5, R86): one task per waiting challenge waits for
//! the IdP's tokens and decides through the book; no client call completes a decision
//! (APR-001). Every wait, the IdP's, the book's and the store's, races the task's cancel, so a
//! cancel or shutdown ends it at once; a decision the book has started writing still lands
//! whole (`decide_and_grant` runs in a task the book owns).

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use fort_core::approval::{StepUpChallenge, StepUpFailure};
use fort_core::stepup::{PrincipalOidc, StepUpProof};
use fort_core::{ApprovalId, ChallengeId, TimestampMs};
use fort_store::StoreError;
use fort_warden_approvals::{BookError, DecisionInput};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::approval::Inner;

/// How long a failed store or book attempt waits before the next.
const RETRY: Duration = Duration::from_secs(1);

/// How long past a challenge's expiry a poller may still try to record its end.
const GRACE: Duration = Duration::from_secs(30);

struct Entry {
    /// The approval its challenge is on.
    approval: ApprovalId,
    cancel: CancellationToken,
    changed: watch::Sender<u64>,
}

/// The live pollers and the setup tasks of `BeginDecision`, by challenge.
pub(crate) struct Pollers {
    live: Mutex<HashMap<ChallengeId, Entry>>,
    own: TaskTracker,
    fortd: TaskTracker,
    shutdown: CancellationToken,
}

/// One waiting challenge for its poller.
pub(crate) struct Job {
    pub challenge: StepUpChallenge,
    pub principal: PrincipalOidc,
    pub comment: Option<String>,
}

/// Removes the poller's entry and wakes its long-pollers however the task ends.
struct Gone<'a> {
    pollers: &'a Pollers,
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

impl Pollers {
    pub(crate) fn new(fortd: TaskTracker, shutdown: CancellationToken) -> Self {
        Self {
            live: Mutex::default(),
            own: TaskTracker::new(),
            fortd,
            shutdown,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<ChallengeId, Entry>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `f` as a task the pollers own, so dropping the caller cancels nothing in it; `None`
    /// once shutting down.
    pub(crate) fn detach<F>(&self, f: F) -> Option<tokio::task::JoinHandle<F::Output>>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        if self.shutdown.is_cancelled() || self.own.is_closed() {
            return None;
        }
        Some(self.own.spawn(self.fortd.track_future(f)))
    }

    /// The shutdown token the setup tasks race.
    pub(crate) fn shutdown(&self) -> &CancellationToken {
        &self.shutdown
    }

    /// Starts the poller of `job`; `false` once shutting down.
    pub(crate) fn spawn(&self, inner: Arc<Inner>, job: Job) -> bool {
        if self.shutdown.is_cancelled() || self.own.is_closed() {
            return false;
        }
        let id = job.challenge.id;
        let cancel = self.shutdown.child_token();
        let (changed, _) = watch::channel(0);
        self.lock().insert(
            id,
            Entry {
                approval: job.challenge.approval_id,
                cancel: cancel.clone(),
                changed,
            },
        );
        let fut = async move {
            let pollers = &inner.pollers;
            let _gone = Gone { pollers, id };
            run(&inner, &job, &cancel).await;
            inner.parts.oidc.forget(id);
        };
        self.own.spawn(self.fortd.track_future(fut));
        true
    }

    /// The challenges whose pollers run on approval `id`.
    pub(crate) fn on_approval(&self, id: ApprovalId) -> Vec<ChallengeId> {
        let live = self.lock();
        live.iter()
            .filter(|(_, e)| e.approval == id)
            .map(|(c, _)| *c)
            .collect()
    }

    /// Cancels `id`'s poller; `true` if one was running.
    pub(crate) fn cancel(&self, id: ChallengeId) -> bool {
        self.lock().get(&id).map(|e| e.cancel.cancel()).is_some()
    }

    /// Wakes when `id`'s poller ends; `None` when none runs.
    pub(crate) fn watch(&self, id: ChallengeId) -> Option<watch::Receiver<u64>> {
        self.lock().get(&id).map(|e| e.changed.subscribe())
    }

    /// Cancels every poller and setup task and waits for them.
    pub(crate) async fn drain(&self) {
        self.shutdown.cancel();
        self.own.close();
        self.own.wait().await;
    }
}

/// Waits for the proof and decides with it; records why the challenge ended otherwise.
async fn run(inner: &Inner, job: &Job, cancel: &CancellationToken) {
    let c = &job.challenge;
    let oidc = &inner.parts.oidc;
    let life = until(inner.clock.now(), c.expires_at).saturating_add(GRACE);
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
                let wait = until(inner.clock.now(), c.expires_at);
                if or_cancel(cancel, tokio::time::sleep(wait)).await.is_none() {
                    return;
                }
                Some(StepUpFailure::Expired)
            }
        }
        Ok(Ok(proof)) => match decide(inner, job, proof, cancel).await {
            Some(outcome) => outcome,
            None => return,
        },
    };
    if let Some(f) = failure {
        fail(inner, c, f, cancel).await;
    }
}

/// Decides with `proof`, retrying a store or book fault until the challenge expires: `Some(None)`
/// decided, `Some(Some(f))` the challenge fails with `f`, `None` cancelled.
async fn decide(
    inner: &Inner,
    job: &Job,
    proof: StepUpProof,
    cancel: &CancellationToken,
) -> Option<Option<StepUpFailure>> {
    let c = &job.challenge;
    loop {
        let input = DecisionInput {
            approval_id: c.approval_id,
            decision: c.decision,
            scope: c.scope,
            comment: job.comment.clone(),
            proof: proof.clone(),
            expected: c.binding_digest,
            now: inner.clock.now(),
        };
        let failure = match or_cancel(cancel, inner.parts.book.decide(input)).await? {
            Ok(_) => return Some(None),
            Err(BookError::NotPending(_)) => StepUpFailure::NotPending,
            Err(BookError::Expired) => StepUpFailure::Expired,
            Err(BookError::Stopped) => StepUpFailure::AgentStopped,
            Err(BookError::Ineligible(why)) => {
                tracing::debug!(challenge = %c.id, ?why, "step-up decider ineligible");
                StepUpFailure::Ineligible
            }
            // The store refuses a challenge that expired after the IdP's deadline check with the
            // same mismatch: record that as the expiry it is.
            Err(BookError::BindingMismatch) if inner.clock.now() >= c.expires_at => {
                StepUpFailure::Expired
            }
            Err(BookError::BindingMismatch) => StepUpFailure::Ineligible,
            Err(BookError::Store(_) | BookError::Internal | BookError::NotReady) => {
                if inner.clock.now() >= c.expires_at {
                    return Some(Some(StepUpFailure::Expired));
                }
                or_cancel(cancel, tokio::time::sleep(RETRY)).await?;
                continue;
            }
        };
        return Some(Some(failure));
    }
}

/// Records `f` on the challenge, retrying a store fault until its expiry plus the grace. Another
/// path that already ended it wins.
async fn fail(inner: &Inner, c: &StepUpChallenge, f: StepUpFailure, cancel: &CancellationToken) {
    let deadline = c.expires_at.saturating_add(GRACE);
    loop {
        let now = inner.clock.now();
        let Some(r) = or_cancel(cancel, inner.parts.step_ups.fail(c.id, f, now)).await else {
            return;
        };
        match r {
            Ok(()) | Err(StoreError::Conflict | StoreError::NotFound) => return,
            Err(_) if inner.clock.now() >= deadline => {
                tracing::warn!(challenge = %c.id, "step-up failure not recorded");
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
