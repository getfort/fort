//! A Stop that belongs to neither the restriction actor nor a worker pass: the quarantine of a
//! managed sandbox no agent owns, and a probe sandbox of a run that no longer has rows.
//!
//! The caller (an adoption task) holds a cancel token and a predicate that says the purpose still
//! stands. Nothing stored authorises the call: the op row and its context only record what was
//! intended, and authority is derived again, after the target's proof is current, from the
//! predicate and the live restriction state, then moved into the call in one step with no await
//! (the same shape as a worker's offer).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::RuntimeWrite;
use fort_core::runtime::{OpId, RuntimeError, SandboxRef};
use fort_store::types::{
    NewRuntimeOp, NonWorkerStopPurpose, OpKind, StopContextV1, StopNotIssued, StopOwner,
};
use tokio_util::sync::CancellationToken;

use super::worker::WaitGuard;
use super::{Enforcer, authority::StopRequest, journal};
use crate::ReconcileError;
use crate::control::{lock, stop_call::StopCallCompletion};
use crate::exec::{evidence, ledger_events, ops};

/// Whether the purpose still stands, read fresh just before the call.
pub(crate) type Predicate =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// What the caller asks for.
pub(crate) struct NonWorkerStopRequest {
    /// The exact target, original sandbox id included.
    pub(crate) sandbox: SandboxRef,
    pub(crate) purpose: NonWorkerStopPurpose,
    /// The earlier op this one follows, never permission to replay it.
    pub(crate) predecessor: Option<OpId>,
    /// Cancelled when the caller no longer wants the Stop.
    pub(crate) cancel: CancellationToken,
    pub(crate) still_wanted: Predicate,
}

/// A durable, not yet authorised Stop. Dropping it before the call leaves an unsent row.
pub(crate) struct NonWorkerStopOffer {
    pub(crate) op: OpId,
    pub(super) context: StopContextV1,
    pub(super) cancel: CancellationToken,
    /// The target is an unnamed one, with the label digest of its version-two row: its context
    /// is that row's shadow, and only a target with this digest may be stopped by it.
    pub(super) unnamed: Option<[u8; 32]>,
    /// 0 waiting, 1 revoked by the caller, 2 transferred into the call.
    pub(super) state: Arc<AtomicU8>,
    still_wanted: Predicate,
    pub(super) job: Arc<journal::Job>,
}

impl NonWorkerStopOffer {
    /// The caller still wants it, and the purpose still stands.
    pub(super) async fn refresh(&self) -> bool {
        !self.cancel.is_cancelled()
            && self.state.load(Ordering::Acquire) == 0
            && (self.still_wanted)().await
    }

    /// A restriction cause for the target's agent is the actor's: it stops the sandbox itself.
    pub(super) fn restriction_ok(&self, e: &Enforcer) -> bool {
        self.unnamed.is_some() || e.cause(self.context.target.agent).is_none()
    }

    /// Moves the offer into the call, once, unless the caller already withdrew it.
    pub(super) fn transfer(&self) -> bool {
        !self.cancel.is_cancelled()
            && self
                .state
                .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }
}

/// Where the Stop of an orphan stands for the caller that owns `last` (its previous op and the
/// `up_reads` baseline it took once, when it first saw that op's call gone).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    /// The exact sandbox is observed down, or it is no longer the sandbox that was meant.
    Clear,
    /// The previous op's call is still live in this process: wait for its answer, send nothing.
    Attached(OpId),
    /// Send a new Stop (a fresh op, naming the old one as its predecessor).
    Resend(Option<OpId>),
    /// Someone else's Stop row or recovery stands, or no read has seen it up since the last call.
    Wait,
}

fn cause_text(purpose: NonWorkerStopPurpose) -> &'static str {
    match purpose {
        NonWorkerStopPurpose::OrphanQuarantine => "orphan_quarantine",
        NonWorkerStopPurpose::ProbeAbsentRun { .. } => "probe_absent_run",
    }
}

impl Enforcer {
    /// Fresh reads of the exact verified target that found it running (see `Target::up_reads`).
    pub(crate) fn up_reads(&self, sandbox: &SandboxRef) -> u64 {
        self.view(sandbox).map_or(0, |v| v.2)
    }

    /// The registry incarnation of the exact target: a Stop's read baseline belongs to it, and
    /// to no later entry for the same sandbox, whose counters start over.
    pub(crate) fn incarnation(&self, sandbox: &SandboxRef) -> Option<u64> {
        self.view(sandbox).map(|v| v.3)
    }

    /// `(gone, down, running reads)` of the exact target, named or unnamed. A named entry under
    /// the name speaks only for its own exact sandbox: a replaced or other one is history, and
    /// the exact sandbox may be an unnamed target now. Only an exact read decides gone (rule (a):
    /// an exact-id read that found another sandbox, or none); a sandbox the registry does not
    /// know yet is unknown (`None`), never gone.
    fn view(&self, sandbox: &SandboxRef) -> Option<(bool, bool, u64, u64)> {
        let key = format!("{}/{}", sandbox.workspace.as_str(), sandbox.name.as_str());
        let registry = lock(&self.registry);
        let named = registry.targets.get(&key);
        if let Some(t) = named.filter(|t| !t.replaced && &t.identity.sandbox == sandbox) {
            return Some((false, t.saw_down, t.up_reads, t.slot));
        }
        registry
            .unnamed_of(sandbox)
            .map(|t| (t.replaced, t.saw_down, t.up_reads, t.incarnation))
    }

    /// A Stop row or recovery on this exact sandbox that this route did not make: a worker's or
    /// the restriction actor's, an opaque wait that is never rewritten. One for another sandbox
    /// id under the name (a predecessor's) is not this one's, and never holds its quarantine.
    fn foreign_debt(&self, sandbox: &SandboxRef) -> bool {
        super::legacy::held(self, sandbox)
            || lock(&self.debt).values().any(|c| {
                c.target.sandbox.workspace == sandbox.workspace
                    && c.target.sandbox.name == sandbox.name
                    && (c.target.sandbox.id.is_none()
                        || sandbox.id.is_none()
                        || c.target.sandbox.id == sandbox.id)
                    && !matches!(c.owner, StopOwner::NonWorker { .. })
            })
    }

    /// The most recent row of this route still standing for this exact name (a row a previous
    /// process left, or a failed Stop that only an observation settles): a new op names it as its
    /// predecessor, and it stays debt.
    fn own_debt(&self, sandbox: &SandboxRef) -> Option<OpId> {
        lock(&self.debt)
            .iter()
            .filter(|(_, c)| {
                c.target.sandbox.workspace == sandbox.workspace
                    && c.target.sandbox.name == sandbox.name
                    && matches!(c.owner, StopOwner::NonWorker { .. })
            })
            .map(|(op, _)| *op)
            .max()
    }

    /// What a caller that owns `last` should do about `sandbox` now. Another owner's Stop row is
    /// an opaque wait, never rewritten; an op whose call is gone is not retried until a read
    /// newer than the caller's baseline has seen the sandbox running.
    pub(crate) fn stop_standing(
        &self,
        sandbox: &SandboxRef,
        last: Option<(OpId, u64)>,
    ) -> Standing {
        // Unknown is a wait, never Clear: Clear would let a Delete pass without its quarantine.
        let Some((gone, down, reads, _)) = self.view(sandbox) else {
            return Standing::Wait;
        };
        if gone || down {
            return Standing::Clear;
        }
        if self.foreign_debt(sandbox) {
            return Standing::Wait;
        }
        match last {
            Some((op, _)) if lock(&self.jobs).contains(&op) => Standing::Attached(op),
            // The row of the caller's own earlier call may stay debt: that holds no retry.
            Some((op, baseline)) if reads > baseline => Standing::Resend(Some(op)),
            Some(_) => Standing::Wait,
            // Nothing sent by this caller: a new op, naming a row of this route a previous
            // process left, if there is one.
            None => Standing::Resend(self.own_debt(sandbox)),
        }
    }

    /// Issues the durable Stop row for `request`'s exact target, with its context. The target
    /// must be registered, discovered (never mapped: a mapped sandbox is a worker's), unreplaced,
    /// and still the exact sandbox the caller names.
    pub(crate) async fn issue_non_worker(
        self: &Arc<Self>,
        request: &NonWorkerStopRequest,
    ) -> Result<NonWorkerStopOffer, ReconcileError> {
        let held = || ReconcileError::from(held());
        let key = format!(
            "{}/{}",
            request.sandbox.workspace.as_str(),
            request.sandbox.name.as_str()
        );
        // As in `view()`: a named entry under the name decides only for its own exact,
        // unreplaced sandbox; any other is history, and the exact sandbox may be unnamed now.
        let named = {
            let registry = lock(&self.registry);
            let exact = registry.targets.get(&key);
            exact
                .filter(|t| !t.replaced && t.identity.sandbox == request.sandbox)
                .map(|t| t.identity.clone())
        };
        // Rule (b): whatever the create or delete bookkeeping says (registered by a create that
        // was abandoned, ended, retrying), only a live mapping of this exact sandbox is a
        // worker's and refuses; the caller's purpose predicate rechecks ownership before the
        // call. An unreadable map refuses (fail closed).
        let named = match named {
            Some(mut identity) => {
                if self.mapped_live(&request.sandbox).await? {
                    return Err(held());
                }
                identity.agent_row = false;
                Some(Some(identity))
            }
            None => None,
        };
        let owner = StopOwner::NonWorker {
            purpose: request.purpose,
            predecessor: request.predecessor,
        };
        let op = ops::new_op_id()?;
        let lifetime = self.control.stop_lifetime()?;
        let mut new = stop_row(op, &request.sandbox, self.deps.clock.now());
        let (context, unnamed) = match named {
            Some(None) => return Err(held()),
            Some(Some(identity)) => {
                new.generation = Some(identity.generation);
                let context = identity.context(lifetime, owner)?;
                let job = journal::reserve(self, op, &context).ok_or_else(held)?;
                self.deps.ops.issue_stop(new, context.clone()).await?;
                return Ok(Self::offer(op, context, None, job, request));
            }
            None => {
                // No named target under the name: an unnamed one, when it is this exact sandbox.
                let target = {
                    let registry = lock(&self.registry);
                    registry
                        .unnamed_of(&request.sandbox)
                        .filter(|t| !t.replaced)
                        .map(|t| t.context(lifetime, request.predecessor, request.purpose))
                };
                let context = target.ok_or_else(held)?;
                let digest = context.target.labels_digest;
                (context, Some(digest))
            }
        };
        let shadow = super::unnamed::shadow(&context);
        let job = journal::reserve(self, op, &shadow).ok_or_else(held)?;
        self.deps.ops.issue_unnamed_stop(new, context).await?;
        Ok(Self::offer(op, shadow, unnamed, job, request))
    }

    /// The exact sandbox has a live mapping row: it is a worker's.
    async fn mapped_live(&self, sandbox: &SandboxRef) -> Result<bool, ReconcileError> {
        let Some(id) = &sandbox.id else {
            return Ok(false);
        };
        let row = self.deps.sandboxes.by_sandbox_id(id).await?;
        Ok(row.is_some_and(|r| r.ended_at.is_none()))
    }

    fn offer(
        op: OpId,
        context: StopContextV1,
        unnamed: Option<[u8; 32]>,
        job: Arc<journal::Job>,
        request: &NonWorkerStopRequest,
    ) -> NonWorkerStopOffer {
        NonWorkerStopOffer {
            op,
            context,
            cancel: request.cancel.clone(),
            unnamed,
            state: Arc::new(AtomicU8::new(0)),
            still_wanted: request.still_wanted.clone(),
            job,
        }
    }

    /// The durable intent, the attempt, then the call through the one private invoker. A failure
    /// before the call completes the row as never issued: nothing was sent.
    pub(crate) async fn submit_non_worker_stop(
        self: &Arc<Self>,
        offer: NonWorkerStopOffer,
    ) -> Result<StopCallCompletion, ReconcileError> {
        let StopOwner::NonWorker { purpose, .. } = offer.context.owner else {
            return Err(held().into());
        };
        let guard = WaitGuard::of(&offer.state);
        let intent = ledger_events::write_requested(
            None,
            offer.op,
            RuntimeWrite::Stop,
            offer.context.target.sandbox.name.as_str(),
            cause_text(purpose),
        );
        if let Err(error) = async {
            evidence::durable(&self.deps, StreamRef::System, intent).await?;
            ops::attempt(&self.deps, offer.op).await
        }
        .await
        {
            offer
                .job
                .complete(&StopCallCompletion::NotIssued(
                    StopNotIssued::ObsoletePurpose,
                ))
                .await;
            return Err(error);
        }
        let invoker = self.control.stop_invoker().ok_or_else(held)?;
        let request = StopRequest::non_worker(self.clone(), offer);
        let result = invoker.start(request).await.map_err(|_| held())?;
        drop(guard);
        Ok(result)
    }
}

fn held() -> RuntimeError {
    RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    }
}

/// The journal row of a quarantine Stop: no agent, no project, no generation until a named
/// target gives one.
fn stop_row(op: OpId, sandbox: &SandboxRef, now: fort_core::TimestampMs) -> NewRuntimeOp {
    let name = sandbox.name.as_str();
    NewRuntimeOp {
        id: op,
        kind: OpKind::StopSandbox,
        agent_id: None,
        project_id: None,
        generation: None,
        target: name.to_owned(),
        payload_digest: ops::PayloadDigest::new(
            OpKind::StopSandbox,
            sandbox.workspace.as_str(),
            name,
        )
        .finish(),
        now,
    }
}

#[cfg(test)]
#[path = "non_worker_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "non_worker_debt_tests.rs"]
mod debt_tests;

#[cfg(test)]
#[path = "replacement_tests.rs"]
mod replacement_tests;
