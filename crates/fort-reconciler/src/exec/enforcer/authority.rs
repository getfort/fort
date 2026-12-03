//! Opaque move-only requests: only the private raw-call invoker consumes a grant.
use super::{
    Enforcer, journal,
    non_worker::NonWorkerStopOffer,
    registry::{Owner, StopReceipt, Target},
    worker::WorkerStopOffer,
};
use crate::control::{RestrictionControl, lock, stop_call::StopCallCompletion};
use crate::exec::calls::{Answer, sandbox_key};
use fort_core::runtime::{OpId, SandboxRef};
use fort_store::types::StopNotIssued as Refusal;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

enum Purpose {
    Restriction { key: String, owner: Box<Owner> },
    Worker(Box<WorkerStopOffer>),
    NonWorker(Box<NonWorkerStopOffer>),
}
pub(crate) struct StopRequest {
    actor: Arc<Enforcer>,
    job: Arc<journal::Job>,
    purpose: Purpose,
    /// Set only once `consume` claimed the exact receipt for the raw call.
    issued: bool,
}
pub(crate) struct PreparedStop {
    request: StopRequest,
    /// None for an unnamed target, which has no verification key: its exact id is its proof.
    owner: Option<Owner>,
    key: String,
}
pub(crate) struct IssuedStop {
    pub(crate) sandbox: SandboxRef,
    pub(crate) op: OpId,
    pub(crate) cancel: CancellationToken,
    request: StopRequest,
    key: String,
    receipt: Option<StopReceipt>,
}
impl StopRequest {
    pub(super) fn restriction(
        actor: Arc<Enforcer>,
        key: String,
        owner: Owner,
        job: Arc<journal::Job>,
    ) -> Self {
        Self {
            actor,
            job,
            purpose: Purpose::Restriction {
                key,
                owner: Box::new(owner),
            },
            issued: false,
        }
    }
    pub(super) fn worker(actor: Arc<Enforcer>, offer: WorkerStopOffer) -> Self {
        Self {
            actor,
            job: offer.job.clone(),
            purpose: Purpose::Worker(Box::new(offer)),
            issued: false,
        }
    }
    pub(super) fn non_worker(actor: Arc<Enforcer>, offer: NonWorkerStopOffer) -> Self {
        Self {
            actor,
            job: offer.job.clone(),
            purpose: Purpose::NonWorker(Box::new(offer)),
            issued: false,
        }
    }
    pub(crate) fn cancellation(&self) -> CancellationToken {
        self.actor.control.cancel.clone()
    }
    pub(crate) fn tasks(&self) -> TaskTracker {
        self.actor.deps.tasks.clone()
    }
    pub(crate) fn finalizer(&self) -> Arc<journal::Job> {
        self.job.clone()
    }
    pub(crate) fn control_matches(&self, control: &Weak<RestrictionControl>) -> bool {
        control
            .upgrade()
            .is_some_and(|c| Arc::ptr_eq(&c, &self.actor.control))
    }
    pub(crate) async fn prepare(self) -> Result<PreparedStop, Refusal> {
        let sandbox = &self.job.context.target.sandbox;
        let key = format!("{}/{}", sandbox.workspace.as_str(), sandbox.name.as_str());
        let owner = match &self.purpose {
            Purpose::Restriction { owner, .. } => Some(owner.as_ref().clone()),
            Purpose::Worker(offer) => Some(worker_owner(&self.actor, offer, &key, sandbox).await?),
            Purpose::NonWorker(offer) if offer.unnamed.is_some() => {
                unnamed_wait(&self.actor, offer, sandbox).await?;
                None
            }
            Purpose::NonWorker(offer) => {
                Some(non_worker_owner(&self.actor, offer, &key, sandbox).await?)
            }
        };
        Ok(PreparedStop {
            request: self,
            owner,
            key,
        })
    }
}

/// A worker's offer waits for the target's proof, then re-derives its purpose from live facts.
async fn worker_owner(
    actor: &Arc<Enforcer>,
    offer: &WorkerStopOffer,
    key: &str,
    sandbox: &SandboxRef,
) -> Result<Owner, Refusal> {
    // Proof may be absent while a bounded reader owns it. Never manufacture timeout permission
    // here; only that reader can publish the exact proof.
    loop {
        // A finished lease drops its token without cancelling it, so the dropped waiter's
        // revocation must end this wait too: it settles as NotIssued instead of holding its job
        // and debt for proof that may never return.
        if actor.control.cancel.is_cancelled() || offer.pass.cancelled() || offer.revoked() {
            return Err(Refusal::ObsoletePurpose);
        }
        // A replaced, changed or absent target's proof can never come: the request settles
        // without a call.
        match proof_state(actor, key, sandbox) {
            Proof::Current => break,
            Proof::Gone => return Err(Refusal::IdentityMismatch),
            Proof::Pending => {}
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Last asynchronous purpose/mapping check is inside the tracked task.
    if !offer.refresh(actor).await {
        return Err(Refusal::ObsoletePurpose);
    }
    let registry = lock(&actor.registry);
    let target = registry.targets.get(key).ok_or(Refusal::IdentityMismatch)?;
    if &target.identity.sandbox != sandbox || !offer.restriction_ok(actor) {
        return Err(Refusal::IdentityMismatch);
    }
    // Allocation and transfer happen together in consume, not at this read.
    Ok(Owner {
        key: target.verification_key(),
        sequence: 0,
    })
}

/// The same for a non-worker offer, except that a target that can never be proven (gone,
/// replaced, or no longer the exact sandbox) ends the wait at once.
async fn non_worker_owner(
    actor: &Arc<Enforcer>,
    offer: &NonWorkerStopOffer,
    key: &str,
    sandbox: &SandboxRef,
) -> Result<Owner, Refusal> {
    loop {
        if actor.control.cancel.is_cancelled() || offer.cancel.is_cancelled() {
            return Err(Refusal::ObsoletePurpose);
        }
        match proof_state(actor, key, sandbox) {
            Proof::Current => break,
            Proof::Gone => return Err(Refusal::IdentityMismatch),
            Proof::Pending => {}
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if !offer.refresh().await {
        return Err(Refusal::ObsoletePurpose);
    }
    let registry = lock(&actor.registry);
    let target = registry.targets.get(key).ok_or(Refusal::IdentityMismatch)?;
    if &target.identity.sandbox != sandbox {
        return Err(Refusal::IdentityMismatch);
    }
    if !offer.restriction_ok(actor) {
        return Err(Refusal::ObsoletePurpose);
    }
    Ok(Owner {
        key: target.verification_key(),
        sequence: 0,
    })
}

impl PreparedStop {
    #[cfg(test)]
    pub(crate) async fn review_claim_boundary(&self) {
        self.request.actor.claim_hook.boundary().await;
    }
    /// This method contains no await. The caller immediately polls the raw Stop.
    pub(crate) fn consume(mut self) -> Result<IssuedStop, Refusal> {
        let actor = &self.request.actor;
        if actor.control.cancel.is_cancelled()
            || actor.control.stop_lifetime().ok() != Some(self.request.job.context.lifetime)
        {
            return Err(Refusal::ObsoletePurpose);
        }
        let op = self.request.job.op;
        let receipt = self.claim_receipt(op)?;
        self.request.issued = true;
        let sandbox = self.request.job.context.target.sandbox.clone();
        actor.stops.started(op, sandbox_key(&sandbox));
        actor.stops.ops.called(op, actor.deps.clock.now());
        actor.control.signal_ready();
        // Status bookkeeping must progress even while this raw Stop is held.
        // This only schedules a lease; it never awaits or owns the call.
        if !unnamed_job(&self.request.job) {
            actor.follow_up(self.request.job.context.target.agent);
        }
        Ok(IssuedStop {
            sandbox,
            op,
            cancel: actor.control.cancel.clone(),
            request: self.request,
            key: self.key,
            receipt,
        })
    }
    fn claim_receipt(&self, op: OpId) -> Result<Option<StopReceipt>, Refusal> {
        let actor = &self.request.actor;
        #[cfg(test)]
        if actor.claim_hook.refuses() {
            return Err(Refusal::IdentityMismatch);
        }
        if let (Purpose::NonWorker(offer), None) = (&self.request.purpose, &self.owner) {
            return claim_unnamed(actor, offer, op).map(|()| None);
        }
        let Some(owner) = self.owner.as_ref() else {
            return Err(Refusal::IdentityMismatch);
        };
        let mut registry = lock(&actor.registry);
        let target = registry
            .targets
            .get_mut(&self.key)
            .ok_or(Refusal::IdentityMismatch)?;
        if super::identity::Identity::recover(&self.request.job.context, target.identity.project)
            .map_or(true, |original| {
                original.proof_identity() != target.identity.proof_identity()
            })
            || target.verification_key() != owner.key
        {
            return Err(Refusal::IdentityMismatch);
        }
        Ok(Some(match &self.request.purpose {
            Purpose::Restriction { key, owner } => {
                let cause = actor.cause(target.identity.agent);
                if key != &self.key {
                    return Err(Refusal::IdentityMismatch);
                }
                let receipt = target
                    .claim_receipt(owner, op, cause)
                    .ok_or(Refusal::IdentityMismatch)?;
                if !target.issue_receipt(owner, op, cause) {
                    return Err(Refusal::IdentityMismatch);
                }
                receipt
            }
            Purpose::Worker(offer) => worker_receipt(actor, offer, target, owner, op)?,
            Purpose::NonWorker(offer) => non_worker_receipt(actor, offer, target, owner, op)?,
        }))
    }
}
impl IssuedStop {
    pub(crate) async fn complete(&mut self, completion: &StopCallCompletion) {
        let actor = &self.request.actor;
        let ok = matches!(completion, StopCallCompletion::Returned(Ok(())));
        actor.stops.returned(self.op, ok);
        actor.stops.ops.answered(
            self.op,
            match completion {
                StopCallCompletion::Returned(r) => Answer::of(r),
                _ => Answer::Failed,
            },
        );
        let unnamed = unnamed_job(&self.request.job);
        if let Some(receipt) = &self.receipt
            && let Some(target) = lock(&actor.registry).targets.get_mut(&self.key)
        {
            target.returned(receipt, ok);
        }
        if unnamed
            && let Some(id) = &self.request.job.context.target.sandbox.id
            && let Some(t) = lock(&actor.registry).unnamed.get_mut(id)
        {
            t.dispatching = false;
        }
        if !unnamed {
            actor.follow_up(self.request.job.context.target.agent);
        }
        self.request.job.complete(completion).await;
        if !unnamed {
            actor.follow_up(self.request.job.context.target.agent);
        }
    }
}

impl Drop for StopRequest {
    fn drop(&mut self) {
        if let Purpose::Restriction { key, owner } = &self.purpose
            && let Some(target) = lock(&self.actor.registry).targets.get_mut(key)
            && target.dispatching.as_ref() == Some(owner.as_ref())
        {
            // An unsent request (NotIssued) backs off before its exact owner is
            // released or anything is woken; a stale owner touches no newer episode.
            // An issued call's answer already applied its own backoff in `returned`.
            if !self.issued {
                target.back_off();
            }
            target.release_unsent(owner);
        }
        self.actor.control.signal();
    }
}

fn worker_receipt(
    actor: &Enforcer,
    offer: &WorkerStopOffer,
    target: &mut Target,
    owner: &Owner,
    op: OpId,
) -> Result<StopReceipt, Refusal> {
    if offer.op != op
        || !offer.restriction_ok(actor)
        || target.replaced
        || !target.verified()
        || target.proof.as_ref() != Some(&owner.key)
        || target.dispatching.is_some()
    {
        return Err(Refusal::IdentityMismatch);
    }
    // Serialized with cancel/finish of the actual worker lease, while
    // this target's proof/reservation is still locked and unchanged.
    if !actor
        .queue
        .transfer_stop(&offer.pass, offer.serial, &offer.state)
    {
        return Err(Refusal::ObsoletePurpose);
    }
    let owner = target
        .begin_worker_dispatch()
        .ok_or(Refusal::IdentityMismatch)?;
    if !target.issue_worker(&owner, op) {
        return Err(Refusal::IdentityMismatch);
    }
    target.receipt.clone().ok_or(Refusal::IdentityMismatch)
}

fn non_worker_receipt(
    actor: &Enforcer,
    offer: &NonWorkerStopOffer,
    target: &mut Target,
    owner: &Owner,
    op: OpId,
) -> Result<StopReceipt, Refusal> {
    if offer.op != op
        || !offer.restriction_ok(actor)
        || target.replaced
        || !target.verified()
        || target.proof.as_ref() != Some(&owner.key)
        || target.dispatching.is_some()
    {
        return Err(Refusal::IdentityMismatch);
    }
    // The caller's withdrawal and this transfer are one atomic step, while this target's proof
    // and reservation are locked and unchanged.
    if !offer.transfer() {
        return Err(Refusal::ObsoletePurpose);
    }
    let owner = target
        .begin_worker_dispatch()
        .ok_or(Refusal::IdentityMismatch)?;
    if !target.issue_worker(&owner, op) {
        return Err(Refusal::IdentityMismatch);
    }
    target.receipt.clone().ok_or(Refusal::IdentityMismatch)
}

enum Proof {
    /// The proof is published for the exact verification key.
    Current,
    /// A reader still owes it.
    Pending,
    /// The target is gone (an exact read found nothing), replaced, or no longer the exact
    /// sandbox the offer names.
    Gone,
}

/// A non-worker offer waits for its target's proof, but never for one that cannot come.
fn proof_state(actor: &Enforcer, key: &str, sandbox: &SandboxRef) -> Proof {
    let registry = lock(&actor.registry);
    let Some(t) = registry.targets.get(key) else {
        return Proof::Gone;
    };
    if t.replaced || t.absent || &t.identity.sandbox != sandbox {
        Proof::Gone
    } else if t.proof.as_ref() == Some(&t.verification_key()) && t.verified() {
        Proof::Current
    } else {
        Proof::Pending
    }
}

/// A job whose in-memory context is the shadow of a version-two one.
fn unnamed_job(job: &journal::Job) -> bool {
    job.context.target.agent == super::unnamed::no_agent()
}

/// A non-worker offer for an unnamed target waits for an exact read to prove it, and gives up
/// at once if it was replaced, withdrawn or changed (the label digest decides), or if a read
/// found it gone: there is nothing left to stop, and the request settles without a call.
async fn unnamed_wait(
    actor: &Arc<Enforcer>,
    offer: &NonWorkerStopOffer,
    sandbox: &SandboxRef,
) -> Result<(), Refusal> {
    loop {
        if actor.control.cancel.is_cancelled() || offer.cancel.is_cancelled() {
            return Err(Refusal::ObsoletePurpose);
        }
        // Relabelled since the row was issued is another identity: never stopped under it.
        let state = lock(&actor.registry).unnamed_of(sandbox).map(|t| {
            (
                t.verified,
                t.replaced || offer.unnamed != Some(t.digest),
                t.absent,
            )
        });
        match state {
            None | Some((_, true, _)) => return Err(Refusal::IdentityMismatch),
            Some((false, false, true)) => return Err(Refusal::ObsoletePurpose),
            Some((true, false, _)) => break,
            Some((false, false, false)) => {}
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if !offer.refresh().await {
        return Err(Refusal::ObsoletePurpose);
    }
    Ok(())
}

/// The claim of an unnamed quarantine Stop: the exact proven target, no other Stop of it in
/// flight, and the caller's withdrawal and this transfer one atomic step.
fn claim_unnamed(actor: &Enforcer, offer: &NonWorkerStopOffer, op: OpId) -> Result<(), Refusal> {
    let mut registry = lock(&actor.registry);
    let target = registry
        .unnamed
        .get_mut(
            offer
                .context
                .target
                .sandbox
                .id
                .as_ref()
                .ok_or(Refusal::IdentityMismatch)?,
        )
        .ok_or(Refusal::IdentityMismatch)?;
    if offer.op != op
        || offer.unnamed != Some(target.digest)
        || !target.verified
        || target.replaced
        || target.dispatching
    {
        return Err(Refusal::IdentityMismatch);
    }
    if !offer.transfer() {
        return Err(Refusal::ObsoletePurpose);
    }
    target.dispatching = true;
    Ok(())
}
