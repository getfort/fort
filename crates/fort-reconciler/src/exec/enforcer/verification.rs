//! One owner per read/dispatch; all transitions run under the registry mutex.
use super::{
    Cause, Duration, Instant, OpId, Owner, SandboxObservation, StopReceipt, Target, VerificationKey,
};
impl Target {
    pub fn result_receipt(&self) -> Option<&StopReceipt> {
        self.receipt.as_ref().filter(|receipt| {
            !self.replaced
                && matches!(self.cause, Some(Cause::Switch(_)))
                && receipt.dispatched
                && receipt.owner.key == self.verification_key()
        })
    }
    pub fn begin_worker_dispatch(&mut self) -> Option<Owner> {
        if self.dispatching.is_some()
            || self.replaced
            || !self.verified()
            || self.proof.as_ref() != Some(&self.verification_key())
        {
            return None;
        }
        let owner = self.next_owner()?;
        self.dispatching = Some(owner.clone());
        Some(owner)
    }

    pub fn issue_worker(&mut self, owner: &Owner, op: OpId) -> bool {
        if self.dispatching.as_ref() != Some(owner)
            || self.verification_key() != owner.key
            || self.proof.as_ref() != Some(&owner.key)
            || !self.verified()
            || self.replaced
        {
            return false;
        }
        self.receipt = Some(StopReceipt {
            op,
            owner: owner.clone(),
            dispatched: true,
            reported: false,
        });
        true
    }
    pub fn verified(&self) -> bool {
        self.verified_identity.as_ref() == Some(&self.identity.proof_identity())
    }

    pub fn verification_key(&self) -> VerificationKey {
        VerificationKey {
            identity: self.identity.proof_identity(),
            slot: self.slot,
            episode: self.episode,
            observation: self.observation,
        }
    }

    fn next_owner(&mut self) -> Option<Owner> {
        let Some(next) = self.serial.checked_add(1) else {
            self.replaced = true;
            return None;
        };
        self.serial = next;
        Some(Owner {
            key: self.verification_key(),
            sequence: next,
        })
    }

    pub fn begin_read(&mut self) -> Option<Owner> {
        if self.reading.is_some() {
            return None;
        }
        let owner = self.next_owner()?;
        self.reading = Some(owner.clone());
        // A periodic read keeps only an already granted proof of this exact
        // unchanged key; any other proof is revoked. It never grants one: only
        // the completed read does, and its error or mismatch revokes this one.
        if self.replaced
            || !self.verified()
            || self.proof.as_ref() != Some(&self.verification_key())
        {
            self.proof = None;
        }
        Some(owner)
    }

    pub fn complete_read(
        &mut self,
        owner: &Owner,
        answer: Result<Option<SandboxObservation>, fort_core::runtime::RuntimeError>,
    ) -> bool {
        if self.reading.as_ref() != Some(owner) || self.verification_key() != owner.key {
            return false;
        }
        self.reading = None;
        self.next_read = Instant::now() + Duration::from_secs(1);
        self.touch();
        self.finish_verification(answer);
        true
    }

    pub fn begin_dispatch(&mut self) -> Option<Owner> {
        if self.dispatching.is_some()
            || self.replaced
            || self.covered
            || !self.verified()
            || self.proof.as_ref() != Some(&self.verification_key())
        {
            return None;
        }
        let owner = self.next_owner()?;
        self.dispatching = Some(owner.clone());
        Some(owner)
    }

    pub fn dispatch_ready(&self, owner: &Owner) -> bool {
        self.dispatching.as_ref() == Some(owner)
            && self.verification_key() == owner.key
            && self.proof.as_ref() == Some(&owner.key)
            && self.verified()
            && !self.replaced
            && !self.covered
    }

    /// Doubling 1 s → 30 s restriction backoff; only a rearm (new cause/epoch) clears it.
    pub fn back_off(&mut self) {
        self.backoff = if self.backoff.is_zero() {
            Duration::from_secs(1)
        } else {
            (self.backoff * 2).min(Duration::from_secs(30))
        };
        self.next_stop = Instant::now() + self.backoff;
    }

    pub fn release_unsent(&mut self, owner: &Owner) {
        if self.dispatching.as_ref() == Some(owner) {
            self.dispatching = None;
        }
    }

    pub fn claim_receipt(
        &mut self,
        owner: &Owner,
        op: OpId,
        current_cause: Option<Cause>,
    ) -> Option<StopReceipt> {
        if !self.dispatch_ready(owner) || self.cause.is_none() || self.cause != current_cause {
            return None;
        }
        let receipt = StopReceipt {
            op,
            owner: owner.clone(),
            dispatched: false,
            reported: false,
        };
        self.receipt = Some(receipt.clone());
        Some(receipt)
    }

    pub fn issue_receipt(&mut self, owner: &Owner, op: OpId, current_cause: Option<Cause>) -> bool {
        if !self.dispatch_ready(owner) || self.cause.is_none() || self.cause != current_cause {
            return false;
        }
        let Some(receipt) = self.receipt.as_mut() else {
            return false;
        };
        if receipt.op != op || receipt.owner != *owner {
            return false;
        }
        receipt.dispatched = true;
        true
    }
}
