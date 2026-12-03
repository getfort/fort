//! [`LocalChallengeProvider`]: the one password check behind a local approval confirmation
//! (design/18 §4, AUTH-014, AUTH-018). It reads only its explicit arguments, the clock and, through
//! [`LocalAuth`], the session and its account; it holds no repository, so the service that calls
//! it ends a spent challenge. Five **completed** mismatches end a challenge; an attempt is
//! reserved before it hashes, so concurrent guesses can never exceed the five, and a rate limit, a
//! busy worker, a store error or a stale session only refunds its reservation.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use fort_core::PrincipalId;
use fort_core::approval::{ChallengeState, StepUpChallenge, StepUpMethod};
use fort_core::clock::Clock;
use fort_core::local_auth::{LocalPassword, LocalPasswordStepUp, LocalSessionHandle};
use fort_core::stepup::{StepUpError, StepUpEvidence, StepUpProof};
use fort_core::{ChallengeId, TimestampMs};

use super::fresh::FreshOutcome;
use super::service::LocalAuth;

/// Completed wrong passwords that end a challenge.
const MAX_WRONG: u8 = 5;
/// Open challenges tracked per person.
const MAX_OPEN_PER_PRINCIPAL: usize = 3;

/// Why a confirmation did not produce a proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalVerifyError {
    /// A completed mismatch; `remaining` attempts are left.
    Wrong {
        /// Attempts left before the challenge ends.
        remaining: u8,
    },
    /// Five completed mismatches: the challenge is spent.
    Exhausted,
    /// An attempt budget is spent. Not counted.
    RateLimited,
    /// The remaining attempts are in flight, or no hashing slot or table slot is free. Not counted.
    Busy,
    /// The store or hashing failed. Not counted.
    Unavailable,
    /// The challenge or the session no longer stands.
    Stale,
}

#[derive(Debug)]
struct Attempts {
    principal: PrincipalId,
    completed: u8,
    in_flight: u8,
    expires_at: TimestampMs,
    /// The store has the challenge's end. The entry stays until `expires_at` as a tombstone, so
    /// a request that read the challenge while it was waiting and resumes later finds it spent
    /// and cannot restart the count; it holds no slot.
    ended: bool,
}

type Table = Arc<Mutex<HashMap<ChallengeId, Attempts>>>;

fn lock(t: &Table) -> MutexGuard<'_, HashMap<ChallengeId, Attempts>> {
    t.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One reserved attempt. Dropping it unfinished (the request went away mid-hash) refunds it: the
/// guess's outcome is never delivered, so nothing is learned and nothing is owed.
pub(super) struct Reservation {
    table: Table,
    id: ChallengeId,
    live: bool,
}

impl Reservation {
    /// The guess completed as a mismatch: it counts. Returns the completed total.
    pub(super) fn count(mut self) -> u8 {
        self.live = false;
        let mut t = lock(&self.table);
        t.get_mut(&self.id).map_or(MAX_WRONG, |a| {
            a.in_flight = a.in_flight.saturating_sub(1);
            a.completed = a.completed.saturating_add(1);
            a.completed
        })
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.live {
            let mut t = lock(&self.table);
            if let Some(a) = t.get_mut(&self.id) {
                a.in_flight = a.in_flight.saturating_sub(1);
            }
        }
    }
}

/// The password check for local approval challenges.
pub struct LocalChallengeProvider {
    auth: Arc<LocalAuth>,
    clock: Arc<dyn Clock>,
    table: Table,
}

impl std::fmt::Debug for LocalChallengeProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalChallengeProvider")
            .finish_non_exhaustive()
    }
}

impl LocalChallengeProvider {
    /// The provider over `auth`'s sessions, budgets and hash workers.
    pub fn new(auth: Arc<LocalAuth>, clock: Arc<dyn Clock>) -> Self {
        Self {
            auth,
            clock,
            table: Table::default(),
        }
    }

    /// The only password check for a challenge. Every argument is explicit; nothing is ambient.
    /// In order: the snapshot and the session must agree (a stale one is `Stale`, nothing moves);
    /// an attempt is reserved **before** hashing; one fresh check runs; only a completed
    /// mismatch counts, and the fifth is `Exhausted`.
    pub async fn verify_from(
        &self,
        challenge: &StepUpChallenge,
        session: &LocalSessionHandle,
        password: &LocalPassword,
        source: IpAddr,
    ) -> Result<StepUpProof, LocalVerifyError> {
        let now = self.clock.now();
        let Some(epoch) = challenge.local_credential_epoch else {
            return Err(LocalVerifyError::Stale);
        };
        if challenge.method != StepUpMethod::LocalPassword
            || challenge.state != ChallengeState::Waiting
            || challenge.expires_at <= now
        {
            return Err(LocalVerifyError::Stale);
        }
        match self.auth.current(session).await {
            Ok((rec, _)) if rec.principal == challenge.principal_id && rec.epoch == epoch => {}
            Ok(_) => return Err(LocalVerifyError::Stale),
            Err(e) => return Err(map(FreshOutcome::from(e))),
        }
        // The session lookup took time: admission reads the clock again, so a request that
        // resumes after the challenge expired (and its entry was pruned) checks no password.
        let reservation = self.reserve(challenge, self.clock.now())?;
        match self.auth.verify_fresh(session, password, source).await {
            // The hash took time too: a proof is not issued for a challenge that expired meanwhile.
            FreshOutcome::Verified(_) if self.clock.now() >= challenge.expires_at => {
                Err(LocalVerifyError::Stale)
            }
            FreshOutcome::Verified(e) if e == epoch => Ok(StepUpProof {
                challenge: Some(challenge.id),
                method: StepUpMethod::LocalPassword,
                principal: challenge.principal_id,
                binding_digest: challenge.binding_digest,
                verified_at: self.clock.now(),
                auth_time: None,
                groups: Vec::new(),
                evidence: StepUpEvidence::LocalPassword {
                    credential_epoch: epoch,
                },
            }),
            FreshOutcome::Verified(_) => Err(LocalVerifyError::Stale),
            FreshOutcome::Mismatch => match reservation.count() {
                n if n >= MAX_WRONG => Err(LocalVerifyError::Exhausted),
                n => Err(LocalVerifyError::Wrong {
                    remaining: MAX_WRONG - n,
                }),
            },
            other => Err(map(other)),
        }
    }

    /// The challenges of `principal` that hold an attempt-table slot.
    pub fn tracked(&self, principal: PrincipalId) -> Vec<ChallengeId> {
        lock(&self.table)
            .iter()
            .filter(|(_, a)| a.principal == principal && !a.ended)
            .map(|(id, _)| *id)
            .collect()
    }

    /// Frees the slot of challenge `id` once it is durably over (completed, failed or cancelled
    /// in the store), so a later challenge of the same person is not refused for slots held by
    /// finished ones. The entry stays as a tombstone until the challenge's own expiry: a request
    /// that is already past its checks cannot find the count gone and start it again. A challenge
    /// still waiting, or with a guess in flight, keeps its slot and its counts: the caller
    /// releases only what the store says has ended.
    pub fn release(&self, id: ChallengeId) {
        let mut t = lock(&self.table);
        if let Some(a) = t.get_mut(&id)
            && a.in_flight == 0
        {
            a.ended = true;
        }
    }

    /// Reserves one attempt, counting completed mismatches and in-flight reservations apart,
    /// under one lock (see the module doc). An entry is never evicted: at capacity a new
    /// challenge's first attempt is `Busy`.
    pub(super) fn reserve(
        &self,
        c: &StepUpChallenge,
        now: TimestampMs,
    ) -> Result<Reservation, LocalVerifyError> {
        if c.expires_at <= now {
            return Err(LocalVerifyError::Stale);
        }
        let mut t = lock(&self.table);
        t.retain(|_, a| a.in_flight > 0 || a.expires_at > now);
        if !t.contains_key(&c.id) {
            let open = t
                .values()
                .filter(|a| a.principal == c.principal_id && !a.ended)
                .count();
            if open >= MAX_OPEN_PER_PRINCIPAL {
                return Err(LocalVerifyError::Busy);
            }
            t.insert(
                c.id,
                Attempts {
                    principal: c.principal_id,
                    completed: 0,
                    in_flight: 0,
                    expires_at: c.expires_at,
                    ended: false,
                },
            );
        }
        let a = t.get_mut(&c.id).ok_or(LocalVerifyError::Unavailable)?;
        if a.completed >= MAX_WRONG {
            return Err(LocalVerifyError::Exhausted);
        }
        if a.ended {
            return Err(LocalVerifyError::Stale);
        }
        if a.completed.saturating_add(a.in_flight) >= MAX_WRONG {
            return Err(LocalVerifyError::Busy);
        }
        a.in_flight += 1;
        Ok(Reservation {
            table: Arc::clone(&self.table),
            id: c.id,
            live: true,
        })
    }
}

fn map(o: FreshOutcome) -> LocalVerifyError {
    match o {
        FreshOutcome::RateLimited => LocalVerifyError::RateLimited,
        FreshOutcome::Busy => LocalVerifyError::Busy,
        FreshOutcome::Unavailable => LocalVerifyError::Unavailable,
        FreshOutcome::Stale | FreshOutcome::Verified(_) | FreshOutcome::Mismatch => {
            LocalVerifyError::Stale
        }
    }
}

/// The core trait is implemented only to close it: [`LocalChallengeProvider::verify_from`] is the
/// single entrance, so no caller reaches the password check without a source address and the
/// budgets. It always refuses (fail closed).
#[async_trait]
impl LocalPasswordStepUp for LocalChallengeProvider {
    async fn verify(
        &self,
        _challenge: &StepUpChallenge,
        _session: &LocalSessionHandle,
        _password: &LocalPassword,
    ) -> Result<StepUpProof, StepUpError> {
        Err(StepUpError::MethodUnavailable)
    }
}
