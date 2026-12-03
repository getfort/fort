//! [`LocalApplyConfirmService`]: the backend of the console's local apply confirmation page
//! (design/18 §4, M08h5, AUTH-019). A local person confirms a pre-approval for a service account
//! or break-glass caller with a fresh password for the exact challenge begun for them. This is the
//! one place a local proof completes an apply row. Every authority check runs before anything of
//! the row is returned; every failure of them is one answer (`NotFound`). It shares no code path,
//! trait or store with the approvals' confirmation, so neither can complete the other.

use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use fort_authn::AuthnError;
use fort_authn::local::{
    ApplyConfirmOutcome, ApplyConfirmationView, ApplyWidening, ConfirmError, ConfirmRefusal,
    LocalApplyConfirmation, LocalChallengeProvider, LocalSessionVerifier, LocalVerifyError,
};
use fort_core::approval::{
    ChallengeState, Decision, GrantScope, StepUpChallenge, StepUpFailure, StepUpMethod,
};
use fort_core::identity::CallerPrincipal;
use fort_core::local_auth::{LocalPassword, LocalSessionHandle};
use fort_core::stepup::ApplyPurpose;
use fort_core::{ApprovalId, ChallengeId, TimestampMs};
use fort_store::StoreError;
use fort_store::types::ApplyStepUp;
use serde_json::Value;

use super::apply_stepup::{ApplyStepUpApi, Inner};
use super::apply_stepup_local::{holds_all, local_caller, parse_requirements};

/// Confirms apply pre-approvals for local people.
#[derive(Clone)]
pub struct LocalApplyConfirmService {
    api: Arc<Inner>,
    provider: Arc<LocalChallengeProvider>,
    sessions: Arc<dyn LocalSessionVerifier>,
}

impl std::fmt::Debug for LocalApplyConfirmService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalApplyConfirmService")
            .finish_non_exhaustive()
    }
}

impl LocalApplyConfirmService {
    /// The service over the apply step-up API's store, clock and config.
    pub fn new(
        api: &ApplyStepUpApi,
        provider: Arc<LocalChallengeProvider>,
        sessions: Arc<dyn LocalSessionVerifier>,
    ) -> Self {
        Self {
            api: Arc::clone(&api.inner),
            provider,
            sessions,
        }
    }

    /// The session, then the row and the person's right to it, in that order and before anything
    /// of the row is returned: the session verified (state, epoch, enabled); the row read into
    /// memory only (never sent), intact (`verify_binding`, `verify_local`), a local pre-approval
    /// for exactly this person at exactly this epoch; and every permission of the stored
    /// requirement pairs held now. Everything that fails is `NotFound`; a store fault is
    /// `Unavailable`.
    async fn authorise(
        &self,
        session: &LocalSessionHandle,
        id: ChallengeId,
    ) -> Result<(ApplyStepUp, Value), ConfirmError> {
        let who = self.sessions.verify(session).await.map_err(|e| match e {
            AuthnError::Unavailable => ConfirmError::Unavailable,
            _ => ConfirmError::NotFound,
        })?;
        let row = self
            .api
            .repo
            .get(id)
            .await
            .map_err(|_| ConfirmError::Unavailable)?
            .ok_or(ConfirmError::NotFound)?;
        let mine = matches!(
            who.caller().principal,
            CallerPrincipal::Principal { id, .. } if id == row.principal_id
        );
        if !mine
            || row.purpose != ApplyPurpose::Preapprove
            || row.method != StepUpMethod::LocalPassword
            || row.local_credential_epoch != Some(who.credential_epoch())
            || row.verify_binding().is_err()
            || row.verify_local().is_err()
        {
            return Err(ConfirmError::NotFound);
        }
        let summary: Value =
            serde_json::from_str(&row.summary_json).map_err(|_| ConfirmError::NotFound)?;
        let texts = strings(&summary, "requirements");
        let reqs = parse_requirements(&texts).ok_or(ConfirmError::NotFound)?;
        let caller = local_caller(row.principal_id, who.credential_epoch(), id);
        if !holds_all(&*self.api.services.authz, &caller, &reqs) {
            return Err(ConfirmError::NotFound);
        }
        Ok((row, summary))
    }

    /// Ends the challenge with `f`; another path that already ended it wins. The attempt slot is
    /// freed only when the store has the end (or already had one).
    async fn end(&self, row: &ApplyStepUp, f: StepUpFailure) {
        let done = self
            .api
            .repo
            .fail(row.id, f, self.api.approvals.clock.now())
            .await;
        if matches!(
            done,
            Ok(()) | Err(StoreError::Conflict | StoreError::NotFound)
        ) {
            self.provider.release(row.id);
        }
    }
}

impl LocalApplyConfirmService {
    /// Frees the attempt slots of this person's other challenges that the store says are over
    /// (completed, cancelled, failed or expired), so finished challenges never crowd out a new
    /// one. A challenge that cannot be read, or is still waiting, keeps its slot. The provider is
    /// this service's own, so every tracked id is an apply row: one the store does not have is
    /// gone (purged) and also frees its slot.
    async fn release_finished(&self, current: &ApplyStepUp) {
        let now = self.api.approvals.clock.now();
        for id in self.provider.tracked(current.principal_id) {
            if id == current.id {
                continue;
            }
            match self.api.repo.get(id).await {
                Ok(Some(r)) if r.state == ChallengeState::Waiting && r.expires_at > now => {}
                Ok(_) => self.provider.release(id),
                Err(_) => {}
            }
        }
    }
}

/// Whether the row can still be confirmed, else why not.
fn live(row: &ApplyStepUp, now: TimestampMs) -> Result<(), ConfirmError> {
    let why = match row.state {
        ChallengeState::Waiting if row.expires_at > now => return Ok(()),
        ChallengeState::Waiting => ConfirmRefusal::Expired,
        ChallengeState::Completed => ConfirmRefusal::AlreadyUsed,
        ChallengeState::Cancelled => ConfirmRefusal::Cancelled,
        ChallengeState::Abandoned => ConfirmRefusal::Abandoned,
        ChallengeState::Failed => match row.failure {
            Some(StepUpFailure::Expired) => ConfirmRefusal::Expired,
            _ => ConfirmRefusal::Abandoned,
        },
    };
    Err(ConfirmError::Refused(why))
}

fn strings(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn text(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_default()
}

/// The challenge `verify_from` reads, rebuilt from the row (as M08h3 does for OIDC): the
/// approver, their epoch, the binding and the lifetime. Nothing in it is shown or stored.
fn challenge_of(row: &ApplyStepUp) -> StepUpChallenge {
    StepUpChallenge {
        local_credential_epoch: row.local_credential_epoch,
        id: row.id,
        approval_id: ApprovalId::from_ulid(row.id.ulid()),
        principal_id: row.principal_id,
        decision: Decision::Approve,
        scope: GrantScope::Once,
        grant_hash: row.binding().hash(),
        nonce: row.nonce.clone(),
        method: StepUpMethod::LocalPassword,
        binding_digest: row.binding_digest,
        state: ChallengeState::Waiting,
        failure: None,
        created_at: row.created_at,
        expires_at: row.expires_at,
        consumed_at: None,
    }
}

#[async_trait]
impl LocalApplyConfirmation for LocalApplyConfirmService {
    async fn preview(
        &self,
        session: &LocalSessionHandle,
        challenge: ChallengeId,
    ) -> Result<ApplyConfirmationView, ConfirmError> {
        let (row, summary) = self.authorise(session, challenge).await?;
        live(&row, self.api.approvals.clock.now())?;
        let accounts = self
            .api
            .services
            .local_accounts
            .as_ref()
            .ok_or(ConfirmError::NotFound)?;
        let account = accounts
            .get_local(&self.api.services.deps.org, &row.principal_id)
            .await
            .map_err(|_| ConfirmError::Unavailable)?
            .ok_or(ConfirmError::NotFound)?;
        let widenings = summary
            .get("widenings")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|w| ApplyWidening {
                        d_code: text(w, "d_code"),
                        scope: text(w, "scope"),
                        subject: text(w, "subject"),
                        detail: text(w, "detail"),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(ApplyConfirmationView {
            approver: account.username.to_string(),
            bundle_hash: row.bundle_hash.prefixed(),
            base_hash: row.base_hash.map(|h| h.prefixed()).unwrap_or_default(),
            base_ir_hash: text(&summary, "base_ir_hash"),
            new_ir_hash: text(&summary, "new_ir_hash"),
            widenings,
            requirements: strings(&summary, "requirements"),
            expires_at: row.expires_at,
        })
    }

    async fn confirm(
        &self,
        session: &LocalSessionHandle,
        challenge: ChallengeId,
        password: &LocalPassword,
        source: IpAddr,
    ) -> Result<ApplyConfirmOutcome, ConfirmError> {
        let (row, _) = self.authorise(session, challenge).await?;
        live(&row, self.api.approvals.clock.now())?;
        self.release_finished(&row).await;
        let proof = match self
            .provider
            .verify_from(&challenge_of(&row), session, password, source)
            .await
        {
            Ok(p) => p,
            Err(LocalVerifyError::Wrong { remaining }) => {
                return Err(ConfirmError::WrongPassword { remaining });
            }
            Err(LocalVerifyError::Exhausted) => {
                self.end(&row, StepUpFailure::Abandoned).await;
                return Err(ConfirmError::Refused(ConfirmRefusal::Abandoned));
            }
            Err(LocalVerifyError::RateLimited) => return Err(ConfirmError::RateLimited),
            Err(LocalVerifyError::Busy) => return Err(ConfirmError::Busy),
            Err(LocalVerifyError::Unavailable) => return Err(ConfirmError::Unavailable),
            Err(LocalVerifyError::Stale) => return Err(ConfirmError::NotFound),
        };
        // The password check took time: every authority check runs again as the proof is stored,
        // and the store re-reads the approver's account in its own transaction.
        let (row, _) = self.authorise(session, challenge).await?;
        let done = self
            .api
            .repo
            .complete(
                row.id,
                &proof,
                self.api.ttl(ApplyPurpose::Preapprove),
                self.api.approvals.clock.now(),
            )
            .await;
        match done {
            Ok(d) => {
                self.provider.release(row.id);
                let valid_until = d.valid_until.ok_or(ConfirmError::Unavailable)?;
                Ok(ApplyConfirmOutcome::Confirmed { valid_until })
            }
            Err(StoreError::Conflict) => Err(ConfirmError::Refused(ConfirmRefusal::NotAllowed)),
            Err(StoreError::NotFound | StoreError::Constraint(_)) => Err(ConfirmError::NotFound),
            Err(_) => Err(ConfirmError::Unavailable),
        }
    }
}
