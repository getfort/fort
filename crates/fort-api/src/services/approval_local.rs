//! The local half of `BeginDecision` (design/18 §4, M25c): a signed-in local person gets a
//! password challenge instead of an OIDC device flow. The challenge is stored with its credential
//! epoch before the confirmation address is returned; the decision itself is taken only by
//! [`super::local_confirm`] after a fresh password, never by this call or any other RPC (APR-001).

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fort_core::approval::{ChallengeState, Decision, GrantScope, StepUpChallenge, StepUpMethod};
use fort_core::local_auth::CredentialEpoch;
use fort_core::notify::ApprovalEvent;
use fort_core::stepup::StepUpBinding;
use fort_core::{ChallengeId, PrincipalId, TimestampMs};
use fort_proto::v1::{BeginDecisionRequest, BeginDecisionResponse};
use fort_store::StoreError;

use super::approval::ApprovalServiceApi;
use crate::convert::approval::binding_summary;
use crate::convert::common::ts;
use crate::error::{ApiError, Refusal};

/// A local challenge lives at most this long (design/18 §4); the store enforces it too.
const LOCAL_TTL: Duration = Duration::from_mins(2);
/// How often a client is asked to poll `GetChallenge`.
const POLL: Duration = Duration::from_secs(2);
/// Comments held per person.
const MAX_PER_PRINCIPAL: usize = 3;

/// The begin comments of open local challenges, so the page can show them and the decision can
/// record exactly what was submitted. At most 3 per person, each at most 2,048 bytes (the 512
/// characters `BeginDecision` allows, four UTF-8 bytes each, so every accepted comment is kept
/// unchanged); an entry lives until its challenge ends or expires and is never evicted early.
#[derive(Default)]
pub(crate) struct LocalComments(Mutex<HashMap<ChallengeId, Entry>>);

struct Entry {
    principal: PrincipalId,
    text: String,
    expires_at: TimestampMs,
}

impl LocalComments {
    fn map(&self) -> MutexGuard<'_, HashMap<ChallengeId, Entry>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps `text` for `id`; `false` when the person already has three.
    pub(crate) fn insert(
        &self,
        principal: PrincipalId,
        id: ChallengeId,
        text: String,
        now: TimestampMs,
        expires_at: TimestampMs,
    ) -> bool {
        let mut m = self.map();
        m.retain(|_, e| e.expires_at > now);
        if m.values().filter(|e| e.principal == principal).count() >= MAX_PER_PRINCIPAL {
            return false;
        }
        m.insert(
            id,
            Entry {
                principal,
                text,
                expires_at,
            },
        );
        true
    }

    /// The comment of `id`, still held.
    pub(crate) fn get(&self, id: ChallengeId) -> Option<String> {
        self.map().get(&id).map(|e| e.text.clone())
    }

    /// Drops and returns the comment of `id`.
    pub(crate) fn take(&self, id: ChallengeId) -> Option<String> {
        self.map().remove(&id).map(|e| e.text)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map().len()
    }
}

impl ApprovalServiceApi {
    #[allow(
        clippy::too_many_lines,
        reason = "design/03 §3.5 steps 7–11 for a local person, in order"
    )]
    /// Steps 7–11 for a local person: store the challenge, keep the comment, announce it.
    /// `precheck` and the begin-rate check already passed.
    pub(crate) async fn begin_local(
        &self,
        req: &BeginDecisionRequest,
        a: &fort_core::approval::Approval,
        decisions: &[fort_core::approval::ApprovalDecisionRecord],
        who: (PrincipalId, CredentialEpoch),
        what: (Decision, GrantScope),
    ) -> Result<BeginDecisionResponse, ApiError> {
        let api = self.api()?;
        let ((principal, epoch), (decision, scope)) = (who, what);
        let now = api.clock.now();
        let expires_at = now.saturating_add(LOCAL_TTL).min(a.expires_at);
        if expires_at <= now {
            return Err(ApiError::Approval(Refusal::Expired));
        }
        let c = StepUpChallenge {
            local_credential_epoch: Some(epoch),
            id: ChallengeId::from_ulid(ulid::Ulid::generate()),
            approval_id: a.id,
            principal_id: principal,
            decision,
            scope,
            grant_hash: a.grant_hash,
            nonce: api.nonce.draw()?,
            method: StepUpMethod::LocalPassword,
            binding_digest: StepUpBinding {
                approval_id: a.id,
                grant_hash: a.grant_hash,
                decision,
                grant_scope: scope,
                principal,
            }
            .digest(),
            state: ChallengeState::Waiting,
            failure: None,
            created_at: now,
            expires_at,
            consumed_at: None,
        };
        let busy = || ApiError::Exhausted {
            reason: "open_challenges",
            retry_after: None,
        };
        let kept = !req.comment.is_empty();
        if kept
            && !api
                .local_comments
                .insert(principal, c.id, req.comment.clone(), now, expires_at)
        {
            return Err(busy());
        }
        let cap = api.config.approvals.max_open_challenges_per_principal;
        if let Err(e) = api.parts.step_ups.create(&c, cap).await {
            api.local_comments.take(c.id);
            return Err(match e {
                StoreError::Constraint("step_up_open") => busy(),
                // SPA-636: the account names no person yet; say what root must run.
                StoreError::Constraint("local_person_unrecorded") => ApiError::Precondition {
                    reason: "person_unrecorded",
                    message: "this local account cannot approve until root records the person \
                              it is for: sudo fort admin local attest <your principal id> \
                              --person <email>",
                },
                e => e.into(),
            });
        }
        api.parts.notifier.notify(ApprovalEvent::StepUpStarted {
            approval: a.id,
            principal,
            decision,
        });
        let agent = api.names(a, &[]).await?.agent;
        Ok(BeginDecisionResponse {
            challenge_id: c.id.to_string(),
            local_confirmation_uri: format!("/auth/local/confirm/{}", c.id),
            expires_time: Some(ts(c.expires_at)),
            poll_interval: prost_types::Duration::try_from(POLL).ok(),
            approval: Some(api.render(a, decisions, false).await?),
            binding_summary: binding_summary(a, &agent, decision, scope),
            ..BeginDecisionResponse::default()
        })
    }
}
