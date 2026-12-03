//! [`LocalConfirmService`]: the backend of the console's local confirmation page (design/18 §4,
//! M25c). A decision by a local person needs a fresh password for the exact challenge begun for
//! it, so this is the one place a local proof is turned into a decision. Every authority check
//! runs before any call data is read; every failure of them is one answer (`NotFound`).

use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use fort_authn::AuthnError;
use fort_authn::local::{
    ConfirmError, ConfirmOutcome, ConfirmRefusal, ConfirmationView, LocalChallengeProvider,
    LocalConfirmation, LocalSessionVerifier, LocalVerifyError, QuorumProgress, RecordedVote,
    VerifiedLocalCaller,
};
use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ChallengeState, Decision, StepUpChallenge, StepUpFailure,
    StepUpMethod,
};
use fort_core::identity::{AuthzTarget, CallerPrincipal, Permission};
use fort_core::local_auth::{LocalPassword, LocalSessionHandle};
use fort_core::{ChallengeId, TimestampMs};
use fort_warden_approvals::render::{RenderLimit, approval_view};
use fort_warden_approvals::{BookError, DecideOutcome, DecisionInput, Ineligibility};

use super::approval::{ApprovalApi, Inner};

/// Confirms approvals for local people.
#[derive(Clone)]
pub struct LocalConfirmService {
    api: Arc<Inner>,
    provider: Arc<LocalChallengeProvider>,
    sessions: Arc<dyn LocalSessionVerifier>,
}

impl std::fmt::Debug for LocalConfirmService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalConfirmService")
            .finish_non_exhaustive()
    }
}

impl LocalConfirmService {
    /// The service over the approval API's book, stores and clock.
    pub fn new(
        api: &ApprovalApi,
        provider: Arc<LocalChallengeProvider>,
        sessions: Arc<dyn LocalSessionVerifier>,
    ) -> Self {
        Self {
            api: Arc::clone(&api.inner),
            provider,
            sessions,
        }
    }

    /// The session, its challenge and the person's right to see the approval, in that order
    /// and before anything of the call is read: the session verified (state, epoch, enabled);
    /// the challenge is a local one of this person at this epoch; `approvals:read` on its
    /// project, found by a metadata-only read. Everything that fails is `NotFound`; only a store
    /// fault says more.
    async fn authorise(
        &self,
        session: &LocalSessionHandle,
        id: ChallengeId,
    ) -> Result<(VerifiedLocalCaller, StepUpChallenge), ConfirmError> {
        let who = self.sessions.verify(session).await.map_err(|e| match e {
            AuthnError::Unavailable => ConfirmError::Unavailable,
            _ => ConfirmError::NotFound,
        })?;
        let c = self
            .api
            .parts
            .step_ups
            .get(id)
            .await
            .map_err(|_| ConfirmError::Unavailable)?
            .ok_or(ConfirmError::NotFound)?;
        let mine = matches!(
            who.caller().principal,
            CallerPrincipal::Principal { id, .. } if id == c.principal_id
        );
        if !mine
            || c.method != StepUpMethod::LocalPassword
            || c.local_credential_epoch != Some(who.credential_epoch())
        {
            return Err(ConfirmError::NotFound);
        }
        let project = self
            .api
            .parts
            .approvals
            .project_of(c.approval_id)
            .await
            .map_err(|_| ConfirmError::Unavailable)?
            .ok_or(ConfirmError::NotFound)?;
        let may = self.api.authz.check(
            who.caller(),
            Permission::ApprovalsRead,
            AuthzTarget::Project(project),
        );
        if !may {
            return Err(ConfirmError::NotFound);
        }
        Ok((who, c))
    }

    async fn load(
        &self,
        c: &StepUpChallenge,
    ) -> Result<(Approval, Vec<ApprovalDecisionRecord>), ConfirmError> {
        self.api
            .parts
            .approvals
            .get(c.approval_id)
            .await
            .map_err(|_| ConfirmError::Unavailable)?
            .ok_or(ConfirmError::NotFound)
    }
}

/// Whether the challenge can still be confirmed, else why not.
fn live(c: &StepUpChallenge, now: TimestampMs) -> Result<(), ConfirmError> {
    let why = match c.state {
        ChallengeState::Waiting if c.expires_at > now => return Ok(()),
        ChallengeState::Waiting => ConfirmRefusal::Expired,
        ChallengeState::Completed => ConfirmRefusal::AlreadyUsed,
        ChallengeState::Cancelled => ConfirmRefusal::Cancelled,
        ChallengeState::Abandoned => ConfirmRefusal::Abandoned,
        ChallengeState::Failed => match c.failure {
            Some(StepUpFailure::Expired) => ConfirmRefusal::Expired,
            Some(StepUpFailure::AgentStopped) => ConfirmRefusal::Stopped,
            Some(StepUpFailure::NotPending | StepUpFailure::Ineligible) => {
                ConfirmRefusal::NotAllowed
            }
            _ => ConfirmRefusal::Abandoned,
        },
    };
    Err(ConfirmError::Refused(why))
}

#[async_trait]
impl LocalConfirmation for LocalConfirmService {
    async fn preview(
        &self,
        session: &LocalSessionHandle,
        challenge: ChallengeId,
    ) -> Result<ConfirmationView, ConfirmError> {
        let (_, c) = self.authorise(session, challenge).await?;
        live(&c, self.api.clock.now())?;
        let (a, decisions) = self.load(&c).await?;
        let limit =
            usize::try_from(self.api.config.approvals.render.api_max_bytes).unwrap_or(16_384);
        let view = approval_view(&a, RenderLimit::Bytes(limit));
        let names = self
            .api
            .names(&a, &decisions)
            .await
            .map_err(|_| ConfirmError::Unavailable)?;
        let agent = self
            .api
            .parts
            .agents
            .get(a.agent_id)
            .await
            .map_err(|_| ConfirmError::Unavailable)?
            .ok_or(ConfirmError::NotFound)?;
        let quorum = (a.required_approvals > 1).then(|| QuorumProgress {
            required: u32::from(a.required_approvals),
            votes: decisions
                .iter()
                .filter(|d| d.decision == Decision::Approve)
                .map(|d| RecordedVote {
                    approver: d
                        .principal_id
                        .and_then(|p| names.principals.get(&p).cloned())
                        .unwrap_or_default(),
                    at: d.at,
                    counts: d.voided.is_none(),
                })
                .collect(),
        });
        Ok(ConfirmationView {
            approval_id: a.id,
            agent: names.agent,
            project: agent.agent.project_name.to_string(),
            server: server_name(&a),
            tool: a.tool.clone(),
            notice: view.notice,
            arguments: view.arguments,
            grant_hash_prefix: view.grant_hash_prefix,
            truncated: view.truncated,
            decision: c.decision,
            scope: c.scope,
            expires_at: c.expires_at.min(a.expires_at),
            comment: self.api.local_comments.get(c.id),
            quorum,
        })
    }

    async fn confirm(
        &self,
        session: &LocalSessionHandle,
        challenge: ChallengeId,
        password: &LocalPassword,
        source: IpAddr,
    ) -> Result<ConfirmOutcome, ConfirmError> {
        let (_, c) = self.authorise(session, challenge).await?;
        live(&c, self.api.clock.now())?;
        // A cut call cannot be confirmed here: the person would approve what they cannot read.
        let (a, _) = self.load(&c).await?;
        let limit =
            usize::try_from(self.api.config.approvals.render.api_max_bytes).unwrap_or(16_384);
        if approval_view(&a, RenderLimit::Bytes(limit)).truncated {
            return Err(ConfirmError::Refused(ConfirmRefusal::NotAllowed));
        }
        self.release_finished(&c).await;
        let proof = match self
            .provider
            .verify_from(&c, session, password, source)
            .await
        {
            Ok(p) => p,
            Err(LocalVerifyError::Wrong { remaining }) => {
                return Err(ConfirmError::WrongPassword { remaining });
            }
            Err(LocalVerifyError::Exhausted) => {
                self.end(&c, StepUpFailure::Abandoned).await;
                return Err(ConfirmError::Refused(ConfirmRefusal::Abandoned));
            }
            Err(LocalVerifyError::RateLimited) => return Err(ConfirmError::RateLimited),
            Err(LocalVerifyError::Busy) => return Err(ConfirmError::Busy),
            Err(LocalVerifyError::Unavailable) => return Err(ConfirmError::Unavailable),
            Err(LocalVerifyError::Stale) => return Err(ConfirmError::NotFound),
        };
        // The password check took time: the session must still stand as the decision is taken.
        if self.sessions.verify(session).await.is_err() {
            return Err(ConfirmError::NotFound);
        }
        let input = DecisionInput {
            approval_id: c.approval_id,
            decision: c.decision,
            scope: c.scope,
            comment: self.api.local_comments.get(c.id),
            proof,
            expected: c.binding_digest,
            now: self.api.clock.now(),
        };
        match self.api.parts.book.decide(input).await {
            Ok(out) => {
                self.api.local_comments.take(c.id);
                self.provider.release(c.id);
                Ok(outcome(out))
            }
            Err(e) => Err(self.refused(&c, e).await),
        }
    }
}

impl LocalConfirmService {
    /// Ends the challenge with `f`; another path that already ended it wins. The attempt slot is
    /// freed only when the store has the end (or already had one): a failed write keeps the
    /// challenge waiting, with its counts.
    async fn end(&self, c: &StepUpChallenge, f: StepUpFailure) {
        let now = self.api.clock.now();
        let done = self.api.parts.step_ups.fail(c.id, f, now).await;
        if matches!(
            done,
            Ok(()) | Err(fort_store::StoreError::Conflict | fort_store::StoreError::NotFound)
        ) {
            self.api.local_comments.take(c.id);
            self.provider.release(c.id);
        }
    }

    /// Frees the attempt slots of this person's other challenges that the store says are over
    /// (completed, cancelled, failed or expired), so finished challenges never crowd out a new
    /// one. A challenge that cannot be read, or is still waiting, keeps its slot.
    async fn release_finished(&self, current: &StepUpChallenge) {
        let now = self.api.clock.now();
        for id in self.provider.tracked(current.principal_id) {
            if id == current.id {
                continue;
            }
            match self.api.parts.step_ups.get(id).await {
                Ok(Some(c)) if c.state == ChallengeState::Waiting && c.expires_at > now => {}
                Ok(_) => self.provider.release(id),
                Err(_) => {}
            }
        }
    }

    /// The book refused a right password's decision: the challenge ends as the OIDC poller
    /// would end it, and the person gets one fixed reason.
    async fn refused(&self, c: &StepUpChallenge, e: BookError) -> ConfirmError {
        let (failure, why) = match e {
            BookError::NotPending(_) => (StepUpFailure::NotPending, ConfirmRefusal::NotAllowed),
            BookError::Expired => (StepUpFailure::Expired, ConfirmRefusal::Expired),
            BookError::Stopped => (StepUpFailure::AgentStopped, ConfirmRefusal::Stopped),
            BookError::Ineligible(Ineligibility::NotHuman) => {
                (StepUpFailure::Ineligible, ConfirmRefusal::OidcRequired)
            }
            BookError::Ineligible(_) => (StepUpFailure::Ineligible, ConfirmRefusal::NotAllowed),
            BookError::BindingMismatch => {
                (StepUpFailure::Ineligible, ConfirmRefusal::PolicyChanged)
            }
            BookError::Store(_) | BookError::Internal | BookError::NotReady => {
                // The challenge stays open for a retry until it expires.
                return ConfirmError::Unavailable;
            }
        };
        self.end(c, failure).await;
        ConfirmError::Refused(why)
    }
}

const fn outcome(o: DecideOutcome) -> ConfirmOutcome {
    match o {
        DecideOutcome::Approved { .. } => ConfirmOutcome::Approved,
        DecideOutcome::Denied => ConfirmOutcome::Denied,
        DecideOutcome::Recorded { have, need } => ConfirmOutcome::Recorded {
            have: have as u32,
            need: need as u32,
        },
    }
}

/// The server's name from its relay path (`/tools/<server>/mcp`).
fn server_name(a: &Approval) -> String {
    let path = a.server.path.as_str();
    path.strip_prefix("/tools/")
        .and_then(|p| p.strip_suffix("/mcp"))
        .unwrap_or(path)
        .to_owned()
}
