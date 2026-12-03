//! The Slack step-up: a linked user's button press becomes a core `StepUpProof` (design/05
//! §2.9, §3.5; design/03 §3.7). Every failure refuses the press.

use std::sync::Arc;
use std::time::Duration;

use fort_core::approval::{ApprovalId, Decision, GrantScope, StepUpMethod};
use fort_core::clock::Clock;
use fort_core::identity::{PrincipalKind, SlackTeamId, SlackUserId};
use fort_core::mcp::GrantHash;
use fort_core::stepup::{StepUpBinding, StepUpError, StepUpEvidence, StepUpProof};
use fort_core::time::TimestampMs;
use fort_store::repos::IdentityRepo;
use fort_store::types::Principal;

use crate::slack_link::SlackLinker;

/// How far in the future a `groups_observed_at` may be and still count (a small clock step).
const CLOCK_STEP: Duration = Duration::from_mins(1);

/// One verified Slack press, built by `fort-notify-slack` after its MAC and card checks
/// (design/03 §3.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlackInteraction {
    /// The workspace.
    pub team: SlackTeamId,
    /// Who pressed.
    pub user: SlackUserId,
    /// When the button was pressed (Slack's `action_ts`).
    pub action_ts: String,
    /// The card's message timestamp (Slack's `message.ts`).
    pub message_ts: String,
    /// The approval on the card.
    pub approval_id: ApprovalId,
    /// The approval's full hash, whose prefix matched the button claims.
    pub grant_hash: GrantHash,
    /// Approve or deny.
    pub decision: Decision,
    /// Once or run.
    pub grant_scope: GrantScope,
}

/// Builds a proof from a Slack press: resolves the linked principal (design/05 §3.5) and binds
/// the proof to exactly what the human pressed. A concrete type, held by notify-slack.
pub struct SlackVerifier {
    linker: Arc<dyn SlackLinker>,
    identities: Arc<dyn IdentityRepo>,
    clock: Arc<dyn Clock>,
    slack_group_max_age: Duration,
}

impl std::fmt::Debug for SlackVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlackVerifier")
            .field("slack_group_max_age", &self.slack_group_max_age)
            .finish_non_exhaustive()
    }
}

impl SlackVerifier {
    /// A verifier over the link store and identities; `slack_group_max_age` is
    /// `auth.slack_group_max_age`.
    pub fn new(
        linker: Arc<dyn SlackLinker>,
        identities: Arc<dyn IdentityRepo>,
        clock: Arc<dyn Clock>,
        slack_group_max_age: Duration,
    ) -> Self {
        Self {
            linker,
            identities,
            clock,
            slack_group_max_age,
        }
    }

    /// The Fort user a Slack press acts as (design/05 §3.5, §3.6), checked the same way for every
    /// button: the Slack user must be linked (`SlackUserNotLinked`) to an enabled user
    /// (`PrincipalDisabled`) whom a verified IdP token named within `slack_group_max_age`
    /// (`last_seen_at`, else `SlackGroupsStale`). The returned row's `groups` are the stored
    /// ones only while they were observed within the same window; otherwise they are cleared,
    /// so only bindings made to this principal by name can count. A store failure or a link to
    /// anything but a user is `Internal`.
    pub async fn linked_user(
        &self,
        team: &SlackTeamId,
        user: &SlackUserId,
    ) -> Result<Principal, StepUpError> {
        let id = self
            .linker
            .resolve(team, user)
            .await
            .map_err(|_| StepUpError::Internal)?
            .ok_or(StepUpError::SlackUserNotLinked)?;
        let mut p = self
            .identities
            .get_principal(&id)
            .await
            .map_err(|_| StepUpError::Internal)?
            .filter(|p| p.kind == PrincipalKind::User)
            .ok_or(StepUpError::Internal)?;
        if p.disabled_at.is_some() {
            return Err(StepUpError::PrincipalDisabled);
        }
        let now = self.clock.now();
        if !self.within(p.last_seen_at, now) {
            return Err(StepUpError::SlackGroupsStale);
        }
        if !self.within(p.groups_observed_at, now) {
            p.groups.clear();
        }
        Ok(p)
    }

    /// `at` is within `slack_group_max_age` of `now`. A time after now counts only within a
    /// small clock step; anything later (written while the clock was wrong) does not.
    fn within(&self, at: Option<TimestampMs>, now: TimestampMs) -> bool {
        at.is_some_and(|seen| match now.duration_since(seen) {
            Some(age) => age <= self.slack_group_max_age,
            None => seen
                .duration_since(now)
                .is_some_and(|ahead| ahead <= CLOCK_STEP),
        })
    }

    /// The proof for `i`: `challenge: None`, `method: Slack`,
    /// `binding_digest = StepUpBinding{i.approval_id, i.grant_hash, i.decision, i.grant_scope,
    /// principal}.digest()`, the groups [`Self::linked_user`] leaves, and Slack evidence. Every
    /// refusal is `linked_user`'s.
    pub async fn verify_slack(&self, i: &SlackInteraction) -> Result<StepUpProof, StepUpError> {
        let p = self.linked_user(&i.team, &i.user).await?;
        let (id, now) = (p.id, self.clock.now());
        let binding = StepUpBinding {
            approval_id: i.approval_id,
            grant_hash: i.grant_hash,
            decision: i.decision,
            grant_scope: i.grant_scope,
            principal: id,
        };
        Ok(StepUpProof {
            challenge: None,
            method: StepUpMethod::Slack,
            principal: id,
            binding_digest: binding.digest(),
            verified_at: now,
            auth_time: None,
            groups: p.groups,
            evidence: StepUpEvidence::Slack {
                team: i.team.clone(),
                user: i.user.clone(),
                action_ts: i.action_ts.clone(),
                message_ts: i.message_ts.clone(),
            },
        })
    }
}
