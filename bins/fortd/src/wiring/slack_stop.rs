//! Slack's Stop button (design/03 §3.7): a checked press stops the card's agent through the
//! same stop switch the API uses, so the stop is effective in the gate before the press is
//! answered and its `stop_engaged` entry is the evidence, with the principal as `by` and Slack
//! as `via`. The press is authorized first: the principal must hold `agents:stop` on the card's
//! project (coordinator decision 2B on #206).

use std::sync::Arc;

use async_trait::async_trait;
use fort_core::ActorRef;
use fort_core::approval::{StopError, StopSwitch, StopTarget, StopVia};
use fort_core::identity::{
    AuthVia, AuthzTarget, Caller, CallerPrincipal, IssuerName, Permission, PermissionCheck,
    PrincipalKind,
};
use fort_notify_slack::{Card, SlackStop, StopRefused};
use fort_store::types::Principal;

/// The issuer a stored principal's caller names: its groups are those `SlackVerifier::linked_user`
/// left, the stored ones only while fresh (`slack_group_max_age`), else none, as the approval
/// quorum does.
const STORED_VIA: &str = "stored";

/// The stop hook Slack's presses call.
pub(crate) struct SlackStops {
    pub(crate) stops: Arc<dyn StopSwitch>,
    pub(crate) permissions: Arc<dyn PermissionCheck>,
}

fn caller(p: &Principal) -> Option<Caller> {
    Some(Caller {
        principal: CallerPrincipal::Principal {
            id: p.id,
            kind: PrincipalKind::User,
        },
        via: AuthVia::Oidc {
            issuer: STORED_VIA.parse::<IssuerName>().ok()?,
        },
        groups: p.groups.clone(),
        credential_expires_at: None,
    })
}

#[async_trait]
impl SlackStop for SlackStops {
    async fn stop(&self, principal: &Principal, card: &Card) -> Result<(), StopRefused> {
        let target = AuthzTarget::Project(card.project_id);
        let allowed = caller(principal)
            .is_some_and(|c| self.permissions.check(&c, Permission::AgentsStop, target));
        if !allowed {
            log_denied(principal, card);
            return Err(StopRefused::Denied);
        }
        let by = ActorRef::principal(principal.id);
        let done = self
            .stops
            .stop(StopTarget::Agent(card.agent_id), &by, StopVia::Slack, None)
            .await;
        match done {
            // In effect in the gate either way; persisted later when the store recovers.
            Ok(_) | Err(StopError::NotPersisted { .. }) => Ok(()),
            Err(StopError::UnknownAgent | StopError::Internal) => Err(StopRefused::Failed),
        }
    }
}

fn log_denied(p: &Principal, card: &Card) {
    tracing::warn!(
        principal = %p.id,
        agent = %card.agent_id,
        "Slack stop refused: no agents:stop on the agent's project"
    );
}

#[cfg(test)]
#[path = "slack_stop_tests.rs"]
mod tests;
