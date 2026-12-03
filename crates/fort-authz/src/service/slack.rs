//! Slack links: start one (`LinkSlackUser`) and remove one (`UnlinkSlackUser`) (design/05
//! §2.10, AUTH-011). Who may unlink whom is the API's check.

use fort_authn::{LinkCode, LinkError};
use fort_core::PrincipalId;
use fort_core::identity::{Caller, SlackUserId};
use fort_store::StoreError;

use super::{After, IdentityService, Res, ServiceError};

impl IdentityService {
    /// `LinkSlackUser`: a code for the calling OIDC user. Nothing is stored until the person
    /// completes it from Slack, so it takes no lock. The code is never logged.
    pub async fn link_slack_begin(&self, caller: &Caller) -> Res<LinkCode> {
        self.d.slack.begin(caller).await.map_err(|e| match e {
            LinkError::NotOidcUser => ServiceError::Precondition("oidc_user_required"),
            LinkError::PrincipalDisabled => ServiceError::Precondition("principal_disabled"),
            _ => ServiceError::Store(StoreError::Io),
        })
    }

    /// `UnlinkSlackUser`: removes `id`'s link, recording which Slack user it was; no link is
    /// `NotFound`. A link grants nothing, so there is no rebuild.
    pub async fn unlink_slack(&self, caller: &Caller, id: &PrincipalId) -> Res<()> {
        self.mutate(async || {
            let (team, user) = self
                .d
                .repo
                .slack_link_of(id)
                .await?
                .ok_or(ServiceError::NotFound)?;
            let rec = self.change(caller).slack_unlinked(*id, team, user)?;
            self.backlog_ok().await?;
            self.d.repo.unlink_slack(id, rec).await?;
            Ok(((), After::nothing()))
        })
        .await
    }

    /// The Slack user linked to `id`, if any; an implementation without the lookup answers
    /// none.
    pub async fn slack_user_of(&self, id: &PrincipalId) -> Res<Option<SlackUserId>> {
        match self.d.repo.slack_link_of(id).await {
            Ok(link) => Ok(link.map(|(_, u)| u)),
            Err(StoreError::NotImplemented) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}
