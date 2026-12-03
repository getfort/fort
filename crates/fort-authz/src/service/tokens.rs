//! Local tokens: issue, revoke and list (design/05 §2.4, AUTH-002, AUTH-007, RBAC-008).

use std::time::Duration;

use fort_authn::tokens::{IssueError, IssueRequest, IssuedToken};
use fort_core::PrincipalId;
use fort_core::identity::{Caller, TokenId};
use fort_store::StoreError;
use fort_store::types::{NewToken, Page, PageOf, TokenInfo};

use super::{After, IdentityService, PAGE, Res, ServiceError};
use crate::records::Change;

impl IdentityService {
    /// `IssueToken` for a service account. The caller must hold every grant of the target
    /// (RBAC-008); the record is `token_issued` with the target's roles, or the bootstrap or
    /// break-glass record for those accounts (SPA-409). The token is returned once.
    pub async fn issue_token(
        &self,
        caller: &Caller,
        id: &PrincipalId,
        ttl: Option<Duration>,
        description: String,
    ) -> Res<IssuedToken> {
        self.mutate(async || {
            let target = self.principal(id).await?;
            let grants = self.handout_check(caller, &target).await?;
            let change = self.change(caller);
            let req = IssueRequest {
                principal: &target,
                ttl,
                description,
                created_by: change.by()?,
            };
            let record = |t: &NewToken| {
                let at = Change {
                    at: t.now,
                    ..change
                };
                at.issue_record(&target, t, grants.roles.clone())
                    .map_err(|_| IssueError::Store(StoreError::Io))
            };
            self.backlog_ok().await?;
            let issued = self.d.tokens.issue(req, &record).await?;
            Ok((issued, After::nothing()))
        })
        .await
    }

    /// `RevokeToken`: an unknown id is `NotFound`; a revoked one is returned with no record
    /// (M07e decision 3). Every cache has dropped the token before this returns (AUTH-007).
    pub async fn revoke_token(&self, caller: &Caller, id: &TokenId) -> Res<TokenInfo> {
        let done = self
            .mutate(async || {
                let token = self.find_token(id).await?;
                if token.revoked_at.is_some() {
                    return Ok((Some(token), After::nothing()));
                }
                let change = self.change(caller);
                let rec = change.token_revoked(&token)?;
                self.backlog_ok().await?;
                let after = After {
                    evict_token: Some(*id),
                    ..After::nothing()
                };
                match self.d.tokens.revoke(id, change.at, rec).await {
                    Ok(info) => Ok((Some(info), after)),
                    // Revoked meanwhile: read it back below.
                    Err(StoreError::Conflict) => Ok((None, after)),
                    Err(e) => Err(e.into()),
                }
            })
            .await?;
        match done {
            Some(t) => Ok(t),
            None => self.find_token(id).await,
        }
    }

    /// One page of tokens, of one principal or of the org. Never carries a verifier.
    pub async fn list_tokens(
        &self,
        principal: Option<&PrincipalId>,
        page: Page,
    ) -> Res<PageOf<TokenInfo>> {
        Ok(self
            .d
            .repo
            .list_tokens(&self.d.org, principal, page)
            .await?)
    }

    /// Finds a token by id across every page (the frozen trait has no `get_token`; tokens
    /// are service-account tokens only, so the table is small).
    async fn find_token(&self, id: &TokenId) -> Res<TokenInfo> {
        let mut page = Page::first(PAGE);
        loop {
            let got = self
                .d
                .repo
                .list_tokens(&self.d.org, None, page.clone())
                .await?;
            if let Some(t) = got.items.into_iter().find(|t| t.id == *id) {
                return Ok(t);
            }
            match got.next {
                Some(next) => page.after = Some(next),
                None => return Err(ServiceError::NotFound),
            }
        }
    }
}
