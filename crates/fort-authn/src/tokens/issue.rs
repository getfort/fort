//! `IssueToken`'s logic (design/05 §2.4; M07e calls it): service accounts only, enabled, at most
//! 10 active tokens, a lifetime of 1 h to 365 d (default 90 d), a description of at most 256
//! characters. The full token is returned once and never logged or shown in `Debug` (AUTH-002).

use std::sync::Arc;
use std::time::Duration;

use fort_core::ActorRef;
use fort_core::identity::{PrincipalKind, TokenId};
use fort_core::ledger::SystemRecord;
use fort_store::StoreError;
use fort_store::types::{NewToken, Principal, TokenInfo};
use zeroize::Zeroizing;

use super::verify::LocalTokens;
use super::{MAX_ACTIVE, TTL_DEFAULT, TTL_MAX, TTL_MIN, format, hash};

/// Prefix collisions retried after the first attempt (design/05 §2.4: "≤ 5 times").
const PREFIX_RETRIES: usize = 5;
const MAX_DESCRIPTION: usize = 256;

/// One `IssueToken` call, after authorisation.
#[derive(Debug)]
pub struct IssueRequest<'a> {
    /// The target, as just read from the store.
    pub principal: &'a Principal,
    /// `None`: 90 days.
    pub ttl: Option<Duration>,
    /// At most 256 characters.
    pub description: String,
    /// The caller.
    pub created_by: ActorRef,
}

/// A new token: `token` is shown to the caller once. `Debug` hides it.
pub struct IssuedToken {
    /// `arc_pat_…`.
    pub token: Zeroizing<String>,
    /// The stored row, without the verifier.
    pub info: TokenInfo,
}

impl std::fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedToken")
            .field("token", &"[redacted]")
            .field("info", &self.info)
            .finish()
    }
}

/// Why a token was not issued.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum IssueError {
    /// Tokens are for service accounts only.
    #[error("not a service account")]
    NotAServiceAccount,
    /// The service account is disabled.
    #[error("principal disabled")]
    Disabled,
    /// The lifetime is outside 1 h – 365 d.
    #[error("ttl must be between 1h and 365d")]
    InvalidTtl,
    /// The description is over 256 characters.
    #[error("description longer than 256 characters")]
    DescriptionTooLong,
    /// The account already has 10 active tokens.
    #[error("token limit reached")]
    TokenLimit,
    /// Token authentication is disabled (no usable pepper) or argon2 failed.
    #[error("token authentication unavailable")]
    Unavailable,
    /// The store failed, or six prefixes in a row collided.
    #[error("store: {0}")]
    Store(StoreError),
}

impl IssueError {
    /// The wire reason (design/05 §2.14).
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::NotAServiceAccount => "not_a_service_account",
            Self::Disabled => "principal_disabled",
            Self::InvalidTtl => "invalid_ttl",
            Self::DescriptionTooLong => "description_too_long",
            Self::TokenLimit => "token_limit",
            Self::Unavailable => "authn_unavailable",
            Self::Store(_) => "internal",
        }
    }
}

impl LocalTokens {
    /// Issues a token for `req.principal`. `record` builds the `token_issued` record written in
    /// the insert's transaction, once per attempt, as it names the attempt's prefix. Concurrent
    /// issues in this daemon cannot pass the limit together.
    pub async fn issue(
        &self,
        req: IssueRequest<'_>,
        record: &(dyn Fn(&NewToken) -> Result<SystemRecord, IssueError> + Sync),
    ) -> Result<IssuedToken, IssueError> {
        let p = req.principal;
        if p.kind != PrincipalKind::ServiceAccount {
            return Err(IssueError::NotAServiceAccount);
        }
        if p.disabled_at.is_some() {
            return Err(IssueError::Disabled);
        }
        let ttl = req.ttl.unwrap_or(TTL_DEFAULT);
        if !(TTL_MIN..=TTL_MAX).contains(&ttl) {
            return Err(IssueError::InvalidTtl);
        }
        if req.description.chars().count() > MAX_DESCRIPTION {
            return Err(IssueError::DescriptionTooLong);
        }
        let pepper = self.pepper.clone().ok_or(IssueError::Unavailable)?;
        let _guard = self.issue_lock.lock().await;
        let now = self.clock.now();
        let active = self.repo.count_active_tokens(&p.id, now).await;
        if active.map_err(IssueError::Store)? >= MAX_ACTIVE {
            return Err(IssueError::TokenLimit);
        }
        for _ in 0..=PREFIX_RETRIES {
            let (minted, phc) = mint_hashed(pepper.clone()).await?;
            let t = NewToken {
                id: TokenId::from_ulid(ulid::Ulid::generate()),
                org_id: p.org_id.clone(),
                principal_id: p.id,
                prefix: minted.prefix.clone(),
                phc_hash: phc,
                pepper_id: pepper.id().to_owned(),
                description: req.description.clone(),
                created_by: req.created_by.clone(),
                now,
                expires_at: now.saturating_add(ttl),
            };
            let token = minted.token;
            match self.repo.insert_token(&t, record(&t)?).await {
                Ok(info) => return Ok(IssuedToken { token, info }),
                Err(StoreError::Constraint("tokens_prefix")) => {
                    tracing::debug!(prefix = %t.prefix, "token prefix collision; retrying");
                }
                Err(e) => return Err(IssueError::Store(e)),
            }
        }
        Err(IssueError::Store(StoreError::Constraint("tokens_prefix")))
    }
}

/// A new token and its hash, computed off the async threads.
async fn mint_hashed(
    pepper: Arc<hash::Pepper>,
) -> Result<(format::Minted, fort_store::types::PhcHash), IssueError> {
    tokio::task::spawn_blocking(move || {
        let minted = format::mint().map_err(|_| IssueError::Unavailable)?;
        let phc = hash::hash(&pepper, minted.secret()).map_err(|_| IssueError::Unavailable)?;
        Ok((minted, phc))
    })
    .await
    .map_err(|_| IssueError::Unavailable)?
}
