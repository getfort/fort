//! Slack identity links with two-sided proof (design/05 §2.10, AUTH-011): a signed-in OIDC user
//! asks for a code, and the same person sends it to the Fort Slack app. Codes are held in memory
//! only and never logged.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::TimestampMs;
use fort_core::actor::ActorRef;
use fort_core::clock::Clock;
use fort_core::identity::{
    Caller, CallerPrincipal, PrincipalId, PrincipalKind, SlackTeamId, SlackUserId,
};
use fort_core::ledger::{Actor, LedgerDraft, StreamId, Via};
use fort_core::ledger_payload::{EntryBody, IdentityChanged, SlackLink};
use fort_store::StoreError;
use fort_store::repos::IdentityRepo;
use openidconnect::CsrfToken;

/// How long a code works.
const CODE_TTL: Duration = Duration::from_mins(10);
/// Wrong codes from one Slack account within [`FAILURE_WINDOW`] before it is locked out.
const MAX_FAILURES: usize = 5;
/// The window in which wrong codes are counted.
const FAILURE_WINDOW: Duration = Duration::from_mins(10);
/// How long a lockout lasts, from the failure that caused it.
const LOCKOUT: Duration = Duration::from_mins(10);
/// Most waiting codes, and most Slack accounts with failures, held at once.
const MAX_ENTRIES: usize = 10_000;

/// A link code: 8 characters `[A-Z2-7]`, valid 10 minutes, single use; held in memory only.
/// `Debug` hides the code.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkCode {
    /// The code the person sends to the Slack app.
    pub code: String,
    /// When it stops working.
    pub expires_at: TimestampMs,
}

impl std::fmt::Debug for LinkCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkCode")
            .field("code", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Why a link could not be started or completed.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    /// Only OIDC users can link (not service accounts or break-glass).
    #[error("only OIDC users can link a Slack account")]
    NotOidcUser,
    /// Unknown, expired, used, or out of attempts.
    #[error("link code invalid or expired")]
    CodeInvalid,
    /// The Slack user or the principal is already linked.
    #[error("already linked")]
    AlreadyLinked,
    /// The principal is disabled.
    #[error("principal disabled")]
    PrincipalDisabled,
    /// The store failed.
    #[error("storage unavailable")]
    Storage,
}

/// Starts, completes and resolves Slack links.
#[async_trait]
pub trait SlackLinker: Send + Sync {
    /// Issues a code to the calling OIDC user.
    async fn begin(&self, caller: &Caller) -> Result<LinkCode, LinkError>;
    /// Completes a link from Slack with the code the person sent.
    async fn complete(
        &self,
        code: &str,
        team: &SlackTeamId,
        user: &SlackUserId,
    ) -> Result<PrincipalId, LinkError>;
    /// The principal linked to a Slack user, if any.
    async fn resolve(
        &self,
        team: &SlackTeamId,
        user: &SlackUserId,
    ) -> Result<Option<PrincipalId>, StoreError>;
}

/// A code waiting to be sent from Slack.
struct Pending {
    principal: PrincipalId,
    expires_at: TimestampMs,
}

/// Wrong codes from one Slack account.
#[derive(Default)]
struct Failures {
    /// The times of the last (at most five) wrong codes within [`FAILURE_WINDOW`].
    recent: VecDeque<TimestampMs>,
    /// Set when the fifth lands within the window.
    locked_until: Option<TimestampMs>,
}

impl Failures {
    /// Forgets wrong codes older than the window.
    fn slide(&mut self, now: TimestampMs) {
        self.recent
            .retain(|t| now.duration_since(*t).is_none_or(|d| d < FAILURE_WINDOW));
    }
}

#[derive(Default)]
struct LinkState {
    codes: HashMap<String, Pending>,
    failures: HashMap<(SlackTeamId, SlackUserId), Failures>,
}

impl LinkState {
    /// Drops expired codes, and failure records whose window and lockout have both ended.
    fn prune(&mut self, now: TimestampMs) {
        self.codes.retain(|_, p| now < p.expires_at);
        self.failures.retain(|_, f| {
            f.slide(now);
            !f.recent.is_empty() || f.locked_until.is_some_and(|t| now < t)
        });
    }

    /// Counts a wrong code against `key`; the fifth within any [`FAILURE_WINDOW`] locks it for
    /// [`LOCKOUT`].
    /// The caller has checked the table has room (`SlackLinks::take`).
    fn fail(&mut self, key: (SlackTeamId, SlackUserId), now: TimestampMs) {
        let f = self.failures.entry(key).or_default();
        f.slide(now);
        f.recent.push_back(now);
        if f.recent.len() >= MAX_FAILURES {
            f.recent.clear();
            f.locked_until = Some(now.saturating_add(LOCKOUT));
        }
    }
}

/// [`SlackLinker`] over the identity store.
pub struct SlackLinks {
    identities: Arc<dyn IdentityRepo>,
    clock: Arc<dyn Clock>,
    state: Mutex<LinkState>,
}

impl std::fmt::Debug for SlackLinks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlackLinks").finish_non_exhaustive()
    }
}

impl SlackLinks {
    /// Links stored through `identities`, timed by `clock`.
    pub fn new(identities: Arc<dyn IdentityRepo>, clock: Arc<dyn Clock>) -> Self {
        Self {
            identities,
            clock,
            state: Mutex::new(LinkState::default()),
        }
    }

    fn state(&self) -> MutexGuard<'_, LinkState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The code's principal, or `CodeInvalid`. A Slack account locked out burns any code it
    /// sends; a wrong code counts against it. A good code is used up here.
    fn take(
        &self,
        code: &str,
        team: &SlackTeamId,
        user: &SlackUserId,
        now: TimestampMs,
    ) -> Result<PrincipalId, LinkError> {
        let mut st = self.state();
        st.prune(now);
        let key = (team.clone(), user.clone());
        let locked = st
            .failures
            .get(&key)
            .and_then(|f| f.locked_until)
            .is_some_and(|t| now < t);
        if locked {
            st.codes.remove(code);
            return Err(LinkError::CodeInvalid);
        }
        // With the failure table full, an account it cannot count is refused before its code
        // is tried, so no account guesses uncounted.
        if !st.failures.contains_key(&key) && st.failures.len() >= MAX_ENTRIES {
            return Err(LinkError::Storage);
        }
        if let Some(p) = st.codes.remove(code) {
            return Ok(p.principal);
        }
        st.fail(key, now);
        Err(LinkError::CodeInvalid)
    }
}

/// A uniform `[A-Z2-7]` code of 8 characters from the CSPRNG: 6 random bytes, base64url, each
/// character's 6-bit value reduced to 5 bits.
fn new_code() -> String {
    let raw = CsrfToken::new_random_len(6);
    raw.secret()
        .bytes()
        .map(|b| {
            let six = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'-' => 62,
                _ => 63,
            };
            let five = six & 31;
            char::from(if five < 26 {
                b'A' + five
            } else {
                b'2' + five - 26
            })
        })
        .collect()
}

#[async_trait]
impl SlackLinker for SlackLinks {
    async fn begin(&self, caller: &Caller) -> Result<LinkCode, LinkError> {
        let CallerPrincipal::Principal { id, .. } = caller.principal else {
            return Err(LinkError::NotOidcUser);
        };
        let p = self
            .identities
            .get_principal(&id)
            .await
            .map_err(|_| LinkError::Storage)?
            .filter(|p| p.kind == PrincipalKind::User && p.oidc_iss.is_some())
            .ok_or(LinkError::NotOidcUser)?;
        if p.disabled_at.is_some() {
            return Err(LinkError::PrincipalDisabled);
        }
        let now = self.clock.now();
        let mut st = self.state();
        st.prune(now);
        st.codes.retain(|_, p| p.principal != id);
        if st.codes.len() >= MAX_ENTRIES {
            return Err(LinkError::Storage);
        }
        let code = loop {
            let c = new_code();
            if !st.codes.contains_key(&c) {
                break c;
            }
        };
        let expires_at = now.saturating_add(CODE_TTL);
        st.codes.insert(
            code.clone(),
            Pending {
                principal: id,
                expires_at,
            },
        );
        Ok(LinkCode { code, expires_at })
    }

    async fn complete(
        &self,
        code: &str,
        team: &SlackTeamId,
        user: &SlackUserId,
    ) -> Result<PrincipalId, LinkError> {
        let now = self.clock.now();
        // Codes are upper case; a person may type them in lower case.
        let code = code.trim().to_ascii_uppercase();
        let id = self.take(&code, team, user, now)?;
        let p = self
            .identities
            .get_principal(&id)
            .await
            .map_err(|_| LinkError::Storage)?
            .ok_or(LinkError::Storage)?;
        if p.disabled_at.is_some() {
            return Err(LinkError::PrincipalDisabled);
        }
        let body = EntryBody::IdentityChanged(IdentityChanged::SlackLinked(SlackLink {
            by: ActorRef::principal(id),
            principal_id: id,
            slack_team_id: team.clone(),
            slack_user_id: user.clone(),
        }));
        let actor = Actor::Principal {
            principal_id: id,
            via: Via::Slack,
            display: None,
        };
        let stream = StreamId::new("system").map_err(|_| LinkError::Storage)?;
        let rec =
            LedgerDraft::new(stream, now, actor, None, body).map_err(|_| LinkError::Storage)?;
        match self.identities.link_slack(&id, team, user, rec).await {
            Ok(()) => {
                tracing::info!(principal = %id, "Slack account linked");
                Ok(id)
            }
            Err(StoreError::Constraint("slack_links_user")) => Err(LinkError::AlreadyLinked),
            Err(_) => Err(LinkError::Storage),
        }
    }

    async fn resolve(
        &self,
        team: &SlackTeamId,
        user: &SlackUserId,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Ok(self
            .identities
            .find_by_slack(team, user)
            .await?
            .map(|p| p.id))
    }
}

#[cfg(test)]
#[path = "slack_link_tests.rs"]
mod tests;
