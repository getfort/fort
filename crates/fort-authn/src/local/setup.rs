//! Setup (temporary password → permanent) and password change (design/18 §2, AUTH-015/016/018).
//! Both charge the attempt budgets on every attempt, before any hash, and run the rules that
//! need no hash first. Change verifies the current password before any rule, so the rules
//! never answer for a wrong current password. On success every older session and ticket of the
//! person ends before this returns.

use std::net::IpAddr;

use fort_core::local_auth::{LocalAuthError, LocalPassword, LocalSessionHandle};
use fort_store::types::{
    LocalAccountState, LocalPasswordActivation, LocalPasswordChange, SetupTicketHash,
};

use super::policy::{self, PasswordRule};
use super::service::{LocalAuth, LocalLogin, SetupHandle, down, guard, refused};
use super::sessions::key_of;

/// Why setup or a password change did not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SetupError {
    /// A wrong current password, or a ticket or session that is gone, stale or expired.
    #[error("credentials invalid")]
    Invalid,
    /// No hashing slot in time.
    #[error("authentication busy")]
    Busy,
    /// An attempt budget is spent.
    #[error("authentication rate limited")]
    RateLimited,
    /// The store or hashing failed.
    #[error("authentication unavailable")]
    Unavailable,
    /// The new password breaks a rule.
    #[error("{0}")]
    Rejected(PasswordRule),
}

impl From<LocalAuthError> for SetupError {
    fn from(e: LocalAuthError) -> Self {
        match e {
            LocalAuthError::Invalid => Self::Invalid,
            LocalAuthError::Unavailable => Self::Unavailable,
            LocalAuthError::Busy => Self::Busy,
            LocalAuthError::RateLimited => Self::RateLimited,
        }
    }
}

impl LocalAuth {
    /// Commits the permanent password for the ticket `ticket` and starts a normal session.
    pub async fn setup(
        &self,
        ticket: &SetupHandle,
        new: &LocalPassword,
        confirm: &LocalPassword,
        source: IpAddr,
    ) -> Result<LocalLogin, SetupError> {
        let key = key_of(ticket.as_bytes());
        let t = self.registry.ticket(&key).ok_or(SetupError::Invalid)?;
        let now = self.clock.now();
        if t.expires_at <= now {
            self.registry.remove_ticket(&key);
            return Err(SetupError::Invalid);
        }
        if !self.budgets.charge(source, t.username.as_str()) {
            return Err(SetupError::RateLimited);
        }
        policy::check(new, confirm, &t.username).map_err(SetupError::Rejected)?;
        let account = self
            .accounts
            .get_local(&self.org, &t.principal)
            .await
            .map_err(down)?
            .filter(|a| {
                a.state == LocalAccountState::SetupRequired && a.credential_epoch == t.epoch
            });
        let (Some(a), true) = (account, self.enabled_local(&t.principal).await?) else {
            self.registry.remove_ticket(&key);
            return Err(SetupError::Invalid);
        };
        let temporary = a.password_phc.clone().ok_or(SetupError::Invalid)?;
        if self.verify_hash(new, temporary).await? {
            return Err(SetupError::Rejected(PasswordRule::Reused));
        }
        let phc_hash = self.hash(new).await?;
        // The hashes took time: the ticket must still be live now, and the write uses this time.
        let now = self.clock.now();
        if t.expires_at <= now {
            self.registry.remove_ticket(&key);
            return Err(SetupError::Invalid);
        }
        let unit = LocalPasswordActivation {
            guard: guard(&a, now),
            ticket_hash: SetupTicketHash(key),
            phc_hash,
            pepper_id: self.pepper.id().to_owned(),
        };
        let (accounts, principal) = (self.accounts.clone(), t.principal);
        let activated = self
            .committed(
                principal,
                async move { accounts.activate_password(&unit).await },
            )
            .await?;
        Ok(self.start(activated.principal_id, activated.credential_epoch, now)?)
    }

    /// Replaces the signed-in person's password. Every session of theirs, this one included,
    /// ends before this returns; they sign in again.
    pub async fn change_password(
        &self,
        session: &LocalSessionHandle,
        current: &LocalPassword,
        new: &LocalPassword,
        confirm: &LocalPassword,
        source: IpAddr,
    ) -> Result<(), SetupError> {
        let (rec, a) = self.current(session).await?;
        if !self.budgets.charge(source, a.username.as_str()) {
            return Err(SetupError::RateLimited);
        }
        let phc = match (&a.password_phc, a.pepper_id == self.pepper.id()) {
            (Some(p), true) => p.clone(),
            _ => return Err(SetupError::Invalid),
        };
        if !self.verify_hash(current, phc).await? {
            return Err(SetupError::Invalid);
        }
        policy::check(new, confirm, &a.username).map_err(SetupError::Rejected)?;
        if new.as_str() == current.as_str() {
            return Err(SetupError::Rejected(PasswordRule::Reused));
        }
        let phc_hash = self.hash(new).await?;
        // The hashes took time: the session must still be live now, and the write uses this time.
        let now = self.clock.now();
        if rec.expires_at <= now {
            self.registry.end(&key_of(session.as_bytes()));
            return Err(SetupError::Invalid);
        }
        let unit = LocalPasswordChange {
            guard: guard(&a, now),
            phc_hash,
            pepper_id: self.pepper.id().to_owned(),
        };
        let accounts = self.accounts.clone();
        self.committed(a.principal_id, async move {
            accounts.change_password(&unit).await
        })
        .await?;
        Ok(())
    }

    /// Runs a credential write and then purges `principal`'s sessions and tickets in a task of
    /// its own, so the purge happens even if this request is dropped mid-commit, and happens
    /// whatever the write's outcome: an unsure or refused write never leaves an old session
    /// running (AUTH-016).
    async fn committed<T: Send + 'static>(
        &self,
        principal: fort_core::identity::PrincipalId,
        write: impl std::future::Future<Output = Result<T, fort_store::StoreError>> + Send + 'static,
    ) -> Result<T, SetupError> {
        let registry = self.registry.clone();
        let task = tokio::spawn(async move {
            let out = write.await;
            registry.revoke_principal(&principal);
            out
        });
        let out = task.await.map_err(|_| SetupError::Unavailable)?;
        out.map_err(|e| SetupError::from(refused(&e)))
    }
}
