//! The in-memory local session and setup-ticket registry (design/18 §§2–3). Records are keyed
//! by the SHA-256 of their 32-byte handle, so the registry never holds a handle. Nothing is
//! persisted: restarting fortd ends every session and ticket (CON-008).
//!
//! Every way a record ends (sign-out, expiry, eviction, a credential change, a disabled
//! principal) removes it under the one lock and cancels its `ended` token at once, which the
//! console's session and open streams share (AUTH-016). [`Registry::mint`] is the last step of a
//! verification, under the same lock: a record removed meanwhile is never minted.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use fort_core::identity::{AuthVia, Caller, CallerPrincipal, PrincipalId, PrincipalKind};
use fort_core::local_auth::{CredentialEpoch, LocalSessionId, LocalUsername};
use fort_core::time::TimestampMs;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use super::VerifiedLocalCaller;

/// Most pending setup tickets, process-wide.
pub(crate) const MAX_TICKETS: usize = 1_000;

/// The registry key of a handle.
pub(crate) fn key_of(handle: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(handle).into()
}

/// One signed-in local session.
#[derive(Clone, Debug)]
pub(crate) struct Record {
    pub(crate) id: LocalSessionId,
    pub(crate) principal: PrincipalId,
    pub(crate) epoch: CredentialEpoch,
    pub(crate) expires_at: TimestampMs,
    pub(crate) ended: CancellationToken,
}

/// One setup ticket: setup-only authority after a temporary password (AUTH-015).
#[derive(Clone, Debug)]
pub(crate) struct Ticket {
    pub(crate) principal: PrincipalId,
    pub(crate) username: LocalUsername,
    pub(crate) epoch: CredentialEpoch,
    pub(crate) created_at: TimestampMs,
    pub(crate) expires_at: TimestampMs,
}

#[derive(Default)]
struct Inner {
    sessions: HashMap<[u8; 32], Record>,
    tickets: HashMap<[u8; 32], Ticket>,
}

/// Sessions and tickets, bounded.
pub(crate) struct Registry {
    inner: Mutex<Inner>,
    max_sessions: usize,
    per_principal: usize,
}

impl Registry {
    pub(crate) fn new(max_sessions: usize, per_principal: usize) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            max_sessions: max_sessions.max(1),
            per_principal: per_principal.max(1),
        }
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds a session, after dropping expired ones. It never evicts a live session: the
    /// console's store alone chooses victims and releases them here. At a cap the new session
    /// is refused (`false`), so concurrent sign-ins can never end someone else's session.
    pub(crate) fn insert(&self, key: [u8; 32], rec: Record, now: TimestampMs) -> bool {
        let mut g = self.inner();
        let expired: Vec<[u8; 32]> = g
            .sessions
            .iter()
            .filter(|(_, r)| r.expires_at <= now)
            .map(|(k, _)| *k)
            .collect();
        for k in &expired {
            end(&mut g, k);
        }
        let own = g
            .sessions
            .values()
            .filter(|r| r.principal == rec.principal)
            .count();
        if own >= self.per_principal || g.sessions.len() >= self.max_sessions {
            return false;
        }
        g.sessions.insert(key, rec);
        true
    }

    /// A copy of the session at `key`.
    pub(crate) fn session(&self, key: &[u8; 32]) -> Option<Record> {
        self.inner().sessions.get(key).cloned()
    }

    /// Ends the session at `key`, if any.
    pub(crate) fn end(&self, key: &[u8; 32]) {
        end(&mut self.inner(), key);
    }

    /// The last step of a verification: mints only if the record is still present with
    /// `epoch`, under the lock every revocation takes.
    pub(crate) fn mint(
        &self,
        key: &[u8; 32],
        epoch: CredentialEpoch,
    ) -> Option<VerifiedLocalCaller> {
        let g = self.inner();
        let r = g.sessions.get(key).filter(|r| r.epoch == epoch)?;
        let caller = Caller {
            principal: CallerPrincipal::Principal {
                id: r.principal,
                kind: PrincipalKind::LocalUser,
            },
            via: AuthVia::LocalSession {
                session: r.id,
                credential_epoch: r.epoch,
            },
            groups: Vec::new(),
            credential_expires_at: Some(r.expires_at),
        };
        Some(VerifiedLocalCaller::new(caller, r.id, r.epoch))
    }

    /// Adds a ticket, replacing that principal's earlier one; at the cap, drops the oldest.
    pub(crate) fn insert_ticket(&self, key: [u8; 32], t: Ticket) {
        let mut g = self.inner();
        g.tickets.retain(|_, old| old.principal != t.principal);
        if g.tickets.len() >= MAX_TICKETS
            && let Some(k) = g
                .tickets
                .iter()
                .min_by_key(|(_, t)| t.created_at)
                .map(|(k, _)| *k)
        {
            g.tickets.remove(&k);
        }
        g.tickets.insert(key, t);
    }

    /// A copy of the ticket at `key`.
    pub(crate) fn ticket(&self, key: &[u8; 32]) -> Option<Ticket> {
        self.inner().tickets.get(key).cloned()
    }

    /// Drops the ticket at `key`.
    pub(crate) fn remove_ticket(&self, key: &[u8; 32]) {
        self.inner().tickets.remove(key);
    }

    /// Ends every session and drops every ticket of `principal`, before returning.
    pub(crate) fn revoke_principal(&self, principal: &PrincipalId) {
        let mut g = self.inner();
        let keys: Vec<[u8; 32]> = g
            .sessions
            .iter()
            .filter(|(_, r)| r.principal == *principal)
            .map(|(k, _)| *k)
            .collect();
        for k in &keys {
            end(&mut g, k);
        }
        g.tickets.retain(|_, t| t.principal != *principal);
    }

    /// Sessions and tickets held (tests check the bounds).
    #[cfg(test)]
    pub(crate) fn held(&self) -> (usize, usize) {
        let g = self.inner();
        (g.sessions.len(), g.tickets.len())
    }
}

fn end(g: &mut Inner, key: &[u8; 32]) {
    if let Some(r) = g.sessions.remove(key) {
        r.ended.cancel();
    }
}
