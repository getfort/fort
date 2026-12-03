//! Local sessions in the console's store (design/18 §3, CON-002, CON-008). A local entry holds
//! the fort-authn session handle, never a password or a bearer. Its token is a child of
//! fort-authn's `ended` token, so any end there (a password change, a disabled principal)
//! cancels this entry and its open streams at once. Every call, `GET /auth/session` and a
//! 30-second recheck verify the handle again; a failure ends the entry.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64};
use std::time::Duration;

use fort_authn::local::{LocalAuth, LocalLogin, LocalSessionVerifier as _, VerifiedLocalCaller};
use fort_core::clock::Clock;
use fort_core::local_auth::{LocalSessionHandle, LocalSessionId};
use zeroize::Zeroizing;

use super::{EndReason, Entry, SessionStore, Tokens, UiGeneration};

/// How often a local entry is re-verified while nothing calls (an open stream sends no call).
pub(crate) const LOCAL_RECHECK: Duration = Duration::from_secs(30);

/// What a session authenticates the API with. No `Debug`.
pub(crate) enum Credential {
    /// OIDC tokens the guard injects as a bearer.
    Oidc(tokio::sync::Mutex<Tokens>),
    /// A fort-authn local session; `id` is its opaque ledger reference.
    Local {
        handle: LocalSessionHandle,
        id: LocalSessionId,
    },
}

impl Entry {
    /// A session from a local sign-in or setup. It is not stored yet.
    pub(crate) fn local(
        id_sha256: [u8; 32],
        csrf: Zeroizing<[u8; 32]>,
        ui_generation: UiGeneration,
        login: LocalLogin,
        display: String,
        clock: &dyn Clock,
    ) -> Self {
        let (mono, now) = (clock.monotonic(), clock.now());
        Self {
            id_sha256,
            principal: login.status.principal,
            sub: String::new(),
            display,
            csrf,
            ui_generation,
            created: mono,
            created_ms: now,
            last_seen: AtomicU64::new(mono.0),
            last_seen_ms: AtomicI64::new(now.as_millis()),
            token: login.ended.child_token(),
            cred: Credential::Local {
                handle: login.handle,
                id: login.status.id,
            },
        }
    }

    /// How the ledger names this session: the hash prefix for OIDC, the opaque local session
    /// id for a local session, never any part of its secret (design/18 §3).
    pub(crate) fn ledger_ref(&self) -> String {
        match &self.cred {
            Credential::Oidc(_) => self.prefix(),
            Credential::Local { id, .. } => id.to_string(),
        }
    }
}

impl SessionStore {
    fn local_auth(&self) -> Option<&Arc<LocalAuth>> {
        self.0.parts.local.as_ref()
    }

    /// Verifies a local entry now; a failure ends it. `None` for an OIDC entry.
    pub(crate) async fn verify_local(
        &self,
        e: &Arc<Entry>,
    ) -> Option<Result<Arc<VerifiedLocalCaller>, ()>> {
        let Credential::Local { handle, .. } = &e.cred else {
            return None;
        };
        let verified = match self.local_auth() {
            Some(local) => local.verify(handle).await.map_err(|_| ()),
            None => Err(()),
        };
        if verified.is_err() {
            self.end(e, EndReason::Rejected);
        }
        Some(verified.map(Arc::new))
    }

    /// Ends the fort-authn session of a local entry that was just removed, at once, so the two
    /// stores never disagree on what is live: this store picks every victim (idle, max,
    /// capacity, the principal's cap) and fort-authn follows.
    pub(super) fn release_local(&self, e: &Entry) {
        if let (Credential::Local { handle, .. }, Some(local)) = (&e.cred, self.local_auth()) {
            local.release(handle);
        }
    }
}
