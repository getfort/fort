//! Admitting one API call on a session (design/17 §3.3 step 5): idle and max, a refresh when
//! the bearer is close to expiry, and one final check made under the map lock, the same lock
//! every removal takes, so a session that ended is never admitted again (CON-008).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use fort_authn::local::VerifiedLocalCaller;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::{Credential, EndReason, Entry, SessionStore, Tokens};
use crate::tokens::Expect;

/// Refresh when the bearer expires within this.
const REFRESH_BEFORE: Duration = Duration::from_mins(2);

/// Why a call was not admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The session was removed (sign-out, eviction, a rejected bearer): 401 `session_ended`.
    Ended,
    /// It ran out (idle, max, a failed refresh): 401 `expired`.
    Expired,
}

/// How an admitted call reaches the API. No `Debug`.
pub(crate) enum Forward {
    /// The OIDC bearer to inject.
    Bearer(Zeroizing<String>),
    /// The verified local caller, passed as an extension only the console entry accepts.
    Local(Arc<VerifiedLocalCaller>),
}

/// An admitted call: its credential and the token its response is bound to. No `Debug`.
pub(crate) struct Admitted {
    pub(crate) forward: Forward,
    pub(crate) token: CancellationToken,
}

/// A test-only pause point between the lookup and the final check.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Pause {
    pub(crate) reached: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Notify,
}

impl SessionStore {
    /// Admits one API call on `e` for `peer`.
    pub(crate) async fn admit(
        &self,
        e: &Arc<Entry>,
        peer: SocketAddr,
    ) -> Result<Admitted, Refusal> {
        let tokens = match &e.cred {
            Credential::Oidc(t) => t,
            Credential::Local { .. } => return self.admit_local(e).await,
        };
        let mut tokens = tokens.lock().await;
        #[cfg(test)]
        self.pause_point().await;
        let clock = self.0.parts.clock.clone();
        if let Some(why) = self.expired(e, clock.monotonic()) {
            self.end(e, why);
            return Err(Refusal::Expired);
        }
        let left = tokens
            .bearer_expires_at
            .duration_since(clock.now())
            .unwrap_or(Duration::ZERO);
        if left < REFRESH_BEFORE && self.refresh(e, &mut tokens, peer).await.is_err() {
            self.end(e, EndReason::RefreshFailed);
            return Err(Refusal::Expired);
        }
        self.commit(e)?;
        Ok(Admitted {
            forward: Forward::Bearer(tokens.bearer.clone()),
            token: e.token.clone(),
        })
    }

    /// A local call: idle and max, then a fresh fort-authn verification (enabled state, account
    /// state and epoch; AUTH-012/016), then the same final check as an OIDC call.
    async fn admit_local(&self, e: &Arc<Entry>) -> Result<Admitted, Refusal> {
        #[cfg(test)]
        self.pause_point().await;
        if let Some(why) = self.expired(e, self.0.parts.clock.monotonic()) {
            self.end(e, why);
            return Err(Refusal::Expired);
        }
        let Some(Ok(caller)) = self.verify_local(e).await else {
            return Err(Refusal::Ended);
        };
        self.commit(e)?;
        Ok(Admitted {
            forward: Forward::Local(caller),
            token: e.token.clone(),
        })
    }

    /// The final check, under the map lock: still this stored entry, not cancelled, not run
    /// out; then `last_seen` moves.
    fn commit(&self, e: &Arc<Entry>) -> Result<(), Refusal> {
        let clock = self.0.parts.clock.clone();
        let expired = {
            let map = self.map();
            let ours = map.get(&e.id_sha256).is_some_and(|s| Arc::ptr_eq(s, e));
            if !ours || e.token.is_cancelled() {
                return Err(Refusal::Ended);
            }
            let why = self.expired(e, clock.monotonic());
            if why.is_none() {
                e.touch(clock.as_ref());
            }
            why
        };
        match expired {
            None => Ok(()),
            Some(why) => {
                self.end(e, why);
                Err(Refusal::Expired)
            }
        }
    }

    /// The refresh grant, then the same checks as at sign-in for the same principal (design/17
    /// §3.2). Any failure leaves the tokens as they were; the caller ends the session.
    async fn refresh(&self, e: &Entry, tokens: &mut Tokens, peer: SocketAddr) -> Result<(), ()> {
        let checks = self.0.parts.checks.as_ref().ok_or(())?;
        let refresh = tokens.refresh_token.clone().ok_or(())?;
        let set = checks.idp.refresh(&refresh).await.map_err(|_| ())?;
        let expect = Expect::Refresh {
            principal: e.principal,
            sub: &e.sub,
        };
        let v = checks.check(set, peer, expect).await.map_err(|_| ())?;
        tokens.bearer = v.bearer;
        tokens.bearer_expires_at = v.bearer_expires_at;
        if v.id_token.is_some() {
            tokens.id_token = v.id_token;
        }
        if v.refresh_token.is_some() {
            tokens.refresh_token = v.refresh_token;
        }
        Ok(())
    }

    #[cfg(test)]
    async fn pause_point(&self) {
        let pause = self
            .0
            .pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(p) = pause {
            p.reached.notify_one();
            p.release.notified().await;
        }
    }
}
