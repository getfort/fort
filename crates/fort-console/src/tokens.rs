//! The checks a token reply must pass before it becomes, or refreshes, a session (design/17
//! §3.1 steps 5–7, §3.2 refresh). Nothing here logs a token or a claim.

use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fort_authn::oidc::{IdTokenClaims, verify_id_token};
use fort_authn::{Authenticator, AuthnError, OidcSettings, RequestCredentials};
use fort_config::auth::Bearer;
use fort_core::clock::Clock;
use fort_core::identity::{AuthVia, CallerPrincipal, IssuerName, PrincipalId};
use fort_core::time::TimestampMs;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::idp::{IdpClient, TokenSet};
use crate::rand::ct_eq;

/// Longest display name kept, in characters.
const MAX_DISPLAY: usize = 128;

/// Why a token reply was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CheckError {
    /// The IdP's keys could not be fetched (502 `idp_unavailable`).
    Idp,
    /// A token failed a check (403 `login_rejected`).
    Rejected,
}

/// What the reply must match.
pub(crate) enum Expect<'a> {
    /// A sign-in: an ID token is required and its `nonce` must equal this one.
    SignIn { nonce: &'a str },
    /// A refresh of this session: the same principal and subject; an ID token is optional.
    Refresh {
        principal: PrincipalId,
        sub: &'a str,
    },
}

/// A reply that passed every check. No `Debug`: it holds tokens.
pub(crate) struct Verified {
    pub(crate) principal: PrincipalId,
    pub(crate) sub: String,
    pub(crate) display: String,
    pub(crate) bearer: Zeroizing<String>,
    pub(crate) id_token: Option<Zeroizing<String>>,
    pub(crate) refresh_token: Option<Zeroizing<String>>,
    pub(crate) bearer_expires_at: TimestampMs,
}

/// Runs the checks, and holds what refresh needs.
pub(crate) struct TokenChecks {
    pub(crate) idp: Arc<IdpClient>,
    pub(crate) verifier: Arc<dyn Authenticator>,
    pub(crate) oidc: OidcSettings,
    pub(crate) issuer: IssuerName,
    pub(crate) client_id: String,
    pub(crate) bearer: Bearer,
    pub(crate) clock: Arc<dyn Clock>,
}

/// The `sub` of a JWS whose signature the authenticator has already verified.
fn verified_sub(jws: &str) -> Option<String> {
    let payload = jws.split('.').nth(1)?;
    let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(payload).ok()?);
    let claims: Map<String, Value> = serde_json::from_slice(&bytes).ok()?;
    claims.get("sub")?.as_str().map(str::to_owned)
}

/// A sign-in's ID token echoes the pending nonce; a refresh keeps the principal and subject.
fn matches_expectation(
    expect: &Expect<'_>,
    claims: Option<&IdTokenClaims>,
    principal: PrincipalId,
    sub: &str,
) -> bool {
    match *expect {
        Expect::SignIn { nonce } => claims
            .and_then(|c| c.nonce.as_deref())
            .is_some_and(|n| ct_eq(n.as_bytes(), nonce.as_bytes())),
        Expect::Refresh {
            principal: p,
            sub: s,
        } => p == principal && s == sub,
    }
}

impl TokenChecks {
    /// Checks `set` (design/17 §3.1 steps 5–7, or §3.2 for a refresh).
    pub(crate) async fn check(
        &self,
        set: TokenSet,
        peer: SocketAddr,
        expect: Expect<'_>,
    ) -> Result<Verified, CheckError> {
        let TokenSet {
            id_token,
            access_token,
            refresh_token,
        } = set;
        // 5. The token the issuer's `bearer` names.
        let bearer = match self.bearer {
            Bearer::IdToken => id_token.clone(),
            Bearer::AccessToken => access_token,
        }
        .ok_or(CheckError::Rejected)?;
        // 6. The API's own authenticator.
        let (principal, bearer_expires_at) = self.authenticate(&bearer, peer).await?;
        let sub = verified_sub(&bearer).ok_or(CheckError::Rejected)?;
        // 7. The ID token as an ID token of the console client.
        let claims = match (&id_token, &expect) {
            (Some(t), _) => Some(self.id_token(t).await?),
            (None, Expect::SignIn { .. }) => return Err(CheckError::Rejected),
            (None, Expect::Refresh { .. }) => None,
        };
        if claims.as_ref().is_some_and(|c| c.sub != sub) {
            return Err(CheckError::Rejected);
        }
        if !matches_expectation(&expect, claims.as_ref(), principal, &sub) {
            return Err(CheckError::Rejected);
        }
        let display = claims
            .and_then(|c| c.display)
            .unwrap_or_else(|| sub.clone())
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_DISPLAY)
            .collect();
        Ok(Verified {
            principal,
            sub,
            display,
            bearer,
            id_token,
            refresh_token,
            bearer_expires_at,
        })
    }

    /// The bearer through the API's own authenticator: signature, iss, aud, exp, principal
    /// enabled, groups. It must be an OIDC token of this issuer for a principal.
    async fn authenticate(
        &self,
        bearer: &str,
        peer: SocketAddr,
    ) -> Result<(PrincipalId, TimestampMs), CheckError> {
        let header = Zeroizing::new(format!("Bearer {bearer}"));
        let creds = RequestCredentials::Bearer {
            header: header.as_str(),
            peer,
        };
        let caller = self
            .verifier
            .authenticate(&creds)
            .await
            .map_err(|_| CheckError::Rejected)?;
        let CallerPrincipal::Principal { id, .. } = caller.principal else {
            return Err(CheckError::Rejected);
        };
        let ours = AuthVia::Oidc {
            issuer: self.issuer.clone(),
        };
        if caller.via != ours {
            return Err(CheckError::Rejected);
        }
        let expires = caller.credential_expires_at.ok_or(CheckError::Rejected)?;
        Ok((id, expires))
    }

    async fn id_token(&self, t: &str) -> Result<IdTokenClaims, CheckError> {
        let issuer = &self.issuer;
        let clock = self.clock.clone();
        verify_id_token(&self.oidc, issuer, &self.client_id, t, clock)
            .await
            .map_err(|e| match e {
                AuthnError::Unavailable => CheckError::Idp,
                _ => CheckError::Rejected,
            })
    }
}
