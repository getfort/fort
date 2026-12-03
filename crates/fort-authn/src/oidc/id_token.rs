//! The console's ID-token check (design/17 §3.1 step 7): an ID token of one client from one
//! configured issuer. The same steps as the step-up check (design/03 §3.6 steps 1–3), with the
//! audience set to that client. No token or claim is ever logged.

use std::sync::Arc;

use fort_core::clock::Clock;
use fort_core::identity::IssuerName;
use serde_json::Value;

use super::discovery::IdpClient;
use super::jwks::IssuerKeys;
use super::validate::{self, Limits};
use crate::AuthnError;
use crate::config::OidcSettings;

/// What a verified ID token states. No `Debug` that shows values: they come from claims.
pub struct IdTokenClaims {
    /// `sub`.
    pub sub: String,
    /// `nonce`, if the token has one.
    pub nonce: Option<String>,
    /// `exp`, seconds since the epoch.
    pub exp: i64,
    /// The issuer's `display_claim`, if a string. Display only.
    pub display: Option<String>,
}

impl std::fmt::Debug for IdTokenClaims {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdTokenClaims").finish_non_exhaustive()
    }
}

/// Verifies `id_token` as an ID token of `client_id` from the configured issuer `issuer`
/// (design/17 §3.1 step 7): the header (`typ` `JWT` or absent), the signature against the
/// issuer's JWKS, `aud` (`client_id`; with several values, `azp == client_id`), lifetime with
/// `clock_skew` and `max_token_lifetime`, and exact `iss`.
///
/// Sign-ins are rare, so this fetches the issuer's discovery document and JWKS for this one
/// check rather than sharing the authenticator's key cache. An issuer not in `settings` is
/// `UnknownIssuer`; keys that cannot be fetched are `Unavailable`; every token failure is
/// `Invalid` or `Expired`.
pub async fn verify_id_token(
    settings: &OidcSettings,
    issuer: &IssuerName,
    client_id: &str,
    id_token: &str,
    clock: Arc<dyn Clock>,
) -> Result<IdTokenClaims, AuthnError> {
    let base = settings
        .issuers
        .iter()
        .find(|i| &i.name == issuer)
        .ok_or(AuthnError::UnknownIssuer)?;
    let mut s = base.clone();
    client_id.clone_into(&mut s.client_id);
    client_id.clone_into(&mut s.audience);
    s.console_client_id = None;
    let header = validate::header(id_token)?;
    // An ID token is `JWT` or untyped; `at+jwt` is an access token.
    if header
        .typ
        .as_deref()
        .is_some_and(|t| !t.eq_ignore_ascii_case("JWT"))
    {
        return Err(AuthnError::Invalid);
    }
    let http = IdpClient::new(&s).map_err(|_| AuthnError::Unavailable)?;
    let s = Arc::new(s);
    let keys = IssuerKeys::new(http, s.clone(), clock.clone());
    keys.refresh().await.map_err(|_| AuthnError::Unavailable)?;
    let key = keys.key_for(header.kid.as_deref(), header.alg).await?;
    // The time is read only once the key is in hand.
    let limits = Limits {
        now: clock.now().as_millis().div_euclid(1000),
        skew: settings.clock_skew,
        max_lifetime: settings.max_token_lifetime,
    };
    let verified = validate::verify(id_token, header.alg, &key, &s, limits)?;
    let claims = &verified.claims;
    if claims.get("iss").and_then(Value::as_str) != Some(s.issuer.as_str()) {
        return Err(AuthnError::Invalid);
    }
    let nonce = match claims.get("nonce") {
        None => None,
        Some(Value::String(n)) => Some(n.clone()),
        Some(_) => return Err(AuthnError::Invalid),
    };
    let display = claims
        .get(&s.display_claim)
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(IdTokenClaims {
        sub: verified.sub,
        nonce,
        exp: verified.exp,
        display,
    })
}

#[cfg(test)]
#[path = "id_token_tests.rs"]
mod tests;
