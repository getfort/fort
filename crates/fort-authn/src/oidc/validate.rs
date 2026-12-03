//! OIDC token checks (design/05 §3.1 steps 1, 3–5). Every failure is `Invalid`, except an
//! expired `exp` (`Expired`, so the CLI refreshes). Claims are never logged.

use std::collections::HashSet;
use std::time::Duration;

use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation};
use serde_json::{Map, Value};

use crate::AuthnError;
use crate::config::IssuerSettings;

/// The asymmetric algorithms accepted; `none` and every `HS*` are refused.
const ALLOWED: [Algorithm; 9] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// Longest accepted `sub`, in bytes.
const MAX_SUB: usize = 255;

/// A token whose signature and claims verified. No `Debug`: claims are never logged.
pub(crate) struct Verified {
    /// `sub`.
    pub(crate) sub: String,
    /// `exp`, seconds.
    pub(crate) exp: i64,
    /// Every claim, for groups and display.
    pub(crate) claims: Map<String, Value>,
}

/// Step 1: the header, decoded without verifying. `alg` must be allowed; `typ`, if present,
/// is `JWT` or `at+jwt`.
pub(crate) fn header(token: &str) -> Result<Header, AuthnError> {
    let h = jsonwebtoken::decode_header(token).map_err(|_| AuthnError::Invalid)?;
    let typ_ok = h
        .typ
        .as_deref()
        .is_none_or(|t| t.eq_ignore_ascii_case("JWT") || t.eq_ignore_ascii_case("at+jwt"));
    if ALLOWED.contains(&h.alg) && typ_ok {
        Ok(h)
    } else {
        Err(AuthnError::Invalid)
    }
}

/// Step 2: `iss`, read without verifying, only to pick the issuer.
pub(crate) fn unverified_issuer(token: &str) -> Result<String, AuthnError> {
    let claims: Map<String, Value> =
        jsonwebtoken::dangerous::insecure_decode_claims(token).map_err(|_| AuthnError::Invalid)?;
    match claims.get("iss") {
        Some(Value::String(iss)) => Ok(iss.clone()),
        _ => Err(AuthnError::Invalid),
    }
}

/// Clock and lifetime limits for [`verify`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// Now, seconds since the epoch.
    pub(crate) now: i64,
    /// `clock_skew`.
    pub(crate) skew: Duration,
    /// `max_token_lifetime`.
    pub(crate) max_lifetime: Duration,
}

/// Steps 4–5: the signature with `key` under the header's `alg`, then the claims by hand, so
/// `Expired` and `Invalid` stay distinct.
pub(crate) fn verify(
    token: &str,
    alg: Algorithm,
    key: &DecodingKey,
    s: &IssuerSettings,
    l: Limits,
) -> Result<Verified, AuthnError> {
    let mut v = Validation::new(alg);
    v.required_spec_claims = HashSet::new();
    v.validate_exp = false;
    v.validate_nbf = false;
    v.validate_aud = false;
    v.leeway = 0;
    let data = jsonwebtoken::decode::<Map<String, Value>>(token, key, &v)
        .map_err(|_| AuthnError::Invalid)?;
    check_claims(data.claims, s, l)
}

fn int(claims: &Map<String, Value>, name: &str) -> Result<Option<i64>, AuthnError> {
    match claims.get(name) {
        None => Ok(None),
        Some(v) => v.as_i64().map(Some).ok_or(AuthnError::Invalid),
    }
}

fn secs(d: Duration) -> i64 {
    i64::try_from(d.as_secs()).unwrap_or(i64::MAX)
}

/// Step 5, on claims whose signature verified.
fn check_claims(
    claims: Map<String, Value>,
    s: &IssuerSettings,
    l: Limits,
) -> Result<Verified, AuthnError> {
    let skew = secs(l.skew);
    let exp = int(&claims, "exp")?.ok_or(AuthnError::Invalid)?;
    let iat = int(&claims, "iat")?.ok_or(AuthnError::Invalid)?;
    if int(&claims, "nbf")?.is_some_and(|nbf| nbf > l.now.saturating_add(skew))
        || iat > l.now.saturating_add(skew)
        || exp.saturating_sub(iat) > secs(l.max_lifetime)
    {
        return Err(AuthnError::Invalid);
    }
    check_audience(&claims, s)?;
    let sub = match claims.get("sub") {
        Some(Value::String(sub)) if !sub.is_empty() && sub.len() <= MAX_SUB => sub.clone(),
        _ => return Err(AuthnError::Invalid),
    };
    // Last, so a token that is also wrong in another way is never reported as merely expired.
    if l.now >= exp.saturating_add(skew) {
        return Err(AuthnError::Expired);
    }
    Ok(Verified { sub, exp, claims })
}

/// `aud` contains `audience`; with more than one value, `azp` must equal `client_id` (AUTH-005).
/// A token whose only `aud` is `console_client_id` is also accepted (design/17 §3.1). Whenever
/// `azp` is present it must name the client the token was accepted for: `client_id`, or the
/// console client on that branch (SPA-326).
fn check_audience(claims: &Map<String, Value>, s: &IssuerSettings) -> Result<(), AuthnError> {
    let azp_is = |client: &str| match claims.get("azp") {
        None => Ok(()),
        Some(v) if v.as_str() == Some(client) => Ok(()),
        Some(_) => Err(AuthnError::Invalid),
    };
    if let Some(console) = s.console_client_id.as_deref() {
        let only = match claims.get("aud") {
            Some(Value::String(one)) => Some(one.as_str()),
            Some(Value::Array(many)) if many.len() == 1 => many.first().and_then(Value::as_str),
            _ => None,
        };
        if only == Some(console) {
            return azp_is(console);
        }
    }
    let auds: Vec<&str> = match claims.get("aud") {
        Some(Value::String(one)) => vec![one.as_str()],
        Some(Value::Array(many)) => many
            .iter()
            .map(Value::as_str)
            .collect::<Option<_>>()
            .ok_or(AuthnError::Invalid)?,
        _ => return Err(AuthnError::Invalid),
    };
    if !auds.contains(&s.audience.as_str()) {
        return Err(AuthnError::Invalid);
    }
    if auds.len() > 1 && claims.get("azp").and_then(Value::as_str) != Some(s.client_id.as_str()) {
        return Err(AuthnError::Invalid);
    }
    azp_is(&s.client_id)
}

#[cfg(test)]
#[path = "audience_tests.rs"]
mod audience_tests;
