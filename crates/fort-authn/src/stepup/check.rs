//! The step-up ID-token check (design/03 §3.6 steps 1–7). Every failure refuses the proof. No
//! token or claim is ever logged.

use std::time::Duration;

use fort_config::approvals::StepUpOidc;
use fort_config::auth::StepUpFreshness;
use fort_core::approval::StepUpChallenge;
use fort_core::clock::Clock;
use fort_core::identity::GroupKey;
use fort_core::stepup::{PrincipalOidc, StepUpError};
use fort_core::time::TimestampMs;
use jsonwebtoken::{DecodingKey, Header};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::oidc::StepUpIssuer;
use crate::AuthnError;
use crate::oidc::{groups, validate};

/// How far `auth_time` may be after now, or before the challenge started (design/03 §3.6).
const AUTH_TIME_SLACK_S: i64 = 5;

/// What one check reads.
pub(crate) struct Ctx<'a> {
    /// The challenge's issuer.
    pub(crate) issuer: &'a StepUpIssuer,
    /// The challenge the device code was started for.
    pub(crate) challenge: &'a StepUpChallenge,
    /// Who must have signed in.
    pub(crate) principal: &'a PrincipalOidc,
    /// `[step_up.oidc]`.
    pub(crate) step_up: &'a StepUpOidc,
    /// Read once, after the signing key is in hand.
    pub(crate) clock: &'a dyn Clock,
}

/// What a valid token proved. No `Debug`: it is built from claims.
pub(crate) struct Checked {
    /// The time every check used; the proof's `verified_at`.
    pub(crate) now: TimestampMs,
    /// `auth_time`, if the token has one.
    pub(crate) auth_time: Option<TimestampMs>,
    /// The token's groups.
    pub(crate) groups: Vec<GroupKey>,
    /// The token's nonce matched the challenge's.
    pub(crate) nonce_echoed: bool,
    /// `acr`, if a string.
    pub(crate) acr: Option<String>,
    /// SHA-256 of the raw token.
    pub(crate) id_token_sha256: [u8; 32],
}

/// Keys that cannot be used are the IdP's fault; every other failure is the token's.
fn token_error(e: AuthnError) -> StepUpError {
    match e {
        AuthnError::Unavailable => StepUpError::IdpUnavailable,
        _ => StepUpError::InvalidToken,
    }
}

/// Runs steps 1–7 in order on `id_token`.
pub(crate) async fn check(id_token: &str, ctx: &Ctx<'_>) -> Result<Checked, StepUpError> {
    let issuer = ctx.issuer;
    let s = &issuer.settings;
    // 1. The key first: an unknown `kid` refreshes the JWKS over the network, and the time is
    //    read only after that, so a slow refresh never makes an old sign-in look fresh.
    let header = validate::header(id_token).map_err(token_error)?;
    // An ID token is `JWT` or untyped; `at+jwt` is an access token.
    if header
        .typ
        .as_deref()
        .is_some_and(|t| !t.eq_ignore_ascii_case("JWT"))
    {
        return Err(StepUpError::InvalidToken);
    }
    let key = signing_key(issuer, &header).await?;
    let now = ctx.clock.now();
    let now_s = now.as_millis().div_euclid(1000);
    // 1–3. Signature, audience and lifetime. `verify` leaves `iss` to its caller.
    let limits = validate::Limits {
        now: now_s,
        skew: issuer.skew,
        max_lifetime: issuer.max_lifetime,
    };
    let verified = validate::verify(id_token, header.alg, &key, s, limits).map_err(token_error)?;
    let claims = &verified.claims;
    if claims.get("iss").and_then(Value::as_str) != Some(s.issuer.as_str()) {
        return Err(StepUpError::InvalidToken);
    }
    let token_groups = groups::extract(claims, s).of_request();
    groups::check_required(&token_groups, s).map_err(|_| StepUpError::InvalidToken)?;
    // 4. The same person.
    if s.issuer != ctx.principal.issuer || verified.sub != ctx.principal.subject {
        return Err(StepUpError::SubjectMismatch);
    }
    // 5. Fresh.
    let auth_time_s = seconds(claims, "auth_time")?;
    fresh(issuer.freshness, auth_time_s, now_s, ctx)?;
    // 6. The nonce.
    let nonce_echoed = match claims.get("nonce") {
        None if ctx.step_up.require_nonce => return Err(StepUpError::NonceMissing),
        None => false,
        Some(Value::String(n)) if *n == ctx.challenge.nonce => true,
        Some(_) => return Err(StepUpError::NonceMismatch),
    };
    // 7. The authentication context.
    let acr = claims.get("acr").and_then(Value::as_str).map(str::to_owned);
    let required = &ctx.step_up.required_acr;
    if !required.is_empty() && !acr.as_ref().is_some_and(|a| required.contains(a)) {
        return Err(StepUpError::StaleAuthentication(Duration::ZERO));
    }
    Ok(Checked {
        now,
        auth_time: auth_time_s.map(|t| TimestampMs::from_millis(t.saturating_mul(1000))),
        groups: token_groups,
        nonce_echoed,
        acr,
        id_token_sha256: Sha256::digest(id_token.as_bytes()).into(),
    })
}

/// The key for `header`. A step-up token comes from the token endpoint, not from a caller, so an
/// unknown `kid` refreshes the keys even when forged bearer tokens have spent the shared
/// refetch budget.
async fn signing_key(issuer: &StepUpIssuer, header: &Header) -> Result<DecodingKey, StepUpError> {
    issuer.keys.usable().map_err(token_error)?;
    let kid = header.kid.as_deref();
    match issuer.keys.key_for(kid, header.alg).await {
        Ok(key) => Ok(key),
        Err(AuthnError::Invalid) if kid.is_some() => {
            let _ = issuer.keys.refresh().await;
            issuer.keys.usable().map_err(token_error)?;
            issuer
                .keys
                .key_for(kid, header.alg)
                .await
                .map_err(token_error)
        }
        Err(e) => Err(token_error(e)),
    }
}

/// An integer claim in seconds; any other type refuses the token.
fn seconds(claims: &Map<String, Value>, name: &str) -> Result<Option<i64>, StepUpError> {
    match claims.get(name) {
        None => Ok(None),
        Some(v) => v.as_i64().map(Some).ok_or(StepUpError::InvalidToken),
    }
}

/// Step 5, in whole seconds as the token states them.
fn fresh(
    mode: StepUpFreshness,
    auth_time: Option<i64>,
    now: i64,
    ctx: &Ctx<'_>,
) -> Result<(), StepUpError> {
    let age = |at: i64| Duration::from_secs(u64::try_from(now.saturating_sub(at)).unwrap_or(0));
    let future = |at: i64| at > now.saturating_add(AUTH_TIME_SLACK_S);
    match (mode, auth_time) {
        // The approver completed this challenge's device code, which only fortd holds; that is
        // the fresh act. An `auth_time` from the future is still refused.
        (StepUpFreshness::DeviceCode, Some(at)) if future(at) => {
            Err(StepUpError::StaleAuthentication(Duration::ZERO))
        }
        (StepUpFreshness::DeviceCode, _) => Ok(()),
        (StepUpFreshness::AuthTime, None) => Err(StepUpError::AuthTimeMissing),
        (StepUpFreshness::AuthTime, Some(at)) => {
            let started = ctx.challenge.created_at.as_millis().div_euclid(1000);
            let max_age = ctx.step_up.auth_max_age.get();
            if future(at) || at < started.saturating_sub(AUTH_TIME_SLACK_S) || age(at) > max_age {
                Err(StepUpError::StaleAuthentication(age(at)))
            } else {
                Ok(())
            }
        }
    }
}
