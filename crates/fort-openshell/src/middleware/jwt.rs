//! Extension-JWT verification (design/02 §2.4 steps 1–8, ENF-002, ENF-014). OpenShell signs
//! each call with an `EdDSA` token (`typ = openshell-ext+jwt`); every failure is `UNAUTHENTICATED`
//! and is logged by kind only, never with the token.

use fort_config::gate::GateJwt;
use fort_core::{SandboxId, TimestampMs};
use jsonwebtoken::{Algorithm, Validation};
use serde_json::{Map, Value};
use tonic::Status;
use tonic::metadata::MetadataMap;

use super::keys::KeySet;

/// Who called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CallerKind {
    /// The OpenShell gateway (`Describe` at start, `ValidateConfig`).
    Gateway,
    /// A sandbox supervisor (`Describe`, `EvaluateHttpRequest`).
    Supervisor,
}

/// A verified caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedCaller {
    pub(crate) kind: CallerKind,
    /// A supervisor's sandbox; `None` for the gateway, and when no token was required.
    pub(crate) sandbox_id: Option<SandboxId>,
}

/// Why a token was refused (design/02 §2.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthFailure {
    Missing,
    Malformed,
    BadHeader,
    BadSignature,
    BadIssuer,
    BadAudience,
    Expired,
    BadLifetime,
    WrongCaller,
    BadSubject,
}

impl AuthFailure {
    /// `UNAUTHENTICATED`, logged with the kind only.
    pub(crate) fn status(self) -> Status {
        tracing::warn!(failure = ?self, "extension JWT refused");
        Status::unauthenticated("extension token refused")
    }
}

const TYP: &str = "openshell-ext+jwt";
const MAX_TOKEN_BYTES: usize = 8 * 1024;
const MAX_LIFETIME_SECS: i64 = 3600;
const SPIFFE_SANDBOX: &str = "spiffe://openshell/sandbox/";

/// Verifies the call's `authorization` metadata for an RPC that admits `allowed` callers. With
/// `jwt.required = false` (fort-config allows it only with `FORT_DEV=1`), a call without the
/// header passes as `allowed[0]` with no sandbox; a header present is still verified.
pub(crate) fn verify(
    meta: &MetadataMap,
    keys: &KeySet,
    cfg: &GateJwt,
    now: TimestampMs,
    allowed: &[CallerKind],
) -> Result<VerifiedCaller, AuthFailure> {
    let mut values = meta.get_all("authorization").iter();
    let token = match (values.next(), values.next()) {
        (None, _) if !cfg.required => {
            let kind = allowed.first().copied().ok_or(AuthFailure::WrongCaller)?;
            return Ok(VerifiedCaller {
                kind,
                sandbox_id: None,
            });
        }
        (None, _) => return Err(AuthFailure::Missing),
        (Some(v), None) => v.to_str().map_err(|_| AuthFailure::Malformed)?,
        (Some(_), Some(_)) => return Err(AuthFailure::Malformed),
    };
    let token = token
        .strip_prefix("Bearer ")
        .filter(|t| !t.is_empty() && t.len() <= MAX_TOKEN_BYTES)
        .ok_or(AuthFailure::Malformed)?;
    let claims = signed_claims(token, keys, now)?;
    check_claims(&claims, cfg, now, allowed)
}

/// Steps 2–3: the header (`EdDSA`, `typ`, a known `kid`) and the signature.
fn signed_claims(
    token: &str,
    keys: &KeySet,
    now: TimestampMs,
) -> Result<Map<String, Value>, AuthFailure> {
    let header = jsonwebtoken::decode_header(token).map_err(|_| AuthFailure::Malformed)?;
    if header.alg != Algorithm::EdDSA || header.typ.as_deref() != Some(TYP) {
        return Err(AuthFailure::BadHeader);
    }
    let kid = header.kid.as_deref().ok_or(AuthFailure::BadHeader)?;
    let key = keys.find(kid, now).ok_or(AuthFailure::BadHeader)?;
    // Only the signature here; every claim is checked by hand below so each has its own failure.
    let mut v = Validation::new(Algorithm::EdDSA);
    v.required_spec_claims.clear();
    v.validate_exp = false;
    v.validate_nbf = false;
    v.validate_aud = false;
    v.leeway = 0;
    jsonwebtoken::decode::<Map<String, Value>>(token, &key.decoding, &v)
        .map(|data| data.claims)
        .map_err(|_| AuthFailure::BadSignature)
}

/// Steps 4–8.
fn check_claims(
    claims: &Map<String, Value>,
    cfg: &GateJwt,
    now: TimestampMs,
    allowed: &[CallerKind],
) -> Result<VerifiedCaller, AuthFailure> {
    let text = |k: &str| claims.get(k).and_then(Value::as_str);
    if text("iss") != Some(cfg.issuer.as_str()) {
        return Err(AuthFailure::BadIssuer);
    }
    if text("aud") != Some(cfg.audience.as_str()) {
        return Err(AuthFailure::BadAudience);
    }
    let int = |k: &str| {
        claims
            .get(k)
            .and_then(Value::as_i64)
            .ok_or(AuthFailure::BadLifetime)
    };
    let (iat, exp) = (int("iat")?, int("exp")?);
    let now_s = now.as_millis().div_euclid(1000);
    let leeway = i64::try_from(cfg.leeway.get().as_secs()).unwrap_or(i64::MAX);
    if iat > now_s.saturating_add(leeway) || exp.saturating_sub(iat) > MAX_LIFETIME_SECS {
        return Err(AuthFailure::BadLifetime);
    }
    if exp <= now_s.saturating_sub(leeway) {
        return Err(AuthFailure::Expired);
    }
    let kind = match text("caller_kind") {
        Some("gateway") => CallerKind::Gateway,
        Some("supervisor") => CallerKind::Supervisor,
        _ => return Err(AuthFailure::WrongCaller),
    };
    if !allowed.contains(&kind) {
        return Err(AuthFailure::WrongCaller);
    }
    let sandbox_id = subject(claims, kind)?;
    Ok(VerifiedCaller { kind, sandbox_id })
}

/// Step 8: a supervisor names its sandbox in `sub` and `sandbox_id`; a gateway names none.
fn subject(
    claims: &Map<String, Value>,
    kind: CallerKind,
) -> Result<Option<SandboxId>, AuthFailure> {
    let sandbox = claims.get("sandbox_id");
    match kind {
        CallerKind::Gateway if sandbox.is_none() => Ok(None),
        CallerKind::Gateway => Err(AuthFailure::BadSubject),
        CallerKind::Supervisor => {
            let id = sandbox
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or(AuthFailure::BadSubject)?;
            let sub = claims.get("sub").and_then(Value::as_str);
            if sub.and_then(|s| s.strip_prefix(SPIFFE_SANDBOX)) != Some(id) {
                return Err(AuthFailure::BadSubject);
            }
            id.parse().map(Some).map_err(|_| AuthFailure::BadSubject)
        }
    }
}
