//! The extension-JWT check of each socket (design/07 §3.3, ICP-005). Every failure is
//! `UNAUTHENTICATED` `fort: extension_jwt_invalid (<check>)`, logged with the check only, never
//! the token. Verified tokens are cached by SHA-256 (64 entries, least recently used first out);
//! a hit re-checks only the expiry.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use fort_core::TimestampMs;
use jsonwebtoken::{Algorithm, Validation};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tonic::Status;
use tonic::metadata::MetadataMap;

use crate::middleware::keys::{self, Key, KeyError};

/// The gateway JWT key both instances verify with, and its generation: a reload swaps both,
/// so a token verified under an earlier key is never taken from the cache again.
pub(crate) struct KeyGen {
    generation: u64,
    key: Key,
}

/// [`KeyGen`], shared by both instances and swapped whole by [`reload`].
pub(crate) type SharedKey = Arc<RwLock<KeyGen>>;

/// The first generation of `key`.
pub(crate) fn shared(key: Key) -> SharedKey {
    Arc::new(RwLock::new(KeyGen { generation: 0, key }))
}

/// Reads the key files again; only a key that loads replaces the one in force, so a failed
/// reload keeps the last good key (SIGHUP, design/06 §3.1). A new key is a new generation,
/// which invalidates every cached verification at once.
pub(crate) fn reload(shared: &SharedKey, public_key: &Path, kid: &Path) -> Result<(), KeyError> {
    let key = keys::load(public_key, kid)?;
    let mut current = shared.write().unwrap_or_else(PoisonError::into_inner);
    current.generation = current.generation.wrapping_add(1);
    current.key = key;
    Ok(())
}

const TYP: &str = "openshell-ext+jwt";
const MAX_TOKEN_BYTES: usize = 8 * 1024;
const CACHE: usize = 64;

/// Which check refused the token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AuthFailure(pub(crate) &'static str);

impl AuthFailure {
    /// `UNAUTHENTICATED`, logged by check.
    pub(crate) fn status(self, role: &'static str) -> Status {
        tracing::warn!(role, check = self.0, "extension JWT refused");
        Status::unauthenticated(format!("fort: extension_jwt_invalid ({})", self.0))
    }
}

/// One socket's verifier.
pub(crate) struct Verifier {
    pub(crate) key: SharedKey,
    pub(crate) issuer: String,
    pub(crate) audience: String,
    pub(crate) leeway: Duration,
    pub(crate) max_lifetime: Duration,
    pub(crate) required: bool,
    /// Verified tokens: digest, `exp`, and the key generation they were verified under.
    pub(crate) cache: Mutex<VecDeque<([u8; 32], i64, u64)>>,
}

fn secs(d: Duration) -> i64 {
    i64::try_from(d.as_secs()).unwrap_or(i64::MAX)
}

impl Verifier {
    /// Checks the call's `authorization`, in design/07 §3.3's order. With `required = false`
    /// (`FORT_DEV` only) a call without the header passes; a header present is still checked.
    pub(crate) fn verify(&self, meta: &MetadataMap, now: TimestampMs) -> Result<(), AuthFailure> {
        let mut values = meta.get_all("authorization").iter();
        let token = match (values.next(), values.next()) {
            (None, _) if !self.required => return Ok(()),
            (None, _) => return Err(AuthFailure("missing")),
            (Some(v), None) => v.to_str().map_err(|_| AuthFailure("malformed"))?,
            (Some(_), Some(_)) => return Err(AuthFailure("malformed")),
        };
        let token = token
            .strip_prefix("Bearer ")
            .filter(|t| !t.is_empty() && t.len() <= MAX_TOKEN_BYTES)
            .ok_or(AuthFailure("malformed"))?;
        let now_s = now.as_millis().div_euclid(1000);
        let leeway = secs(self.leeway);
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let (generation, key) = {
            let current = self.key.read().unwrap_or_else(PoisonError::into_inner);
            (current.generation, current.key.clone())
        };
        if let Some(exp) = self.cached(&digest, generation) {
            return if exp > now_s.saturating_sub(leeway) {
                Ok(())
            } else {
                Err(AuthFailure("exp"))
            };
        }
        let claims = signed(&key, token)?;
        let exp = self.check_claims(&claims, now_s)?;
        self.remember(digest, exp, generation);
        Ok(())
    }
}

/// `alg`, `typ`, `kid` and the signature under `key`; the claims are checked by hand afterwards.
fn signed(key: &Key, token: &str) -> Result<Map<String, Value>, AuthFailure> {
    let header = jsonwebtoken::decode_header(token).map_err(|_| AuthFailure("malformed"))?;
    if header.alg != Algorithm::EdDSA {
        return Err(AuthFailure("alg"));
    }
    if header.typ.as_deref() != Some(TYP) {
        return Err(AuthFailure("typ"));
    }
    if header.kid.as_deref() != Some(key.kid.as_str()) {
        return Err(AuthFailure("kid"));
    }
    let mut v = Validation::new(Algorithm::EdDSA);
    v.required_spec_claims.clear();
    v.validate_exp = false;
    v.validate_nbf = false;
    v.validate_aud = false;
    v.leeway = 0;
    jsonwebtoken::decode::<Map<String, Value>>(token, &key.decoding, &v)
        .map(|data| data.claims)
        .map_err(|_| AuthFailure("signature"))
}

impl Verifier {
    /// `iss`, `aud`, the caller, and the times; returns `exp`.
    fn check_claims(&self, c: &Map<String, Value>, now_s: i64) -> Result<i64, AuthFailure> {
        let text = |k: &str| c.get(k).and_then(Value::as_str);
        if text("iss") != Some(self.issuer.as_str()) {
            return Err(AuthFailure("iss"));
        }
        if text("aud") != Some(self.audience.as_str()) {
            return Err(AuthFailure("aud"));
        }
        if text("caller_kind") != Some("gateway") {
            return Err(AuthFailure("caller_kind"));
        }
        if c.contains_key("sandbox_id") {
            return Err(AuthFailure("sandbox_id"));
        }
        let int = |k: &'static str| c.get(k).and_then(Value::as_i64).ok_or(AuthFailure(k));
        let (iat, exp) = (int("iat")?, int("exp")?);
        let leeway = secs(self.leeway);
        if iat > now_s.saturating_add(leeway) {
            return Err(AuthFailure("iat"));
        }
        if exp <= now_s.saturating_sub(leeway) {
            return Err(AuthFailure("exp"));
        }
        if exp.saturating_sub(iat) > secs(self.max_lifetime) {
            return Err(AuthFailure("lifetime"));
        }
        Ok(exp)
    }

    /// A cached verification of `digest` under key generation `generation`; one made under
    /// an earlier key is dropped, so the token is verified afresh against the key in force.
    fn cached(&self, digest: &[u8; 32], generation: u64) -> Option<i64> {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let at = cache.iter().position(|(d, _, _)| d == digest)?;
        let hit = cache.remove(at)?;
        if hit.2 != generation {
            return None;
        }
        cache.push_back(hit);
        Some(hit.1)
    }

    fn remember(&self, digest: [u8; 32], exp: i64, generation: u64) {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        cache.push_back((digest, exp, generation));
        while cache.len() > CACHE {
            cache.pop_front();
        }
    }

    /// Cached tokens (unit tests).
    #[cfg(test)]
    pub(crate) fn cached_len(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

#[cfg(test)]
#[path = "auth_tests.rs"]
mod tests;
