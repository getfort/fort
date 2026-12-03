//! `stop_all` confirmation tokens (design/09 §3.4, OPM-007): 128 random bits, single use, bound
//! to the caller's Fort principal id, valid for `mcp.confirm_ttl_secs`. They live in this
//! process's memory only (plan decision 1: `server.rs` stays as M11a left it).
//!
//! The key is the principal id from `WhoAmI`, never the OIDC subject: a service account has
//! none, and a subject repeats across issuers. The credential is re-read during the process's
//! life, so the caller can change between the two calls.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use fort_core::TimestampMs;

use crate::errors::ToolError;

/// Live tokens: `(principal id, token)` to expiry.
static TOKENS: LazyLock<Mutex<HashMap<(String, String), TimestampMs>>> =
    LazyLock::new(Mutex::default);

/// Tokens kept at most; the one expiring soonest makes room.
const KEEP: usize = 1_024;

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding.
fn base32(bytes: &[u8]) -> String {
    let digit = |v: u32| {
        let i = usize::try_from(v & 31).unwrap_or(0);
        BASE32.get(i).copied().map_or('A', char::from)
    };
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0u32);
    for b in bytes {
        acc = (acc << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(digit(acc >> bits));
        }
    }
    if bits > 0 {
        out.push(digit(acc << (5 - bits)));
    }
    out
}

/// 16 random bytes from the TLS provider's CSPRNG, as base32 (26 characters).
pub(crate) fn random() -> Result<String, ToolError> {
    let mut bytes = [0u8; 16];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| ToolError::internal("no randomness"))?;
    Ok(base32(&bytes))
}

/// A new token for `principal`, and when it expires.
pub(crate) fn issue(
    principal: &str,
    now: TimestampMs,
    ttl: Duration,
) -> Result<(String, TimestampMs), ToolError> {
    if principal.is_empty() {
        return Err(ToolError::internal("no principal"));
    }
    let token = random()?;
    let expires = now.saturating_add(ttl);
    let mut map = TOKENS
        .lock()
        .map_err(|_| ToolError::internal("token store"))?;
    map.retain(|_, exp| *exp > now);
    while map.len() >= KEEP {
        let Some(oldest) = map.iter().min_by_key(|(_, e)| **e).map(|(k, _)| k.clone()) else {
            break;
        };
        map.remove(&oldest);
    }
    map.insert((principal.to_owned(), token.clone()), expires);
    Ok((token, expires))
}

/// Uses `token` up: true only when `principal` was issued it and it has not expired.
pub(crate) fn consume(principal: &str, token: &str, now: TimestampMs) -> bool {
    if principal.is_empty() {
        return false;
    }
    let Ok(mut map) = TOKENS.lock() else {
        return false;
    };
    map.remove(&(principal.to_owned(), token.to_owned()))
        .is_some_and(|exp| exp > now)
}
