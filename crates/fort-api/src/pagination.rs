//! Pagination (AIP-158, design/06 §2.1): page sizes and opaque page tokens. A token is the
//! base64url of a private `PageCursor { version = 1, method, filter_fingerprint, last_key }`;
//! one used with another method or filter is `PAGE_TOKEN_INVALID`. Tokens are not
//! authenticated: a forged cursor only pages through rows the caller may already list.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::error::ApiError;

/// The cursor format.
const VERSION: u8 = 1;
/// The default page size.
pub const DEFAULT_PAGE: u32 = 100;
/// The largest page size.
pub const MAX_PAGE: u32 = 1000;

/// An `int32 page_size`: 0 → 100, > 1000 → 1000, negative → `INVALID_ARGUMENT`.
pub fn page_size(raw: i32) -> Result<u32, ApiError> {
    match u32::try_from(raw) {
        Err(_) => Err(ApiError::invalid("page_size", "must not be negative")),
        Ok(0) => Ok(DEFAULT_PAGE),
        Ok(n) => Ok(n.min(MAX_PAGE)),
    }
}

/// A `uint32 page_size` with its RPC's own maximum: 0 → 100 (or `max` when smaller).
pub fn page_size_u32(raw: u32, max: u32) -> u32 {
    match raw {
        0 => DEFAULT_PAGE.min(max),
        n => n.min(max),
    }
}

/// Where a page ended, for one RPC and filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageCursor {
    /// The RPC's path.
    pub method: String,
    /// `authz::decode::fingerprint` of the request.
    pub fingerprint: [u8; 16],
    /// The last row's key, in the RPC's stable order.
    pub last_key: String,
}

impl PageCursor {
    /// The opaque token.
    pub fn encode(&self) -> String {
        let method = self.method.as_bytes();
        let len = u16::try_from(method.len()).unwrap_or(u16::MAX);
        let mut out = Vec::with_capacity(3 + method.len() + 16 + self.last_key.len());
        out.push(VERSION);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(method.get(..usize::from(len)).unwrap_or(method));
        out.extend_from_slice(&self.fingerprint);
        out.extend_from_slice(self.last_key.as_bytes());
        URL_SAFE_NO_PAD.encode(out)
    }

    fn parse(token: &str) -> Option<Self> {
        let raw = URL_SAFE_NO_PAD.decode(token).ok()?;
        let (&version, rest) = raw.split_first()?;
        if version != VERSION {
            return None;
        }
        let (len, rest) = rest.split_at_checked(2)?;
        let len = usize::from(u16::from_be_bytes(len.try_into().ok()?));
        let (method, rest) = rest.split_at_checked(len)?;
        let (fingerprint, key) = rest.split_at_checked(16)?;
        Some(Self {
            method: String::from_utf8(method.to_vec()).ok()?,
            fingerprint: fingerprint.try_into().ok()?,
            last_key: String::from_utf8(key.to_vec()).ok()?,
        })
    }

    /// The last key of `token` for `method` and `fingerprint`: `None` for the first page (an
    /// empty token); any other mismatch is `PAGE_TOKEN_INVALID` (V11).
    pub fn decode(
        token: &str,
        method: &str,
        fingerprint: [u8; 16],
    ) -> Result<Option<String>, ApiError> {
        if token.is_empty() {
            return Ok(None);
        }
        match Self::parse(token) {
            Some(c) if c.method == method && c.fingerprint == fingerprint => Ok(Some(c.last_key)),
            _ => Err(ApiError::PageTokenInvalid),
        }
    }
}

#[cfg(test)]
#[path = "pagination_tests.rs"]
mod tests;
