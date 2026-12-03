//! The gateway's extension-JWT verification keys (design/02 §2.4, R37): `public.pem` (SPKI
//! Ed25519) and `kid` read from files installed with Fort. A reload that finds a new key keeps
//! the old one for `gate.jwt.rotation_overlap`.

use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fort_core::TimestampMs;
use jsonwebtoken::DecodingKey;

/// One verification key and its id.
#[derive(Clone)]
pub(crate) struct Key {
    pub(crate) kid: String,
    /// The PEM text, compared on reload (a key is never logged).
    pem: String,
    /// The raw Ed25519 public key of `pem`, what the gateway's JWKS publishes as `x`.
    pub(crate) x: [u8; 32],
    pub(crate) decoding: DecodingKey,
}

/// The current key and, during a rotation, the previous one with its expiry.
#[derive(Clone)]
pub(crate) struct KeySet {
    current: Key,
    previous: Option<(Key, TimestampMs)>,
}

impl KeySet {
    /// The key with id `kid` usable at `now`.
    pub(crate) fn find(&self, kid: &str, now: TimestampMs) -> Option<&Key> {
        if self.current.kid == kid {
            return Some(&self.current);
        }
        self.previous
            .as_ref()
            .filter(|(k, until)| k.kid == kid && now < *until)
            .map(|(k, _)| k)
    }
}

/// One key a JWKS lists: `(kid, x)`, or `None` for an entry without a string `kid` or an `x` that
/// is not 32 bytes of base64url (an entry that equals no key).
pub(crate) type Listed = Option<(String, [u8; 32])>;

impl KeySet {
    /// Whether a gateway JWKS listing `listed` agrees with the key files at `now` (design/02
    /// §2.4): it lists the current key, and every other entry is the previous key while its
    /// overlap lasts (the test `find` uses). An empty list, a missing current key, an unknown or
    /// malformed entry, or a previous key past its overlap all disagree.
    pub(crate) fn covers(&self, listed: &[Listed], now: TimestampMs) -> bool {
        let is = |l: &Listed, k: &Key| {
            l.as_ref()
                .is_some_and(|(kid, x)| *kid == k.kid && *x == k.x)
        };
        let previous = self
            .previous
            .as_ref()
            .filter(|(_, until)| now < *until)
            .map(|(k, _)| k);
        listed.iter().any(|l| is(l, &self.current))
            && listed
                .iter()
                .all(|l| is(l, &self.current) || previous.is_some_and(|p| is(l, p)))
    }
}

/// Why the key files could not be used.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// A file could not be read.
    #[error("{path}: {source}")]
    Read {
        /// The file.
        path: String,
        /// The cause.
        source: std::io::Error,
    },
    /// The PEM is not an Ed25519 public key, or the kid file is empty.
    #[error("{0}: not a usable extension-JWT key")]
    Invalid(String),
}

/// Reads `public.pem` and `kid`.
pub(crate) fn load(public_key: &Path, kid: &Path) -> Result<Key, KeyError> {
    let read = |p: &Path| {
        std::fs::read_to_string(p).map_err(|source| KeyError::Read {
            path: p.display().to_string(),
            source,
        })
    };
    let pem = read(public_key)?;
    let kid_text = read(kid)?;
    let kid_value = kid_text.trim().to_owned();
    if kid_value.is_empty() || kid_value.lines().count() != 1 {
        return Err(KeyError::Invalid(kid.display().to_string()));
    }
    let invalid = || KeyError::Invalid(public_key.display().to_string());
    let x = ed25519_spki_key(&pem).ok_or_else(invalid)?;
    let decoding = DecodingKey::from_ed_pem(pem.as_bytes()).map_err(|_| invalid())?;
    Ok(Key {
        kid: kid_value,
        pem,
        x,
        decoding,
    })
}

/// The DER header of an Ed25519 `SubjectPublicKeyInfo`: the sequence, the algorithm `1.3.101.112`
/// and a 33-byte bit string with no unused bits; 32 key bytes follow.
const SPKI_ED25519: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The raw public key of a PEM that is exactly a 44-byte Ed25519 SPKI, else `None`.
fn ed25519_spki_key(pem: &str) -> Option<[u8; 32]> {
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    let der = STANDARD.decode(body).ok()?;
    let key = der.strip_prefix(&SPKI_ED25519)?;
    <[u8; 32]>::try_from(key).ok()
}

/// The live key set, swapped whole on reload.
pub(crate) struct Keys(RwLock<Arc<KeySet>>);

impl Keys {
    pub(crate) fn new(current: Key) -> Self {
        Self(RwLock::new(Arc::new(KeySet {
            current,
            previous: None,
        })))
    }

    /// The set in force now.
    pub(crate) fn get(&self) -> Arc<KeySet> {
        Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Installs `next`. A different key moves the current one to `previous` until
    /// `now + overlap`; the same key changes nothing, so a repeated reload never cuts an
    /// overlap short.
    pub(crate) fn reload(&self, next: Key, now: TimestampMs, overlap: Duration) {
        let mut guard = self.0.write().unwrap_or_else(PoisonError::into_inner);
        if next.kid == guard.current.kid && next.pem == guard.current.pem {
            return;
        }
        let millis = i64::try_from(overlap.as_millis()).unwrap_or(i64::MAX);
        let until = TimestampMs::from_millis(now.as_millis().saturating_add(millis));
        *guard = Arc::new(KeySet {
            current: next,
            previous: Some((guard.current.clone(), until)),
        });
    }
}

#[cfg(test)]
#[path = "keys_tests.rs"]
mod tests;
