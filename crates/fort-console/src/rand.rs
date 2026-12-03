//! Random values and hashing for sign-in and sessions (design/17 §3.1–§3.2). Every value comes
//! from the operating system's CSPRNG (`getrandom`); there is no other source.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// 32 random bytes; `None` only if the OS refuses randomness (then nothing is created).
pub(crate) fn bytes32() -> Option<Zeroizing<[u8; 32]>> {
    let mut b = Zeroizing::new([0u8; 32]);
    getrandom::fill(b.as_mut()).ok()?;
    Some(b)
}

/// 32 random bytes as base64url without padding (43 characters): `state`, `nonce`, the PKCE
/// verifier (RFC 7636 §4.1) and the session cookie value.
pub(crate) fn token32() -> Option<Zeroizing<String>> {
    let b = bytes32()?;
    Some(Zeroizing::new(URL_SAFE_NO_PAD.encode(b.as_ref())))
}

/// SHA-256 of `s`.
pub(crate) fn sha256(s: &[u8]) -> [u8; 32] {
    Sha256::digest(s).into()
}

/// The PKCE S256 challenge of `verifier`: BASE64URL(SHA-256(verifier)).
pub(crate) fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()))
}

/// base64url without padding.
pub(crate) fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

/// Equality that takes the same time for every pair of equal-length inputs. Lengths are not
/// secret here (every compared value has a fixed length), so they are compared first.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The first 8 lowercase hex characters of a session id's SHA-256, for the ledger and logs.
pub(crate) fn prefix8(id_sha256: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    id_sha256.iter().take(4).fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_have_the_documented_shape() {
        let t = token32().unwrap_or_default();
        assert_eq!(t.len(), 43);
        assert_ne!(t, token32().unwrap_or_default());
        // RFC 7636 appendix B.
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert_eq!(prefix8(&[0xab; 32]), "abababab");
    }
}
