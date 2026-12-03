//! The token text (design/05 §2.4): `arc_pat_<prefix>_<secret>`, a 10-character prefix (50
//! random bits) and a 52-character secret (32 random bytes), both RFC 4648 base32 in lower case
//! without padding. Randomness is the OS generator argon2 already uses.

use argon2::password_hash::try_generate_salt;
use fort_core::identity::TokenPrefix;
use zeroize::Zeroizing;

use super::{TOKEN_LEN, TokenError};
use crate::principal::{AuthnError, BearerToken, parse_bearer};

const SCHEME: &str = "arc_pat_";
const PREFIX_LEN: usize = 10;
const SECRET_LEN: usize = 52;
/// Where the secret starts: `arc_pat_`, the prefix and `_`.
const SECRET_AT: usize = SCHEME.len() + PREFIX_LEN + 1;
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// A freshly minted token. `Debug` is not derived: the token is shown once, to its owner.
pub(crate) struct Minted {
    pub(crate) prefix: TokenPrefix,
    pub(crate) token: Zeroizing<String>,
}

impl Minted {
    /// The secret part, the argon2 input.
    pub(crate) fn secret(&self) -> &str {
        self.token.get(SECRET_AT..).unwrap_or_default()
    }
}

/// One 16-byte draw from the OS generator.
fn draw() -> Result<Zeroizing<[u8; 16]>, TokenError> {
    try_generate_salt()
        .map(Zeroizing::new)
        .map_err(|_| TokenError::Rng)
}

/// 32 bytes from two OS draws.
pub(crate) fn random32() -> Result<Zeroizing<[u8; 32]>, TokenError> {
    let (a, b) = (draw()?, draw()?);
    let mut out = Zeroizing::new([0u8; 32]);
    for (dst, src) in out.iter_mut().zip(a.iter().chain(b.iter())) {
        *dst = *src;
    }
    Ok(out)
}

/// A new token: a 32-byte secret, and 7 more bytes for the prefix, of which the first 10 base32
/// characters (50 bits) are kept.
pub(crate) fn mint() -> Result<Minted, TokenError> {
    let (secret, p) = (random32()?, draw()?);
    let mut prefix = base32(p.get(..7).unwrap_or_default());
    prefix.truncate(PREFIX_LEN);
    let prefix = TokenPrefix::new(prefix.as_str()).map_err(|_| TokenError::Rng)?;
    let encoded = Zeroizing::new(base32(secret.as_slice()));
    let mut token = Zeroizing::new(String::with_capacity(TOKEN_LEN));
    token.push_str(SCHEME);
    token.push_str(prefix.as_str());
    token.push('_');
    token.push_str(&encoded);
    if token.len() != TOKEN_LEN {
        return Err(TokenError::Rng);
    }
    Ok(Minted { prefix, token })
}

/// The prefix and secret of a token matching exactly `^arc_pat_[a-z2-7]{10}_[a-z2-7]{52}$`,
/// checked byte by byte; `None` for anything else.
pub(crate) fn split(token: &str) -> Option<(TokenPrefix, &str)> {
    if token.len() != TOKEN_LEN || !token.starts_with(SCHEME) {
        return None;
    }
    let prefix = token.get(SCHEME.len()..SCHEME.len() + PREFIX_LEN)?;
    let sep = token.as_bytes().get(SECRET_AT - 1)?;
    let secret = token.get(SECRET_AT..)?;
    let ok = *sep == b'_'
        && secret.len() == SECRET_LEN
        && prefix.bytes().all(is_b32)
        && secret.bytes().all(is_b32);
    if !ok {
        return None;
    }
    Some((TokenPrefix::new(prefix).ok()?, secret))
}

/// `parse_bearer`, except that a token claiming to be local (`arc_pat_…`) that it refuses is
/// `Invalid`: AUTH-007 makes a malformed local token indistinguishable (`token_invalid`).
pub(crate) fn parse_bearer_local(header: &str) -> Result<BearerToken<'_>, AuthnError> {
    let local =
        |(scheme, t): (&str, &str)| scheme.eq_ignore_ascii_case("bearer") && t.starts_with(SCHEME);
    match parse_bearer(header) {
        Err(AuthnError::Malformed) if header.split_once(' ').is_some_and(local) => {
            Err(AuthnError::Invalid)
        }
        other => other,
    }
}

fn is_b32(b: u8) -> bool {
    b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)
}

/// RFC 4648 base32, lower case, no padding.
pub(super) fn base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u16, 0u32);
    let push = |out: &mut String, v: u16| {
        let c = ALPHABET.get(usize::from(v & 31)).copied().unwrap_or(b'a');
        out.push(char::from(c));
    };
    for &b in bytes {
        acc = (acc << 8) | u16::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            push(&mut out, acc >> bits);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        push(&mut out, acc << (5 - bits));
    }
    out
}
