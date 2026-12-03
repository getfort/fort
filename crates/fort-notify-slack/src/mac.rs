//! Card button values (design/03 §3.7, APR-013):
//! `"v1." ‖ b64url(JCS(claims)) ‖ "." ‖ b64url(HMAC-SHA256(k_slack, "fort/slack-action/v1." ‖
//! b64url(JCS(claims))))`, with `k_slack` from `slack.action_key_path` (R25). The key is used
//! for this MAC and nothing else (SEC-010): only [`ActionKey`] holds it, and only [`mint`] and
//! [`verify_value`] use it, always under the `fort/slack-action/v1.` prefix.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fort_core::approval::{ApprovalId, GrantScope};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::SlackError;

/// The MAC's domain prefix (design/03 §3.7).
const DOMAIN: &str = "fort/slack-action/v1.";

/// The key's length.
const KEY_LEN: usize = 32;

/// What a button does (`d` in the claims).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlackAction {
    /// Approve.
    Approve,
    /// Deny.
    Deny,
    /// Stop the agent (needs `agents:stop`; no step-up, design/03 §3.13).
    Stop,
}

impl SlackAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
            Self::Stop => "stop",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "approve" => Some(Self::Approve),
            "deny" => Some(Self::Deny),
            "stop" => Some(Self::Stop),
            _ => None,
        }
    }
}

/// The claims MAC'd into a button value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlackActionClaims {
    /// Format version (`v`), 1.
    pub version: u8,
    /// The approval (`a`).
    pub approval_id: ApprovalId,
    /// The action (`d`).
    pub action: SlackAction,
    /// The grant scope (`s`); `once` for deny and stop.
    pub scope: GrantScope,
    /// The first 16 hex of the grant hash (`h`).
    pub grant_hash_prefix: String,
    /// The approval's expiry in ms (`e`).
    pub expires_at_ms: i64,
    /// The 16-character card nonce (`n`).
    pub nonce: String,
}

/// A button value that must not be acted on.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum MacError {
    /// Not `v1.<claims>.<mac>`, or the claims are not exactly the canonical seven.
    #[error("malformed action value")]
    Malformed,
    /// The MAC does not verify (forged, tampered, or minted with a rotated key).
    #[error("action value MAC mismatch")]
    BadMac,
    /// The approval behind the button has expired (`e` is not in the future).
    #[error("action value expired")]
    Expired,
}

/// `slack-action.key`: 32 bytes, wiped on drop, never shown.
pub struct ActionKey(Zeroizing<[u8; KEY_LEN]>);

impl std::fmt::Debug for ActionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ActionKey([redacted])")
    }
}

impl ActionKey {
    /// Loads the key from `path` (`slack.action_key_path`, `${keys_dir}` expanded): a regular
    /// file of exactly 32 bytes, mode 0600 or stricter. `other_keys` are every other configured
    /// key's path; sharing one is refused (SEC-010: one key, one purpose).
    pub fn load(path: &Path, other_keys: &[PathBuf]) -> Result<Self, SlackError> {
        let bad = |why| SlackError::Key { why };
        let buf = crate::secret_file::read(path, KEY_LEN + 1).map_err(|why| match why {
            "is not a regular file" => bad("slack.action_key_path is not a regular file"),
            "is not owned by the daemon user" => {
                bad("slack.action_key_path is not owned by the daemon user")
            }
            "must be mode 0600" => bad("slack.action_key_path must be mode 0600"),
            _ => bad("cannot read slack.action_key_path"),
        })?;
        // One file, one purpose: the same inode under another name (a hard link) or the same
        // canonical path (a symlink to it) counts as sharing.
        let mine = crate::secret_file::identity(path);
        let canonical = std::fs::canonicalize(path).ok();
        let shared = other_keys.iter().any(|o| {
            (mine.is_some() && crate::secret_file::identity(o) == mine)
                || (canonical.is_some() && std::fs::canonicalize(o).ok() == canonical)
        });
        if shared {
            return Err(bad("slack.action_key_path is another key's file"));
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        if buf.len() != KEY_LEN {
            return Err(bad("slack.action_key_path must hold exactly 32 bytes"));
        }
        key.copy_from_slice(&buf);
        Ok(Self(key))
    }

    /// A key from bytes (tests and the fake).
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The MAC state over the domain prefix and `segment`.
    fn sign(&self, segment: &str) -> Option<Hmac<Sha256>> {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(self.0.as_slice()).ok()?;
        m.update(DOMAIN.as_bytes());
        m.update(segment.as_bytes());
        Some(m)
    }
}

/// JCS of `c`: the seven keys in code-point order, strings through `serde_json`.
fn jcs(c: &SlackActionClaims) -> String {
    let s = |v: &str| serde_json::to_string(v).unwrap_or_default();
    format!(
        "{{\"a\":{},\"d\":{},\"e\":{},\"h\":{},\"n\":{},\"s\":{},\"v\":{}}}",
        s(&c.approval_id.to_string()),
        s(c.action.as_str()),
        c.expires_at_ms,
        s(&c.grant_hash_prefix),
        s(&c.nonce),
        s(c.scope.as_str()),
        c.version
    )
}

/// The button value for `claims`.
pub fn mint(key: &ActionKey, claims: &SlackActionClaims) -> Result<String, MacError> {
    let segment = URL_SAFE_NO_PAD.encode(jcs(claims));
    let mac = key.sign(&segment).ok_or(MacError::Malformed)?;
    let tag = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("v1.{segment}.{tag}"))
}

/// A fresh 16-character card nonce (`n`), from `[A-Za-z0-9]`.
pub fn new_nonce() -> Result<String, SlackError> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|_| SlackError::Key {
        why: "no randomness for a card nonce",
    })?;
    // 62 does not divide 256; the small bias does not matter for a value whose job is to bind
    // a press to one card, not to be unguessable on its own (the MAC is).
    Ok(raw
        .iter()
        .filter_map(|b| ALPHABET.get(usize::from(*b) % ALPHABET.len()))
        .map(|b| char::from(*b))
        .collect())
}

/// Verifies a button value with `key` at `now_ms` and returns its claims. Anything that is not
/// exactly a value [`mint`] makes, under this key and unexpired, is refused.
pub fn verify_value(
    value: &str,
    key: &ActionKey,
    now_ms: i64,
) -> Result<SlackActionClaims, MacError> {
    let mut parts = value.split('.');
    let (Some("v1"), Some(segment), Some(tag), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(MacError::Malformed);
    };
    let tag = URL_SAFE_NO_PAD
        .decode(tag)
        .map_err(|_| MacError::Malformed)?;
    let mac = key.sign(segment).ok_or(MacError::Malformed)?;
    mac.verify_slice(&tag).map_err(|_| MacError::BadMac)?;
    let raw = URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| MacError::Malformed)?;
    let claims = parse_claims(&raw).ok_or(MacError::Malformed)?;
    // Only the canonical encoding counts, so one set of claims has exactly one value.
    if jcs(&claims).as_bytes() != raw.as_slice() {
        return Err(MacError::Malformed);
    }
    if claims.expires_at_ms <= now_ms {
        return Err(MacError::Expired);
    }
    Ok(claims)
}

/// The seven claims, each of its exact type and form; any other key refuses.
fn parse_claims(raw: &[u8]) -> Option<SlackActionClaims> {
    let Value::Object(m) = serde_json::from_slice::<Value>(raw).ok()? else {
        return None;
    };
    if m.len() != 7 || m.get("v").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let text = |k: &str| m.get(k).and_then(Value::as_str);
    let hex16 = |s: &&str| {
        s.len() == 16
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let nonce16 = |s: &&str| s.len() == 16 && s.bytes().all(|b| b.is_ascii_alphanumeric());
    let scope = match text("s")? {
        "once" => GrantScope::Once,
        "run" => GrantScope::Run,
        _ => return None,
    };
    Some(SlackActionClaims {
        version: 1,
        approval_id: text("a")?.parse().ok()?,
        action: SlackAction::parse(text("d")?)?,
        scope,
        grant_hash_prefix: text("h").filter(hex16)?.to_owned(),
        expires_at_ms: m.get("e").and_then(Value::as_i64).filter(|e| *e > 0)?,
        nonce: text("n").filter(nonce16)?.to_owned(),
    })
}

#[cfg(test)]
#[path = "mac_tests.rs"]
mod tests;
