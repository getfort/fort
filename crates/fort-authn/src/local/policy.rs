//! The permanent-password rules (design/18 §2, AUTH-018) that need no hash: 15–128 code points,
//! at most 1,024 bytes, no control characters, the confirmation equal, not the username and
//! not on the blocklist. The password is checked exactly as typed; it is never trimmed or
//! normalised. Reuse of the temporary or current password is checked by the caller, after
//! these, because it needs the verifier.

use fort_core::local_auth::LocalPassword;
use fort_core::local_auth::LocalUsername;

use super::blocklist;

/// Shortest permanent password, in code points.
pub const MIN_CODE_POINTS: usize = 15;
/// Longest permanent password, in code points.
pub const MAX_CODE_POINTS: usize = 128;
/// Longest permanent password, in UTF-8 bytes.
pub const MAX_BYTES: usize = 1024;

/// Which rule a new password breaks. Shown to the person setting it, who is already signed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PasswordRule {
    /// Under 15 or over 128 code points, or over 1,024 bytes.
    #[error("use 15 to 128 characters")]
    Length,
    /// A control character (NUL included).
    #[error("remove control characters")]
    Control,
    /// The confirmation differs.
    #[error("the two passwords differ")]
    Mismatch,
    /// Equal to the username.
    #[error("choose something other than your username")]
    Username,
    /// Equal to the temporary or current password.
    #[error("choose a password you have not used here")]
    Reused,
    /// On the common-password list.
    #[error("that password is too common")]
    Blocklisted,
}

/// Every rule that needs no hash, in a fixed order.
pub(crate) fn check(
    new: &LocalPassword,
    confirm: &LocalPassword,
    username: &LocalUsername,
) -> Result<(), PasswordRule> {
    let p = new.as_str();
    let points = p.chars().count();
    if !(MIN_CODE_POINTS..=MAX_CODE_POINTS).contains(&points) || p.len() > MAX_BYTES {
        return Err(PasswordRule::Length);
    }
    if p.chars().any(char::is_control) {
        return Err(PasswordRule::Control);
    }
    if p != confirm.as_str() {
        return Err(PasswordRule::Mismatch);
    }
    if blocklist::fold(p) == blocklist::fold(username.as_str()) {
        return Err(PasswordRule::Username);
    }
    if blocklist::contains(p) {
        return Err(PasswordRule::Blocklisted);
    }
    Ok(())
}
