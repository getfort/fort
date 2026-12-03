//! The Slack Socket Mode notifier: approval cards, step-up buttons, the stop button and rate
//! limiting (design/03 §3.7; module layout design/03 §2.8).
//!
//! M14a: the button MAC ([`mac`]), the Socket Mode client, press handling and the link DM.
//! M14b: the approval cards ([`SlackNotifier`], the core `ApprovalNotifier`) and rate limiting.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod actions;
mod cards;
mod link;
pub mod mac;
mod rate;
mod runtime;
mod secret_file;
mod socket;
#[cfg(test)]
mod test_fixtures;
mod web;

pub use actions::{Card, Cards, Decide, PressDeps, SlackStop, StopRefused};
pub use cards::{CardDeps, CardStore, SlackNotifier, SlackUsers, StoreCards};
pub use mac::{ActionKey, MacError, SlackAction, SlackActionClaims};
pub use runtime::{RuntimeDeps, SlackHandle, start, start_with};
pub use socket::Health;

/// Why the notifier could not run or deliver.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum SlackError {
    /// `slack.enabled = false`.
    #[error("Slack is disabled")]
    Disabled,
    /// A token or key file could not be read (the path is named; the contents never are).
    #[error("cannot read {what}")]
    Secret {
        /// Which file.
        what: &'static str,
    },
    /// `slack-action.key` cannot be used (SEC-010); `why` never holds key bytes.
    #[error("Slack action key: {why}")]
    Key {
        /// What is wrong with it.
        why: &'static str,
    },
    /// The Slack API failed or timed out.
    #[error("Slack API unavailable")]
    Unavailable,
}

/// Log targets of the Slack client stack. At DEBUG and TRACE they log the Socket Mode
/// handshake (with its connection ticket) and every message (link codes, button values), so
/// fortd caps them at WARN whatever the configured level (SEC-002).
pub const SLACK_CLIENT_LOG_TARGETS: &[&str] = &[
    "tungstenite",
    "tokio_tungstenite",
    "slack_morphism",
    "hyper_rustls",
    "rustls",
];

/// A token file for Slack (`slack.app_token_path`, `slack.bot_token_path`), checked as SEC-001
/// and SEC-005 require (regular, the daemon's, 0600) and read into a wiped buffer.
pub fn read_token(path: &std::path::Path) -> Result<zeroize::Zeroizing<String>, SlackError> {
    let what = "a Slack token file";
    let mut raw = secret_file::read(path, 4096).map_err(|_| SlackError::Secret { what })?;
    let text = String::from_utf8(std::mem::take(&mut *raw)).map_err(|e| {
        let mut bytes = e.into_bytes();
        zeroize::Zeroize::zeroize(&mut bytes);
        SlackError::Secret { what }
    })?;
    let token = zeroize::Zeroizing::new(text);
    if token.trim().is_empty() {
        return Err(SlackError::Secret { what });
    }
    Ok(token)
}

/// The fuzz target's entry (`fuzz/fuzz_targets/slack_payload.rs`): an envelope from arbitrary
/// bytes goes through the same check the socket runs, and a button value from them through
/// the MAC check. Neither may panic, and no value made of these bytes may verify.
#[doc(hidden)]
pub fn fuzz_payload(data: &[u8]) {
    let ids = socket::Ids {
        app_id: "A0FORTAPP".into(),
        team_id: "T0FORT".into(),
        response_prefix: "https://hooks.slack.com/".into(),
    };
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = socket::check(&v, &ids);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let key = ActionKey::from_bytes([0x20; 32]);
        if !oracle_holds(text, &key) {
            std::process::abort();
        }
    }
}

/// The fuzz oracle: a value that verifies is exactly the value `mint` makes from its claims.
/// The fixed key can sign, so a value that verifies is not itself a failure; a second spelling
/// of a signed value that also verifies (malleability) is.
fn oracle_holds(text: &str, key: &ActionKey) -> bool {
    mac::verify_value(text, key, 0).map_or(true, |claims| matches_mint(text, key, &claims))
}

/// Whether `text` is the value `mint` makes from `claims`.
fn matches_mint(text: &str, key: &ActionKey, claims: &SlackActionClaims) -> bool {
    mac::mint(key, claims).is_ok_and(|m| m == text)
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
