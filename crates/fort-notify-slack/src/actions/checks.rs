//! The checks a press passes before anything is decided (design/03 §3.7). Each is pure, so its
//! refusal is tested on its own; every one fails closed.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use fort_core::approval::{GrantScope, SlackRef};
use fort_core::mcp::GrantHash;

use crate::mac::{SlackAction, SlackActionClaims};
use crate::socket::Press;
use crate::web::UserInfo;

/// Presses remembered against replay.
const DEDUPE_CAPACITY: usize = 10_000;
const DEDUPE_TTL: Duration = Duration::from_mins(10);

/// Recently seen presses, by (`action_ts`, user, message ts).
#[derive(Default)]
pub(crate) struct Dedupe {
    seen: HashMap<(String, String, String), Instant>,
    order: VecDeque<(Instant, (String, String, String))>,
}

impl Dedupe {
    /// `true` the first time `p` is seen within the window; `false` for a repeat.
    pub(crate) fn first(&mut self, p: &Press) -> bool {
        let now = Instant::now();
        while let Some((at, key)) = self.order.front() {
            if now.duration_since(*at) < DEDUPE_TTL && self.order.len() < DEDUPE_CAPACITY {
                break;
            }
            self.seen.remove(key);
            self.order.pop_front();
        }
        let key = (p.action_ts.clone(), p.user.clone(), p.message_ts.clone());
        if self.seen.contains_key(&key) {
            return false;
        }
        self.seen.insert(key.clone(), now);
        self.order.push_back((now, key));
        true
    }
}

/// The button pressed is the one the claims were minted for: `(d, s)` fit the `action_id`.
pub(crate) fn fits_button(action_id: &str, c: &SlackActionClaims) -> bool {
    matches!(
        (action_id, c.action, c.scope),
        ("arc_approve_once", SlackAction::Approve, GrantScope::Once)
            | ("arc_approve_run", SlackAction::Approve, GrantScope::Run)
            | ("arc_deny", SlackAction::Deny, GrantScope::Once)
            | ("arc_stop_agent", SlackAction::Stop, GrantScope::Once)
    )
}

/// The press is on this approval's own card: the stored channel, message and nonce, and the
/// claims' hash prefix of this approval's exact call.
pub(crate) fn on_its_card(
    p: &Press,
    c: &SlackActionClaims,
    slack: Option<&SlackRef>,
    grant_hash: &GrantHash,
) -> bool {
    let Some(card) = slack else {
        return false;
    };
    let prefix = grant_hash.to_string();
    card.channel_id == p.channel_id
        && card.message_ts == p.message_ts
        && card.card_nonce.as_slice() == c.nonce.as_bytes()
        && prefix.get(..16) == Some(c.grant_hash_prefix.as_str())
}

/// The person may press: a human of our workspace, not deactivated, and no guest unless
/// guests are allowed (`slack.allow_guests`, false by default).
pub(crate) fn person_may_press(u: &UserInfo, team_id: &str, allow_guests: bool) -> bool {
    !u.is_bot && !u.deleted && u.team_id == team_id && (allow_guests || !u.guest)
}

#[cfg(test)]
#[path = "checks_tests.rs"]
mod tests;
