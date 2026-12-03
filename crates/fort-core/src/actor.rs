//! `ActorRef`, the actor of every `*_by` field (design/15 S8, R54).
//!
//! A `*_by` value is not always a principal: a break-glass caller on the admin socket is a Unix
//! uid, fortd itself is `system` (also for stops engaged by a signal), and a plugin acts under its
//! name. Fields that must be a principal are typed `PrincipalId` and named `principal_id`.

use crate::error::InvalidValue;
use crate::ids::{PrincipalId, ascii_name, lower_digit, validated_string};

const PRINCIPAL: &str = "principal:";
const BREAK_GLASS: &str = "break-glass:";
const PLUGIN: &str = "plugin:";
const SYSTEM: &str = "system";

validated_string!(
    /// Who did something: `principal:<ULID>`, `break-glass:<uid>`, `system` or `plugin:<name>`,
    /// matching `^(principal:[0-7][0-9A-HJKMNP-TV-Z]{25}|break-glass:(0|[1-9][0-9]{0,9})|system|plugin:[a-z][a-z0-9]{1,23})$`
/// with the uid at most `u32::MAX` (design/15 S8).
    ActorRef,
    "must be principal:<ULID>, break-glass:<uid>, system or plugin:<name>",
    is_actor_ref
);

impl ActorRef {
    /// A human or service-account principal.
    pub fn principal(id: PrincipalId) -> Self {
        Self(format!("{PRINCIPAL}{id}"))
    }

    /// A break-glass caller on the admin socket, by Unix uid (design/05 §2.7).
    pub fn break_glass(uid: u32) -> Self {
        Self(format!("{BREAK_GLASS}{uid}"))
    }

    /// fortd itself.
    pub fn system() -> Self {
        Self(SYSTEM.to_owned())
    }

    /// A plugin, by name (`^[a-z][a-z0-9]{1,23}$`).
    pub fn plugin(name: &str) -> Result<Self, InvalidValue> {
        Self::new(format!("{PLUGIN}{name}"))
    }

    /// The principal, if this actor is one.
    pub fn principal_id(&self) -> Option<PrincipalId> {
        self.0.strip_prefix(PRINCIPAL)?.parse().ok()
    }

    /// True for fortd itself.
    pub fn is_system(&self) -> bool {
        self.0 == SYSTEM
    }
}

fn is_actor_ref(s: &str) -> bool {
    if s == SYSTEM {
        return true;
    }
    if let Some(ulid) = s.strip_prefix(PRINCIPAL) {
        // A canonical uppercase ULID, so every validated principal actor names a principal.
        return ulid
            .parse::<PrincipalId>()
            .is_ok_and(|id| id.to_string() == ulid);
    }
    if let Some(uid) = s.strip_prefix(BREAK_GLASS) {
        // A canonical u32: one text per uid.
        return uid.parse::<u32>().is_ok_and(|n| n.to_string() == uid);
    }
    if let Some(name) = s.strip_prefix(PLUGIN) {
        return name.len() >= 2 && ascii_name(name, 24, |c| c.is_ascii_lowercase(), lower_digit);
    }
    false
}

#[cfg(test)]
#[path = "actor_tests.rs"]
mod tests;
