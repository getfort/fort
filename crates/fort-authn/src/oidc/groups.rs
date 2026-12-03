//! The groups claim (design/05 §3.1 step 6). Group names are never logged.

use fort_core::identity::GroupKey;
use serde_json::{Map, Value};

use crate::AuthnError;
use crate::config::IssuerSettings;

/// More groups than this and the token's groups are ignored.
const MAX_GROUPS: usize = 200;

/// The groups a verified token asserts.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Groups {
    /// The token has no groups claim: the stored groups are left as they are.
    Absent,
    /// The claim is present, possibly as an empty list.
    Present(Vec<GroupKey>),
    /// The claim is unusable (wrong type, over 200, or an Entra overage marker): the token has
    /// no groups, and the stored groups are replaced by none (fail closed).
    Ignored,
}

impl Groups {
    /// What the caller carries for this request.
    pub(crate) fn of_request(&self) -> Vec<GroupKey> {
        match self {
            Self::Present(g) => g.clone(),
            Self::Absent | Self::Ignored => Vec::new(),
        }
    }

    /// What `touch_user` records: `None` leaves the stored groups.
    pub(crate) fn to_store(&self) -> Option<Vec<GroupKey>> {
        match self {
            Self::Absent => None,
            Self::Present(g) => Some(g.clone()),
            Self::Ignored => Some(Vec::new()),
        }
    }
}

/// Reads `groups_claim`: an array of strings or one string, each 1–256 bytes, at most 200.
/// Entra's `_claim_names` overage marker for that claim means no groups.
pub(crate) fn extract(claims: &Map<String, Value>, s: &IssuerSettings) -> Groups {
    let overage = claims
        .get("_claim_names")
        .and_then(Value::as_object)
        .is_some_and(|m| m.contains_key(&s.groups_claim));
    let names: Option<Vec<&str>> = match claims.get(&s.groups_claim) {
        None if !overage => return Groups::Absent,
        Some(Value::String(one)) => Some(vec![one.as_str()]),
        Some(Value::Array(many)) if many.len() > MAX_GROUPS => {
            over_cap(s, many.len());
            return Groups::Ignored;
        }
        Some(Value::Array(many)) => many.iter().map(Value::as_str).collect(),
        _ => None,
    };
    let keys = names.and_then(|names| {
        let mut keys = names
            .into_iter()
            .map(|n| GroupKey::new(s.issuer.clone(), n).ok())
            .collect::<Option<Vec<_>>>()?;
        keys.sort();
        keys.dedup();
        Some(keys)
    });
    match keys {
        Some(keys) if !overage => Groups::Present(keys),
        _ => {
            tracing::warn!(issuer = %s.name, "groups claim unusable; the token's groups are ignored");
            Groups::Ignored
        }
    }
}

/// Keycloak sends every membership with no overage marker (spike L-K3), so a user in more than
/// 200 groups gets none; the count and the cap are logged, never a group name.
fn over_cap(s: &IssuerSettings, count: usize) {
    tracing::warn!(
        issuer = %s.name,
        count,
        cap = MAX_GROUPS,
        "groups claim over the cap; the token's group bindings are ignored"
    );
}

/// `required_groups`, if any are configured, must meet the token's groups.
pub(crate) fn check_required(groups: &[GroupKey], s: &IssuerSettings) -> Result<(), AuthnError> {
    if s.required_groups.is_empty() || groups.iter().any(|g| s.required_groups.contains(&g.name)) {
        Ok(())
    } else {
        Err(AuthnError::GroupRequired)
    }
}

#[cfg(test)]
#[path = "groups_tests.rs"]
mod tests;
