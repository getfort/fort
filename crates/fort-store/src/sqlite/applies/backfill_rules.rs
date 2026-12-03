//! How the schema-13 backfill reads an apply history (SPA-636, APR-003 rule a'): which agents a
//! proof-bearing apply's stored diff names, the order the applies committed in, and, for one
//! agent, its widener and the other wideners the history cannot rule out. Pure: the database
//! side is [`super::backfill_widening`]. Every doubt is read toward more bar (ENF-011).
//!
//! The live path names a proof-bearing apply (`authorised_by` set) on each agent it adds or
//! changes, narrowings included (R73). Here:
//! - **Order** is the commit chain, never a clock: a commit needs the active bundle to be the
//!   apply's `previous_hash`, so from the active apply back each apply's predecessor is the one
//!   committed apply whose `bundle_hash` is that `previous_hash`. The chain stops where that is
//!   not exactly one apply (a bundle applied twice), and applies before it are unordered.
//! - **Certain**: the agent's last changer (`policy_apply_id`) when it carried a proof, or a
//!   proof-bearing apply whose `widening` or `narrowing` change names the agent itself.
//! - **Maybe**: every other proof-bearing apply. The stored diff is a display: it compares rules
//!   without regard to order and may truncate, while the live path's `changed_agent` (fort-api,
//!   which the store cannot call) counts any change of the agent's IR, a reorder included. So an
//!   agent the diff does not name, or names only by project or as `other`, may have been changed
//!   (Codex P0 on #441, round 3): the apply is kept as a possible widener of every agent of its
//!   org.
//! - An apply is left out only when the chain proves it committed after the agent's last changer
//!   (it did not change the agent), or before the certain widener (the bar moved on).

use std::collections::HashMap;

use serde_json::Value;

use crate::error::StoreError;

/// The envelope version whose `diff` this reads (fort-api's `Envelope::VERSION`).
const ENVELOPE_V1: i64 = 1;

/// What a proof-bearing apply's stored diff names.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Diff {
    /// Every agent may be changed: no change list, or a change naming no project.
    All,
    /// `(project, agent, certain)`: `agent` `None` names the project; `certain` is a `widening`
    /// or `narrowing` change.
    Some(Vec<(String, Option<String>, bool)>),
}

/// How a proof-bearing apply's diff names one agent: `Certain` when it changed the agent,
/// `Maybe` when the diff cannot rule that out (never "not at all": see the module comment).
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Naming {
    Certain,
    Maybe,
}

impl Diff {
    pub(super) fn names(&self, project: &str, agent: &str) -> Naming {
        let Self::Some(list) = self else {
            return Naming::Maybe;
        };
        let mine = |(p, a, certain): &(String, Option<String>, bool)| {
            p == project && a.as_deref() == Some(agent) && *certain
        };
        if list.iter().any(mine) {
            Naming::Certain
        } else {
            Naming::Maybe
        }
    }
}

/// One committed apply. `diff` is `Some` only when it carried a proof.
pub(super) struct Apply {
    pub id: String,
    pub org: String,
    pub bundle: Vec<u8>,
    pub previous: Option<Vec<u8>>,
    pub diff: Option<Diff>,
}

/// Each chained apply's place, 0 the newest, per org.
pub(super) struct Order(HashMap<String, usize>);

impl Order {
    /// From each org's active apply back, as far as the chain is unambiguous.
    pub(super) fn of(applies: &[Apply], active: &[(String, String)]) -> Self {
        let mut pos = HashMap::new();
        for (org, head) in active {
            let mut cur = applies.iter().find(|a| &a.id == head && &a.org == org);
            let mut i = 0_usize;
            while let Some(a) = cur {
                if pos.insert(a.id.clone(), i).is_some() {
                    break;
                }
                i += 1;
                cur = a.previous.as_ref().and_then(|h| {
                    let mut it = applies.iter().filter(|b| &b.org == org && &b.bundle == h);
                    match (it.next(), it.next()) {
                        (Some(b), None) => Some(b),
                        _ => None,
                    }
                });
            }
        }
        Self(pos)
    }

    /// Whether the chain proves `a` committed after `b`.
    fn after(&self, a: &str, b: &str) -> bool {
        matches!((self.0.get(a), self.0.get(b)), (Some(x), Some(y)) if x < y)
    }

    fn place(&self, a: &str) -> Option<usize> {
        self.0.get(a).copied()
    }
}

/// One agent's wideners: the certain one, if the history names one, and every other the history
/// cannot rule out. `last` is the agent's `policy_apply_id`.
pub(super) fn wideners<'a>(
    applies: &'a [Apply],
    order: &Order,
    (org, last): (&str, &str),
    (project, agent): (&str, &str),
) -> (Option<&'a str>, Vec<&'a str>) {
    let known = applies.iter().any(|a| a.id == last);
    let cands: Vec<(&'a str, Naming)> = applies
        .iter()
        .filter(|a| a.org == org && !(known && order.after(&a.id, last)))
        .filter_map(|a| {
            let diff = a.diff.as_ref()?;
            let naming = if a.id == last {
                Naming::Certain
            } else {
                diff.names(project, agent)
            };
            Some((a.id.as_str(), naming))
        })
        .collect();
    let primary = primary(&cands, order, last);
    let maybe = cands
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| Some(*id) != primary && primary.is_none_or(|p| !order.after(p, id)))
        .collect();
    (primary, maybe)
}

/// The certain widener: the last changer when it carried a proof; else the newest certain one
/// on the chain; else the only certain one off it; else none (several, none provably newest).
fn primary<'a>(cands: &[(&'a str, Naming)], order: &Order, last: &str) -> Option<&'a str> {
    if let Some((id, _)) = cands.iter().find(|(id, _)| *id == last) {
        return Some(id);
    }
    let certain = || {
        cands
            .iter()
            .filter(|(_, n)| *n == Naming::Certain)
            .map(|(id, _)| *id)
    };
    if let Some(id) = certain()
        .filter_map(|id| Some((order.place(id)?, id)))
        .min()
    {
        return Some(id.1);
    }
    let mut off = certain();
    match (off.next(), off.next()) {
        (Some(id), None) => Some(id),
        _ => None,
    }
}

/// What a proof-bearing apply's stored envelope names: `All` when it reads but does not list its
/// changes; `Corrupt` when it does not read.
pub(super) fn parse(version: i64, envelope: &str) -> Result<Diff, StoreError> {
    if version != ENVELOPE_V1 {
        return Err(StoreError::Corrupt);
    }
    let v: Value = serde_json::from_str(envelope).map_err(|_| StoreError::Corrupt)?;
    let diff = v
        .get("diff")
        .and_then(Value::as_object)
        .ok_or(StoreError::Corrupt)?;
    let Some(changes) = diff.get("changes") else {
        return Ok(Diff::All);
    };
    let mut list = Vec::new();
    for c in changes.as_array().ok_or(StoreError::Corrupt)? {
        let class = c.get("class").and_then(Value::as_str);
        let certain = matches!(class.ok_or(StoreError::Corrupt)?, "widening" | "narrowing");
        match (name(c, "project")?, name(c, "agent")?) {
            (Some(p), agent) => list.push((p, agent, certain)),
            (None, _) => return Ok(Diff::All),
        }
    }
    Ok(Diff::Some(list))
}

/// A change's optional name field: absent or `null` is `None`; anything but a string is corrupt.
fn name(c: &Value, key: &str) -> Result<Option<String>, StoreError> {
    match c.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(StoreError::Corrupt),
    }
}

#[cfg(test)]
#[path = "backfill_rules_tests.rs"]
mod tests;
