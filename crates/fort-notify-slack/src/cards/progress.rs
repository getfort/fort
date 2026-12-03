//! What a two-person approval card shows once someone approved (design/03 §3.15, APR-025): who
//! approved, how many of the needed approvals are in, and who no longer counts. Only approves
//! that count are named as approvers; an approve that was voided is named only as one that no
//! longer counts, never in the tally.

use fort_core::approval::{ApprovalDecisionRecord, Decision, GrantScope, VoidReason};
use fort_core::time::TimestampMs;

use super::hhmm_utc;

/// The recorded approvals of one pending approval, in the words a card shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Progress {
    /// The shown names of the approvers that count, in recording order.
    pub(crate) approvers: Vec<String>,
    /// The scope the first approve fixed (check 11); it stays fixed when that approve is void.
    pub(crate) scope: Option<GrantScope>,
    /// When the last counting approve was recorded.
    pub(crate) at: Option<TimestampMs>,
    /// Approves that count.
    pub(crate) have: u32,
    /// Approves needed.
    pub(crate) need: u32,
    /// Shown names of approvers that no longer count, and why.
    pub(crate) voided: Vec<(String, VoidReason)>,
}

impl Progress {
    /// Reads `decisions` (in recording order); `name` shows one decider.
    pub(crate) fn of(
        need: u8,
        decisions: &[ApprovalDecisionRecord],
        mut name: impl FnMut(&ApprovalDecisionRecord) -> String,
    ) -> Self {
        let mut p = Self {
            need: u32::from(need),
            ..Self::default()
        };
        let approves = decisions.iter().filter(|d| d.decision == Decision::Approve);
        for d in approves {
            p.scope.get_or_insert(d.scope);
            if let Some((_, why)) = d.voided {
                p.voided.push((name(d), why));
            } else {
                p.approvers.push(name(d));
                p.at = Some(d.at);
                p.have += 1;
            }
        }
        p
    }

    /// `Approved once by Alice, Bob at 14:21 UTC · 2 of 3 · needs 1 more approver`; none until
    /// an approve counts.
    pub(crate) fn line(&self) -> Option<String> {
        let at = self.at?;
        let scope = match self.scope {
            Some(GrantScope::Run) => "for this run",
            _ => "once",
        };
        let left = self.need.saturating_sub(self.have);
        let more = match left {
            0 => String::new(),
            1 => " · needs 1 more approver".to_owned(),
            n => format!(" · needs {n} more approvers"),
        };
        Some(format!(
            "Approved {scope} by {} at {} · {} of {}{more}",
            self.approvers.join(", "),
            hhmm_utc(at),
            self.have,
            self.need,
        ))
    }

    /// `Approvals recorded before it ended: Alice · 1 of 2`, for a card that was denied, expired
    /// or refused after an approve; none until an approve counts.
    pub(crate) fn recorded_line(&self) -> Option<String> {
        let _ = self.at?;
        Some(format!(
            "Approvals recorded before it ended: {} · {} of {}",
            self.approvers.join(", "),
            self.have,
            self.need
        ))
    }

    /// One line per approver that no longer counts.
    pub(crate) fn voided_lines(&self) -> Vec<String> {
        self.voided
            .iter()
            .map(|(who, why)| format!("{who} no longer counts: {}", void_text(*why)))
            .collect()
    }
}

/// Why an approve stopped counting, in words.
fn void_text(why: VoidReason) -> &'static str {
    match why {
        VoidReason::CredentialChanged => "their local credentials changed",
        VoidReason::Disabled => "their account was disabled",
        VoidReason::ServiceAccount => "they are not a person",
        VoidReason::NoPermission => "they can no longer approve here",
        VoidReason::AppliedBundle => "they changed this agent's policy",
        VoidReason::PolicyChanged => "the agent's policy changed",
    }
}

/// The approvers of a final card: `Alice`, `Alice and Bob`, `Alice, Bob and Carol`.
pub(crate) fn names_text(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

#[cfg(test)]
#[path = "progress_tests.rs"]
mod tests;
