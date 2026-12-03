//! The removal guard of `ApplyBundle` (API-012): an apply that removes a project commits only
//! with `allow_removals`. [`confirm`] runs in `commit_rows`, the one place every commit builds its
//! rows (a new apply, a staged row finished by a replay, start-up recovery), so no path commits
//! a removal the request or the stored envelope did not confirm.

use fort_core::policy_ir::ProjectName;
use fort_proto::v1::FieldViolation;

use super::apply_changes::{ApplyChanges, Delta};
use crate::error::ApiError;

/// `ErrorDetail.reason` of the refusal.
pub(crate) const REASON: &str = "project_removal_not_confirmed";

/// One project an apply would remove, and how many agents go with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Removal {
    project: ProjectName,
    agents: usize,
}

/// A refused removal: every project the apply would remove (`FAILED_PRECONDITION`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalRefused(Vec<Removal>);

impl RemovalRefused {
    /// The client's message: the names (`ProjectName`s, a safe charset) and the way to confirm.
    pub(crate) fn message(&self) -> String {
        let names: Vec<&str> = self.0.iter().map(|r| r.project.as_str()).collect();
        format!(
            "this apply removes {}; confirm it with allow_removals",
            names.join(", ")
        )
    }

    /// One violation per project: `projects/<name>`, `removes N agents`.
    pub(crate) fn violations(&self) -> Vec<FieldViolation> {
        self.0
            .iter()
            .map(|r| FieldViolation {
                field: format!("projects/{}", r.project),
                description: match r.agents {
                    1 => "removes 1 agent".to_owned(),
                    n => format!("removes {n} agents"),
                },
            })
            .collect()
    }
}

/// Every project `changes` removes, with its agent count, from the complete comparison that
/// writes `bundle_applied` and the desired rows (never the capped display diff). Sorted by name.
fn removals(changes: &ApplyChanges) -> Vec<Removal> {
    changes
        .projects_with(Delta::Removed)
        .map(|project| Removal {
            project: project.clone(),
            agents: changes
                .agents
                .iter()
                .filter(|a| a.delta == Delta::Removed && a.key.project == *project)
                .count(),
        })
        .collect()
}

/// `Ok` when `changes` removes no project or `allow_removals` confirms it.
pub(crate) fn confirm(changes: &ApplyChanges, allow_removals: bool) -> Result<(), ApiError> {
    let removed = removals(changes);
    if allow_removals || removed.is_empty() {
        Ok(())
    } else {
        Err(ApiError::Removal(RemovalRefused(removed)))
    }
}
