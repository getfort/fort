//! The project restriction of `PolicyService`'s four reads (design/05 §2.11, SPA-621). With
//! `project` unset, `policy:read` is checked at global scope and the answer covers every file,
//! as before. With `project = p`, the authz layer checked it on p only, so the answer keeps p's
//! files and changes and withholds the rest.

use fort_core::policy_ir::{PolicyIr, ProjectName, RuleId};
use fort_proto::v1::{BundleDiff, Diagnostic};

use super::apply_rbac::file_project;
use super::state::Services;
use crate::error::ApiError;

/// The project a read is restricted to: `None` for a global read.
pub(crate) async fn read_scope(
    s: &Services,
    project: &str,
) -> Result<Option<ProjectName>, ApiError> {
    if project.is_empty() {
        return Ok(None);
    }
    // The authz layer found it a moment ago; one removed since is gone.
    let p = s
        .deps
        .projects
        .resolve(&s.deps.org, project)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Some(p.name))
}

/// The diagnostics of `scope`'s files, and how many others are withheld. A global read keeps
/// them all; a file outside `projects/<p>/` (`fort.yaml`, another project) is withheld.
pub(crate) fn keep_diagnostics(
    scope: Option<&ProjectName>,
    diags: Vec<Diagnostic>,
) -> (Vec<Diagnostic>, u32) {
    let Some(p) = scope else {
        return (diags, 0);
    };
    let mut hidden: u32 = 0;
    let kept = diags
        .into_iter()
        .filter(|d| {
            let keep = file_project(&d.file).as_ref() == Some(p);
            if !keep {
                hidden = hidden.saturating_add(1);
            }
            keep
        })
        .collect();
    (kept, hidden)
}

/// `BUNDLE_INVALID` with the diagnostics `scope` may see.
pub(crate) fn invalid(scope: Option<&ProjectName>, diags: Vec<Diagnostic>) -> ApiError {
    match keep_diagnostics(scope, diags) {
        (kept, 0) => ApiError::Bundle(kept),
        (kept, hidden) => ApiError::BundleHidden {
            diagnostics: kept,
            hidden,
        },
    }
}

/// `scope`'s changes only. Bundle-level settings are global files, so a project read never
/// says whether they changed.
pub(crate) fn keep_diff(scope: Option<&ProjectName>, mut diff: BundleDiff) -> BundleDiff {
    let Some(p) = scope else {
        return diff;
    };
    for changes in [&mut diff.projects, &mut diff.agents, &mut diff.tool_servers] {
        changes.retain(|c| c.project == p.as_str());
    }
    diff.global_sections_changed = false;
    diff
}

/// `(projects, agents, tool servers)` of `ir` a read of `scope` counts.
pub(crate) fn counts(ir: &PolicyIr, scope: Option<&ProjectName>) -> (usize, usize, usize) {
    ir.projects
        .iter()
        .filter(|(name, _)| scope.is_none_or(|p| p == *name))
        .fold((0, 0, 0), |(p, a, t), (_, project)| {
            (
                p + 1,
                a + project.agents.len(),
                t + project.tool_servers.len(),
            )
        })
}

/// A project read names a rule of that project only.
pub(crate) fn check_rule(scope: Option<&ProjectName>, id: &RuleId) -> Result<(), ApiError> {
    match scope {
        Some(p) if id.as_str().split('/').next() != Some(p.as_str()) => Err(ApiError::invalid(
            "rule_id",
            "must name a rule of the request's project",
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
#[path = "policy_scope_tests.rs"]
mod tests;
