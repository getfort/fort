//! `ApplyBundle`'s per-diff authorisation (RBAC-005, M08h): what a change requires, in the
//! form [`DeferredAuthz`](crate::authz::DeferredAuthz) checks, and which compile diagnostics a
//! caller may see (decision C).
//!
//! The requirements come from `fort_authz::apply_diff::required`, which compares the two IRs
//! in full; it is never fed the capped `DiffReport`.

use std::collections::BTreeMap;

use fort_core::ProjectId;
use fort_core::identity::{AuthzTarget, Caller, Permission, PermissionCheck, Scope};
use fort_core::policy_ir::{PolicyIr, ProjectName, RepoPath};
use fort_proto::v1::Diagnostic;
use fort_warden_policy::source::layout::BundleFile;

use super::apply::{files_of, project_ids};
use super::policy::blocking;
use super::state::Services;
use crate::authz::DeferredAuthz;
use crate::error::ApiError;

/// Resolves a project that already exists to its id; `None` for one this apply adds.
pub(crate) type ProjectIds<'a> = dyn Fn(&ProjectName) -> Option<ProjectId> + 'a;

/// One requirement as `DeferredAuthz` takes it: `(permission, target, object)`.
pub(crate) type Requirement = (Permission, AuthzTarget, String);

/// The `object` of a global requirement.
const BUNDLE_OBJECT: &str = "bundle";

/// The repo paths whose normalised content differs between `active` and `candidate` (each a
/// canonical bundle's `files`), plus the paths on one side only, sorted. A first apply passes
/// an empty `active`, so every candidate path is changed.
pub(crate) fn changed_paths(active: &[BundleFile], candidate: &[BundleFile]) -> Vec<RepoPath> {
    let old: BTreeMap<&RepoPath, &str> = active
        .iter()
        .map(|f| (&f.path, f.content.as_str()))
        .collect();
    let new: BTreeMap<&RepoPath, &str> = candidate
        .iter()
        .map(|f| (&f.path, f.content.as_str()))
        .collect();
    let mut out: Vec<RepoPath> = new
        .iter()
        .filter(|(path, content)| old.get(*path) != Some(*content))
        .map(|(path, _)| (*path).clone())
        .collect();
    out.extend(
        old.keys()
            .filter(|path| !new.contains_key(*path))
            .map(|path| (*path).clone()),
    );
    out.sort();
    out
}

/// Everything changing `from` into `to` requires, sorted by permission then scope. `from` is
/// `apply_changes::empty_ir` on a first apply. The caller checks the list with `require_all`.
pub(crate) fn requirements(
    active_files: &[BundleFile],
    candidate_files: &[BundleFile],
    from: &PolicyIr,
    to: &PolicyIr,
    project_id: &ProjectIds<'_>,
) -> Vec<Requirement> {
    let changed = changed_paths(active_files, candidate_files);
    let names = project_names(from, to, project_id);
    fort_authz::apply_diff::required(&changed, from, to, project_id)
        .into_iter()
        .map(|r| triple(r.permission, r.scope, &names))
        .collect()
}

/// Step 5 of `ApplyBundle` (RBAC-005), shared with `BeginApplyStepUp` so a caller cannot
/// pre-approve what they could not apply: a no-change apply needs `policy:apply` anywhere
/// (`require_any`, and no requirements come back); any other needs every per-diff requirement
/// (`require_all`), which come back for the confirmation snapshot. `old_tar` is the active
/// bundle's source, `None` for a first apply.
#[allow(
    clippy::too_many_arguments,
    reason = "the two bundles' sources, their IRs and the caller's pending authorisation"
)]
pub(crate) async fn authorise(
    s: &Services,
    authz: DeferredAuthz,
    old_tar: Option<Vec<u8>>,
    new_tar: Vec<u8>,
    from: &PolicyIr,
    candidate: &PolicyIr,
    same: bool,
) -> Result<Vec<Requirement>, ApiError> {
    let names = from.projects.keys().chain(candidate.projects.keys());
    let ids = project_ids(s, names).await?;
    let id_of = |n: &ProjectName| ids.get(n).copied();
    if same {
        authz.require_any(&no_change_requirements(candidate, &id_of))?;
        return Ok(Vec::new());
    }
    let (old, new) = blocking(move || (files_of(old_tar), files_of(Some(new_tar)))).await?;
    let reqs = requirements(&old?, &new?, from, candidate, &id_of);
    authz.require_all(&reqs)?;
    Ok(reqs)
}

/// The requirement of the challenger-only reads of an apply step-up: `policy:apply` on the
/// system or on at least one project.
pub(crate) fn any_apply_requirements() -> Vec<Requirement> {
    vec![(
        Permission::PolicyApply,
        AuthzTarget::AnyProject,
        "apply step-up".to_owned(),
    )]
}

/// A no-change apply's requirement, checked with `require_any`: `policy:apply` at global scope
/// or at any project of `ir` (decision C).
pub(crate) fn no_change_requirements(
    ir: &PolicyIr,
    project_id: &ProjectIds<'_>,
) -> Vec<Requirement> {
    let names = project_names(ir, ir, project_id);
    let mut out = vec![triple(Permission::PolicyApply, Scope::Global, &names)];
    out.extend(
        ir.projects
            .keys()
            .filter_map(project_id)
            .map(|id| triple(Permission::PolicyApply, Scope::Project(id), &names)),
    );
    out
}

/// Keeps the diagnostics of files in projects where `caller` holds `policy:apply`, and counts
/// the rest (decision C). A file outside `projects/<p>/`, a bundle-level diagnostic and a
/// project this apply adds all need `policy:apply` at global scope.
pub(crate) fn visible_diagnostics(
    caller: &Caller,
    authz: &dyn PermissionCheck,
    diags: Vec<Diagnostic>,
    project_id: &ProjectIds<'_>,
) -> (Vec<Diagnostic>, u32) {
    let mut hidden: u32 = 0;
    let visible = diags
        .into_iter()
        .filter(|d| {
            let target = file_project(&d.file)
                .and_then(|p| project_id(&p))
                .map_or(AuthzTarget::System, AuthzTarget::Project);
            let keep = authz.check(caller, Permission::PolicyApply, target);
            if !keep {
                hidden = hidden.saturating_add(1);
            }
            keep
        })
        .collect();
    (visible, hidden)
}

/// The project a repo path belongs to: `projects/<name>/…` with a valid name.
pub(crate) fn file_project(path: &str) -> Option<ProjectName> {
    let rest = path.strip_prefix("projects/")?;
    let (name, _) = rest.split_once('/')?;
    ProjectName::new(name).ok()
}

/// Every existing project of both sides, by id, for the `object` text.
fn project_names(
    from: &PolicyIr,
    to: &PolicyIr,
    project_id: &ProjectIds<'_>,
) -> BTreeMap<ProjectId, ProjectName> {
    from.projects
        .keys()
        .chain(to.projects.keys())
        .filter_map(|name| project_id(name).map(|id| (id, name.clone())))
        .collect()
}

fn triple(
    permission: Permission,
    scope: Scope,
    names: &BTreeMap<ProjectId, ProjectName>,
) -> Requirement {
    match scope {
        Scope::Global => (permission, AuthzTarget::System, BUNDLE_OBJECT.to_owned()),
        Scope::Project(id) => {
            let object = names
                .get(&id)
                .map_or_else(|| BUNDLE_OBJECT.to_owned(), |n| format!("project {n}"));
            (permission, AuthzTarget::Project(id), object)
        }
    }
}
