//! The scope `fort apply` and `fort policy validate --server` read the policy at (SPA-621,
//! design/05 §2.11). A caller with `policy:read` at global scope reads with no project, as
//! before. A caller bound on projects only reads at each of them: the server then answers with
//! those projects' files only, and `ApplyBundle`'s per-diff check still refuses a change that
//! touches anything else (RBAC-005).

use std::collections::BTreeSet;

use fort_proto::v1::{
    Diagnostic, DiagnosticSeverity, EffectivePermission, ValidateBundleRequest,
    ValidateBundleResponse, WhoAmIRequest,
};

use super::tar_source;
use crate::client::Conn;
use crate::cmd::bundle::{connect, policy_client};
use crate::cmd::identity::client;
use crate::cmd::login::settings;
use crate::{CliError, Ctx, GlobalArgs};

/// The `project` values to read with: `[""]` (a global read) when the caller holds
/// `policy:read` at global scope, holds it nowhere, or `WhoAmI` does not answer; else the id of
/// each project where it holds it. The server decides either way.
pub(crate) async fn read_scopes(conn: &mut Conn) -> Vec<String> {
    let who = conn
        .unary(WhoAmIRequest {}, |ch, req| async move {
            client(ch).who_am_i(req).await
        })
        .await;
    who.map_or_else(
        |_| vec![String::new()],
        |w| scopes_of(&w.effective_permissions),
    )
}

/// [`read_scopes`] from the caller's effective permissions.
pub(crate) fn scopes_of(perms: &[EffectivePermission]) -> Vec<String> {
    let mut projects = BTreeSet::new();
    for p in perms.iter().filter(|p| p.permission == "policy:read") {
        if p.scope == "global" {
            return vec![String::new()];
        }
        if let Some(id) = p.scope.strip_prefix("project:") {
            projects.insert(id.to_owned());
        }
    }
    if projects.is_empty() {
        vec![String::new()]
    } else {
        projects.into_iter().collect()
    }
}

/// `validate --server`: the server-only checks' diagnostics (`ValidateBundle`), read at each
/// scope [`read_scopes`] names.
pub(super) async fn server_check(
    tar: Vec<u8>,
    g: &GlobalArgs,
    ctx: &Ctx,
) -> Result<Vec<Diagnostic>, CliError> {
    let mut conn = connect(&settings(g, ctx)?, ctx).await?;
    let mut answers = Vec::new();
    for project in read_scopes(&mut conn).await {
        let msg = ValidateBundleRequest {
            bundle: Some(tar_source(tar.clone())),
            project,
        };
        answers.push(
            conn.unary(msg, |ch, req| async move {
                policy_client(ch).validate_bundle(req).await
            })
            .await?,
        );
    }
    Ok(merge(answers)
        .into_iter()
        .filter(|d| !d.code.is_empty())
        .collect())
}

/// One answer from the per-project `ValidateBundle` answers: every diagnostic any of them
/// shows, once, plus one that counts the rest. It is an error when the server found an error
/// and none it showed is one, so a withheld error never passes as valid.
pub(crate) fn merge(answers: Vec<ValidateBundleResponse>) -> Vec<Diagnostic> {
    let ok = answers.iter().all(|a| a.ok);
    let total = answers.first().map_or(0, |a| {
        a.diagnostics
            .len()
            .saturating_add(usize::try_from(a.hidden_diagnostics).unwrap_or(usize::MAX))
    });
    let mut shown: Vec<Diagnostic> = Vec::new();
    for d in answers.into_iter().flat_map(|a| a.diagnostics) {
        if !shown.contains(&d) {
            shown.push(d);
        }
    }
    let hidden = total.saturating_sub(shown.len());
    if hidden > 0 {
        let warning = i32::from(DiagnosticSeverity::Warning);
        let shown_error = shown.iter().any(|d| d.severity != warning);
        let severity = if ok || shown_error {
            DiagnosticSeverity::Warning
        } else {
            DiagnosticSeverity::Error
        };
        shown.push(Diagnostic {
            severity: severity.into(),
            code: "hidden".to_owned(),
            message: format!(
                "{hidden} more server diagnostics are in files outside the projects you can \
                 read; a global policy:read binding shows them"
            ),
            ..Diagnostic::default()
        });
    }
    shown
}

#[cfg(test)]
#[path = "read_scope_tests.rs"]
mod tests;
