//! The gateway's `ProtoJSON` → the guard's neutral views (design/07 §3.4–§3.6). Shapes follow
//! `spike/fixtures/interceptor/` and the vendored `openshell.proto`. Secret fields
//! (`credentials`, `material`) are never read; the gateway omits them anyway.

mod analysis;
mod committed;
mod config;
mod principal;
mod provider;
mod sandbox;

#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod tests;

use fort_core::control_plane::ControlPlaneOp;
use fort_core::runtime::OpId;

pub(crate) use committed::committed;
pub(crate) use principal::{kind as principal_kind, principal};

use super::json::{Bad, Obj, to_json};
use super::routes::Route;

/// The validate-phase op for `method` (already routed). A forbidden method is decided without
/// reading the body; an absent body and any decode error are `Malformed`, keeping the RPC.
pub(crate) fn op(
    route: Route,
    method: &str,
    proposed: Option<&prost_types::Struct>,
    middleware_name: &str,
) -> ControlPlaneOp {
    if let Route::Forbidden(method) = route {
        return ControlPlaneOp::Forbidden { method };
    }
    let read = || -> Result<ControlPlaneOp, Bad> {
        let body = to_json(proposed.ok_or(Bad("proposed_operation_missing"))?)?;
        let o = Obj(&body);
        match route {
            Route::CreateSandbox => sandbox::create(o, middleware_name),
            Route::DeleteSandbox => sandbox::delete(o),
            Route::Lifecycle(op) => sandbox::lifecycle(op, o),
            Route::UpdateConfig => config::update(o, middleware_name),
            Route::Provider(kind) => provider::write(kind, o),
            Route::PolicyAnalysis => analysis::submit(o),
            Route::Forbidden(method) => Ok(ControlPlaneOp::Forbidden { method }),
        }
    };
    read().unwrap_or_else(|Bad(detail)| ControlPlaneOp::Malformed {
        method: method.to_owned(),
        detail,
    })
}

/// `requestId`: absent or `""` is `None` (the guard answers `request_id_required`); anything
/// else must be a version-4 UUID.
fn request_id(o: Obj<'_>) -> Result<Option<OpId>, Bad> {
    match o.str("requestId")? {
        "" => Ok(None),
        s => s.parse().map(Some).map_err(|_| Bad("request_id")),
    }
}

/// `workspaceScope.workspace`, `""` when absent; `allWorkspaces` is never a write's scope.
fn workspace(o: Obj<'_>) -> Result<String, Bad> {
    let Some(scope) = o.obj("workspaceScope")? else {
        return Ok(String::new());
    };
    if scope.has("allWorkspaces")? {
        return Err(Bad("workspace_scope"));
    }
    Ok(scope.str("workspace")?.to_owned())
}

/// The request id of an op, for the `fort.op_id` annotation.
pub(crate) const fn op_id(op: &ControlPlaneOp) -> Option<OpId> {
    match op {
        ControlPlaneOp::CreateSandbox(v) => v.request_id,
        ControlPlaneOp::UpdateConfig(v) => v.request_id,
        ControlPlaneOp::DeleteSandbox { request_id, .. }
        | ControlPlaneOp::SandboxLifecycle { request_id, .. }
        | ControlPlaneOp::ProviderWrite { request_id, .. } => *request_id,
        ControlPlaneOp::PolicyAnalysis { .. }
        | ControlPlaneOp::Forbidden { .. }
        | ControlPlaneOp::Malformed { .. } => None,
    }
}
