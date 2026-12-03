//! `CreateSandbox`, `DeleteSandbox` and `StartSandbox` (design/07 §3.4), and the policy's
//! middleware shape (R32: `networkMiddlewares` is a map).

use fort_core::control_plane::{ControlPlaneOp, LifecycleOp, PolicyShape, SandboxCreateView};
use serde_json::Value;

use super::{Bad, Obj, request_id, workspace};

/// `CreateSandboxRequest` → [`SandboxCreateView`].
pub(super) fn create(o: Obj<'_>, middleware_name: &str) -> Result<ControlPlaneOp, Bad> {
    let policy = match o.obj("spec")? {
        Some(spec) => spec.obj("policy")?,
        None => None,
    };
    let exposures = o.list("serviceExposures")?.len();
    Ok(ControlPlaneOp::CreateSandbox(SandboxCreateView {
        request_id: request_id(o)?,
        workspace: workspace(o)?,
        name: o.str("name")?.to_owned(),
        labels: o.str_map("labels")?,
        annotations: o.str_map("annotations")?,
        policy: policy
            .map(|p| policy_shape(p, middleware_name))
            .transpose()?,
        uses_workload_template: !o.str("workloadTemplate")?.is_empty(),
        service_exposures: u32::try_from(exposures).unwrap_or(u32::MAX),
        await_main_process_attachment: o.bool("awaitMainProcessAttachment")?,
    }))
}

/// `DeleteSandboxRequest`.
pub(super) fn delete(o: Obj<'_>) -> Result<ControlPlaneOp, Bad> {
    Ok(ControlPlaneOp::DeleteSandbox {
        request_id: request_id(o)?,
        workspace: workspace(o)?,
        name: o.str("name")?.to_owned(),
    })
}

/// `StartSandboxRequest` (and `StopSandboxRequest`'s same shape, never bound): name, workspace and
/// request id, read as a delete's are.
pub(super) fn lifecycle(op: LifecycleOp, o: Obj<'_>) -> Result<ControlPlaneOp, Bad> {
    Ok(ControlPlaneOp::SandboxLifecycle {
        op,
        request_id: request_id(o)?,
        workspace: workspace(o)?,
        name: o.str("name")?.to_owned(),
    })
}

/// Counts the policy's middleware entries: those naming `middleware_name` are Fort's, and any
/// `onError` other than `""` or `fail_closed` (unknown values included) makes Fort's fail-open.
pub(super) fn policy_shape(policy: Obj<'_>, middleware_name: &str) -> Result<PolicyShape, Bad> {
    let mut shape = PolicyShape {
        fort_middleware_entries: 0,
        other_middleware_entries: 0,
        fort_entry_fail_open: false,
    };
    let Some(entries) = policy.obj("networkMiddlewares")? else {
        return Ok(shape);
    };
    for entry in entries.0.values() {
        let Value::Object(e) = entry else {
            return Err(Bad("network_middlewares"));
        };
        let e = Obj(e);
        if e.str("middleware")? == middleware_name {
            shape.fort_middleware_entries = shape.fort_middleware_entries.saturating_add(1);
            if !matches!(e.str("onError")?, "" | "fail_closed") {
                shape.fort_entry_fail_open = true;
            }
        } else {
            shape.other_middleware_entries = shape.other_middleware_entries.saturating_add(1);
        }
    }
    Ok(shape)
}
