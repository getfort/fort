//! `UpdateConfig` (design/07 §3.4 row 18). `global` is a scope flag, read first: a global
//! write is `Global` whatever else it sets (I12, I14). Otherwise exactly one part may be set;
//! two or more are refused as malformed.

use fort_core::control_plane::{ConfigWriteShape, ConfigWriteView, ControlPlaneOp};

use super::sandbox::policy_shape;
use super::{Bad, Obj, request_id, workspace};

/// `UpdateConfigRequest` → [`ConfigWriteView`].
pub(super) fn update(o: Obj<'_>, middleware_name: &str) -> Result<ControlPlaneOp, Bad> {
    Ok(ControlPlaneOp::UpdateConfig(ConfigWriteView {
        request_id: request_id(o)?,
        workspace: workspace(o)?,
        sandbox: o.str("sandbox")?.to_owned(),
        annotations: o.str_map("annotations")?,
        shape: shape(o, middleware_name)?,
    }))
}

fn shape(o: Obj<'_>, middleware_name: &str) -> Result<ConfigWriteShape, Bad> {
    if o.bool("global")? {
        return Ok(ConfigWriteShape::Global);
    }
    let mut parts = Vec::new();
    if let Some(policy) = o.obj("policy")? {
        parts.push(ConfigWriteShape::SandboxPolicy(policy_shape(
            policy,
            middleware_name,
        )?));
    }
    if o.bool("deleteSetting")? {
        parts.push(ConfigWriteShape::DeleteSetting);
    }
    if o.has("settingKey")? || o.has("settingValue")? {
        let key = o.str("settingKey")?.to_owned();
        let value = match o.obj("settingValue")? {
            Some(v) => v.str("stringValue")?,
            None => "",
        };
        let auto_approval =
            key == "proposal_approval_mode" && value.trim().eq_ignore_ascii_case("auto");
        parts.push(ConfigWriteShape::Setting { key, auto_approval });
    }
    if !o.list("mergeOperations")?.is_empty() {
        parts.push(ConfigWriteShape::MergeOperations);
    }
    match parts.len() {
        0 => Ok(ConfigWriteShape::Empty),
        1 => parts.pop().ok_or(Bad("update_config_shape")),
        _ => Err(Bad("update_config_shape")),
    }
}
