//! Provider and provider-profile writes (design/07 §3.4 rows 9–17): the intent target of each.
//! `credentials` and `material` are never read.

use fort_core::control_plane::ControlPlaneOp;
use fort_core::write_intent::WriteKind;
use serde_json::Value;

use super::{Bad, Obj, request_id, workspace};

/// `<kind>Request` → `ProviderWrite`.
pub(super) fn write(kind: WriteKind, o: Obj<'_>) -> Result<ControlPlaneOp, Bad> {
    Ok(ControlPlaneOp::ProviderWrite {
        kind,
        request_id: request_id(o)?,
        workspace: workspace(o)?,
        target: target(kind, o)?,
    })
}

fn target(kind: WriteKind, o: Obj<'_>) -> Result<String, Bad> {
    let text = match kind {
        WriteKind::CreateProvider | WriteKind::UpdateProvider => {
            let meta = match o.obj("provider")? {
                Some(p) => p.obj("metadata")?,
                None => None,
            };
            meta.map_or(Ok(""), |m| m.str("name"))?
        }
        WriteKind::DeleteProvider => o.str("name")?,
        WriteKind::ConfigureProviderRefresh
        | WriteKind::RotateProviderCredential
        | WriteKind::DeleteProviderRefresh => o.str("provider")?,
        WriteKind::ImportProviderProfiles => return imported_ids(o),
        WriteKind::UpdateProviderProfiles | WriteKind::DeleteProviderProfile => o.str("id")?,
        // Not provider writes: the guard refuses them as malformed (they would skip checks).
        WriteKind::CreateSandbox
        | WriteKind::DeleteSandbox
        | WriteKind::UpdatePolicy
        | WriteKind::StartSandbox => {
            return Err(Bad("provider_kind"));
        }
    };
    Ok(text.to_owned())
}

/// The sorted `profiles[].profile.id`, joined by `,`; an item without an id is refused.
fn imported_ids(o: Obj<'_>) -> Result<String, Bad> {
    let mut ids = o
        .list("profiles")?
        .iter()
        .map(|item| {
            let Value::Object(item) = item else {
                return Err(Bad("profile_id"));
            };
            let id = match Obj(item).obj("profile")? {
                Some(p) => p.str("id")?,
                None => "",
            };
            if id.is_empty() {
                Err(Bad("profile_id"))
            } else {
                Ok(id.to_owned())
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    ids.sort();
    Ok(ids.join(","))
}
