//! Post-commit responses → [`CommittedOp`] (design/07 §3.6). Shapes follow the
//! `post_commit-*.json` fixtures; `ConfigureProviderRefresh` and `RotateProviderCredential`
//! answer a `ProviderCredentialRefreshStatus` (M09b's L-F3 capture), which names the provider
//! but not its workspace.

use fort_core::control_plane::CommittedOp;
use fort_core::write_intent::WriteKind;
use serde_json::Value;

use super::{Bad, Obj, to_json};
use crate::interceptor::routes::AUDITED;

/// The committed op for `method`; a method outside the audited 12 is `Unknown`.
pub(crate) fn committed(
    method: &str,
    response: Option<&prost_types::Struct>,
) -> Result<CommittedOp, Bad> {
    if !AUDITED.contains(&method) {
        return Ok(CommittedOp::Unknown {
            method: method.to_owned(),
        });
    }
    let body = to_json(response.ok_or(Bad("committed_response_missing"))?)?;
    let o = Obj(&body);
    match method {
        "CreateSandbox" => sandbox_created(o),
        "DeleteSandbox" => Ok(CommittedOp::SandboxDeleted {
            sandbox_id: o.str("sandboxId")?.to_owned(),
            outcome: o.str("outcome")?.to_owned(),
        }),
        "UpdateConfig" => Ok(CommittedOp::PolicyCommitted {
            version: o.u32("version")?,
            policy_hash: o.str("policyHash")?.to_owned(),
            settings_revision: o.u64("settingsRevision")?,
            annotations: o.str_map("annotations")?,
        }),
        "CreateProvider" => provider(WriteKind::CreateProvider, o),
        "UpdateProvider" => provider(WriteKind::UpdateProvider, o),
        "DeleteProvider" => outcome_only(WriteKind::DeleteProvider, o),
        "DeleteProviderRefresh" => outcome_only(WriteKind::DeleteProviderRefresh, o),
        "ConfigureProviderRefresh" => refresh(WriteKind::ConfigureProviderRefresh, o),
        "RotateProviderCredential" => refresh(WriteKind::RotateProviderCredential, o),
        "ImportProviderProfiles" => {
            profiles(WriteKind::ImportProviderProfiles, o.list("profiles")?)
        }
        "UpdateProviderProfiles" => {
            let ids = match o.obj("profile")? {
                Some(p) if !p.str("id")?.is_empty() => vec![p.str("id")?.to_owned()],
                _ => Vec::new(),
            };
            Ok(CommittedOp::ProfilesCommitted {
                kind: WriteKind::UpdateProviderProfiles,
                ids,
            })
        }
        // `DeleteProviderProfile`: an outcome only, and Fort always denies it.
        _ => {
            o.str("outcome")?;
            Ok(CommittedOp::ProfilesCommitted {
                kind: WriteKind::DeleteProviderProfile,
                ids: Vec::new(),
            })
        }
    }
}

fn sandbox_created(o: Obj<'_>) -> Result<CommittedOp, Bad> {
    let meta = match o.obj("sandbox")? {
        Some(s) => s.obj("metadata")?,
        None => None,
    };
    let Some(m) = meta else {
        return Err(Bad("sandbox_metadata"));
    };
    Ok(CommittedOp::SandboxCreated {
        sandbox_id: m.str("id")?.to_owned(),
        name: m.str("name")?.to_owned(),
        workspace: m.str("workspace")?.to_owned(),
        labels: m.str_map("labels")?,
        annotations: m.str_map("annotations")?,
    })
}

/// `ProviderResponse`: the provider's workspace, name and type, and the mutation id.
fn provider(kind: WriteKind, o: Obj<'_>) -> Result<CommittedOp, Bad> {
    let p = o.obj("provider")?;
    let meta = match p {
        Some(p) => p.obj("metadata")?,
        None => None,
    };
    let field = |m: Option<Obj<'_>>, k: &str| m.map_or(Ok(""), |m| m.str(k)).map(str::to_owned);
    Ok(CommittedOp::ProviderCommitted {
        kind,
        workspace: field(meta, "workspace")?,
        name: field(meta, "name")?,
        provider_type: field(p, "type")?,
        mutation_id: o.str("mutationId")?.to_owned(),
    })
}

/// A deletion answers only its outcome.
fn outcome_only(kind: WriteKind, o: Obj<'_>) -> Result<CommittedOp, Bad> {
    o.str("outcome")?;
    Ok(CommittedOp::ProviderCommitted {
        kind,
        workspace: String::new(),
        name: String::new(),
        provider_type: String::new(),
        mutation_id: String::new(),
    })
}

/// `{status: ProviderCredentialRefreshStatus}`: `status.provider` names the provider.
fn refresh(kind: WriteKind, o: Obj<'_>) -> Result<CommittedOp, Bad> {
    let name = match o.obj("status")? {
        Some(s) => s.str("provider")?.to_owned(),
        None => String::new(),
    };
    Ok(CommittedOp::ProviderCommitted {
        kind,
        workspace: String::new(),
        name,
        provider_type: String::new(),
        mutation_id: String::new(),
    })
}

/// The ids of the profiles a write returned; an item that is not an object is refused.
fn profiles(kind: WriteKind, items: &[Value]) -> Result<CommittedOp, Bad> {
    let ids = items
        .iter()
        .map(|item| match item {
            Value::Object(p) => Ok(Obj(p).str("id")?.to_owned()),
            _ => Err(Bad("profiles")),
        })
        .collect::<Result<_, _>>()?;
    Ok(CommittedOp::ProfilesCommitted { kind, ids })
}
