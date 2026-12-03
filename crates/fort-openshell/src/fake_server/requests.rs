//! What [`super::service`]'s generic write needs to know about each write request: its RPC and
//! message names, whether the gateway intercepts it (`routes.rs`, openshell-extension-points §6),
//! its `request_id`, and what is recorded (workspace, target, labels, annotations; RTM-001).

use std::collections::{BTreeMap, HashMap};

use tonic::Status;

use super::RecordedRequest;
use super::service::scope;
use crate::pb::openshell::v1;

type Map = HashMap<String, String>;
/// Workspace, target name, labels, annotations.
pub(crate) type Parts<'a> = (String, &'a str, Option<&'a Map>, Option<&'a Map>);

/// One write request.
pub(crate) trait WriteReq: prost::Message + Clone + Default + Send + Sync + 'static {
    const RPC: &'static str;
    const REQUEST: &'static str;
    const RESPONSE: &'static str;
    const INTERCEPTABLE: bool;
    fn request_id(&self) -> &str;
    fn clear_id(&mut self);
    fn parts(&self) -> Result<Parts<'_>, Status>;

    /// The workspace and what is recorded (`replayed` filled in later).
    fn record(&self) -> Result<(String, RecordedRequest), Status> {
        let (ws, name, labels, annotations) = self.parts()?;
        let sorted = |m: Option<&Map>| -> BTreeMap<String, String> {
            m.into_iter()
                .flatten()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };
        let record = RecordedRequest {
            rpc: Self::RPC.to_owned(),
            workspace: Some(ws.clone()),
            name: name.to_owned(),
            request_id: self.request_id().to_owned(),
            labels: sorted(labels),
            annotations: sorted(annotations),
            replayed: false,
        };
        Ok((ws, record))
    }
}

macro_rules! write_req {
    ($t:ident, $rpc:literal, $resp:literal, $intercepted:literal, |$r:ident| $parts:expr) => {
        impl WriteReq for v1::$t {
            const RPC: &'static str = $rpc;
            const REQUEST: &'static str = stringify!($t);
            const RESPONSE: &'static str = $resp;
            const INTERCEPTABLE: bool = $intercepted;
            fn request_id(&self) -> &str {
                &self.request_id
            }
            fn clear_id(&mut self) {
                self.request_id.clear();
            }
            fn parts(&self) -> Result<Parts<'_>, Status> {
                let $r = self;
                $parts
            }
        }
    };
}

fn ws(
    r: Option<&crate::pb::openshell::datamodel::v1::WorkspaceSelector>,
) -> Result<String, Status> {
    scope(r)
}

fn provider_name(
    p: Option<&crate::pb::openshell::datamodel::v1::Provider>,
) -> (&str, Option<&Map>) {
    let meta = p.and_then(|p| p.metadata.as_ref());
    (
        meta.map_or("", |m| m.name.as_str()),
        meta.map(|m| &m.labels),
    )
}

write_req!(
    CreateWorkspaceRequest,
    "CreateWorkspace",
    "CreateWorkspaceResponse",
    false,
    |r| Ok((r.name.clone(), &r.name, Some(&r.labels), None))
);
write_req!(
    DeleteWorkspaceRequest,
    "DeleteWorkspace",
    "DeleteWorkspaceResponse",
    false,
    |r| Ok((r.name.clone(), &r.name, None, None))
);
write_req!(
    CreateSandboxRequest,
    "CreateSandbox",
    "SandboxResponse",
    true,
    |r| Ok((
        ws(r.workspace_scope.as_ref())?,
        &r.name,
        Some(&r.labels),
        Some(&r.annotations)
    ))
);
write_req!(
    StopSandboxRequest,
    "StopSandbox",
    "SandboxResponse",
    false,
    |r| Ok((ws(r.workspace_scope.as_ref())?, &r.name, None, None))
);
write_req!(
    StartSandboxRequest,
    "StartSandbox",
    "SandboxResponse",
    true, // interceptable from OpenShell v0.1.8; Fort binds it (StopSandbox it does not)
    |r| Ok((ws(r.workspace_scope.as_ref())?, &r.name, None, None))
);
write_req!(
    DeleteSandboxRequest,
    "DeleteSandbox",
    "DeleteSandboxResponse",
    true,
    |r| Ok((ws(r.workspace_scope.as_ref())?, &r.name, None, None))
);
write_req!(
    UpdateConfigRequest,
    "UpdateConfig",
    "UpdateConfigResponse",
    true,
    // A global update omits the workspace scope (`openshell.proto`: "Omit for global updates").
    |r| Ok((
        if r.global {
            String::new()
        } else {
            ws(r.workspace_scope.as_ref())?
        },
        &r.sandbox,
        None,
        Some(&r.annotations)
    ))
);
write_req!(
    CreateProviderRequest,
    "CreateProvider",
    "ProviderResponse",
    true,
    |r| {
        let (name, labels) = provider_name(r.provider.as_ref());
        Ok((ws(r.workspace_scope.as_ref())?, name, labels, None))
    }
);
write_req!(
    UpdateProviderRequest,
    "UpdateProvider",
    "ProviderResponse",
    true,
    |r| Ok((
        ws(r.workspace_scope.as_ref())?,
        provider_name(r.provider.as_ref()).0,
        None,
        None
    ))
);
write_req!(
    DeleteProviderRequest,
    "DeleteProvider",
    "DeleteProviderResponse",
    true,
    |r| Ok((ws(r.workspace_scope.as_ref())?, &r.name, None, None))
);
write_req!(
    ConfigureProviderRefreshRequest,
    "ConfigureProviderRefresh",
    "ConfigureProviderRefreshResponse",
    true,
    |r| Ok((ws(r.workspace_scope.as_ref())?, &r.provider, None, None))
);
write_req!(
    RotateProviderCredentialRequest,
    "RotateProviderCredential",
    "RotateProviderCredentialResponse",
    true,
    |r| Ok((ws(r.workspace_scope.as_ref())?, &r.provider, None, None))
);
