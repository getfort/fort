//! The RPCs Fort binds at OpenShell v0.1.9 and Fort's verdict family for each (design/07
//! §3.4). The lists are plain strings, so they are public without naming an OpenShell type
//! (ARC-001). Names are unique across OpenShell's services; [`service_of`] gives each one's.

use fort_core::control_plane::{ForbiddenMethod, LifecycleOp};
use fort_core::write_intent::WriteKind;

use super::InstanceRole;

pub use crate::render::bindings::{SANDBOX_UPDATES_SERVICE, SERVICE, route_of, service_of};

/// The 29 unary methods Fort binds on the `fort` registration's validate phase (ICP-007): every
/// one the v0.1.9 gateway can intercept (upstream `routes.rs`, both services) but `StopSandbox`,
/// which stays unbound so the stop switch never depends on the interceptor (owner decision `1A`
/// on #442).
pub const INTERCEPTABLE: [&str; 29] = [
    "CreateSandbox",
    "AttachSandboxProvider",
    "DetachSandboxProvider",
    "DeleteSandbox",
    "StartSandbox",
    "SuspendSandbox",
    "ResumeSandbox",
    "CreateSshSession",
    "ExposeService",
    "DeleteService",
    "RevokeSshSession",
    "CreateProvider",
    "ImportProviderProfiles",
    "UpdateProviderProfiles",
    "UpdateProvider",
    "ConfigureProviderRefresh",
    "RotateProviderCredential",
    "DeleteProviderRefresh",
    "DeleteProvider",
    "DeleteProviderProfile",
    "UpdateConfig",
    "SubmitPolicyAnalysis",
    "ApproveDraftChunk",
    "RejectDraftChunk",
    "ApproveAllDraftChunks",
    "EditDraftChunk",
    "UndoDraftChunk",
    "ClearDraftChunks",
    "UpdateSandbox",
];

/// The 12 methods the `fort-audit` registration observes after commit (ICP-003).
pub const AUDITED: [&str; 12] = [
    "CreateSandbox",
    "DeleteSandbox",
    "UpdateConfig",
    "CreateProvider",
    "UpdateProvider",
    "DeleteProvider",
    "ImportProviderProfiles",
    "UpdateProviderProfiles",
    "DeleteProviderProfile",
    "ConfigureProviderRefresh",
    "RotateProviderCredential",
    "DeleteProviderRefresh",
];

/// How a validate-phase method is translated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    CreateSandbox,
    DeleteSandbox,
    UpdateConfig,
    Lifecycle(LifecycleOp),
    Provider(WriteKind),
    PolicyAnalysis,
    Forbidden(ForbiddenMethod),
}

/// The route of `method` of `service`, or `None` for a method Fort does not bind or one named
/// under another service than its own.
pub(crate) fn route(service: &str, method: &str) -> Option<Route> {
    use ForbiddenMethod as F;
    use WriteKind as K;
    if service != service_of(method) {
        return None;
    }
    let r = match method {
        "CreateSandbox" => Route::CreateSandbox,
        "DeleteSandbox" => Route::DeleteSandbox,
        "StartSandbox" => Route::Lifecycle(LifecycleOp::Start),
        "SuspendSandbox" => Route::Forbidden(F::SuspendSandbox),
        "ResumeSandbox" => Route::Forbidden(F::ResumeSandbox),
        "UpdateSandbox" => Route::Forbidden(F::UpdateSandbox),
        "UpdateConfig" => Route::UpdateConfig,
        "SubmitPolicyAnalysis" => Route::PolicyAnalysis,
        "CreateProvider" => Route::Provider(K::CreateProvider),
        "UpdateProvider" => Route::Provider(K::UpdateProvider),
        "DeleteProvider" => Route::Provider(K::DeleteProvider),
        "ImportProviderProfiles" => Route::Provider(K::ImportProviderProfiles),
        "UpdateProviderProfiles" => Route::Provider(K::UpdateProviderProfiles),
        "DeleteProviderProfile" => Route::Provider(K::DeleteProviderProfile),
        "ConfigureProviderRefresh" => Route::Provider(K::ConfigureProviderRefresh),
        "RotateProviderCredential" => Route::Provider(K::RotateProviderCredential),
        "DeleteProviderRefresh" => Route::Provider(K::DeleteProviderRefresh),
        "AttachSandboxProvider" => Route::Forbidden(F::AttachSandboxProvider),
        "DetachSandboxProvider" => Route::Forbidden(F::DetachSandboxProvider),
        "CreateSshSession" => Route::Forbidden(F::CreateSshSession),
        "ExposeService" => Route::Forbidden(F::ExposeService),
        "DeleteService" => Route::Forbidden(F::DeleteService),
        "RevokeSshSession" => Route::Forbidden(F::RevokeSshSession),
        "ApproveDraftChunk" => Route::Forbidden(F::ApproveDraftChunk),
        "RejectDraftChunk" => Route::Forbidden(F::RejectDraftChunk),
        "ApproveAllDraftChunks" => Route::Forbidden(F::ApproveAllDraftChunks),
        "EditDraftChunk" => Route::Forbidden(F::EditDraftChunk),
        "UndoDraftChunk" => Route::Forbidden(F::UndoDraftChunk),
        "ClearDraftChunks" => Route::Forbidden(F::ClearDraftChunks),
        _ => return None,
    };
    Some(r)
}

/// The methods a role binds.
pub(crate) const fn methods(role: InstanceRole) -> &'static [&'static str] {
    match role {
        InstanceRole::Validate => &INTERCEPTABLE,
        InstanceRole::Audit => &AUDITED,
    }
}

/// The stable binding id (design/07 §2.3): `arc-v-<method kebab>` on the validate socket,
/// `arc-pc-<method kebab>` on the audit socket.
pub(crate) fn binding_id(role: InstanceRole, method: &str) -> String {
    let prefix = match role {
        InstanceRole::Validate => "arc-v-",
        InstanceRole::Audit => "arc-pc-",
    };
    method.chars().fold(prefix.to_owned(), |mut id, c| {
        if c.is_ascii_uppercase() && !id.ends_with('-') {
            id.push('-');
        }
        id.push(c.to_ascii_lowercase());
        id
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // contract: ICP-007 (each bound name is a unary method of its own service in the vendored
    // descriptor set, and the audited ones are a subset)
    #[test]
    fn icp_007_names_are_unary_methods() {
        let pool = prost_reflect::DescriptorPool::decode(crate::pb::DESCRIPTOR).unwrap();
        for m in INTERCEPTABLE {
            let service = pool.get_service_by_name(service_of(m)).unwrap();
            let d = service.methods().find(|d| d.name() == m).unwrap();
            assert!(!d.is_client_streaming() && !d.is_server_streaming(), "{m}");
        }
        assert!(AUDITED.iter().all(|m| INTERCEPTABLE.contains(m)));
        assert!(AUDITED.iter().all(|m| service_of(m) == SERVICE));
    }

    #[test]
    fn every_interceptable_method_routes_and_ids_are_kebab() {
        assert!(
            INTERCEPTABLE
                .iter()
                .all(|m| route(service_of(m), m).is_some())
        );
        // StopSandbox is unbound (owner decision `1A`), and a method under the wrong service
        // never routes.
        assert!(route(SERVICE, "StopSandbox").is_none());
        assert!(route(SERVICE, "UpdateSandbox").is_none());
        assert!(route(SANDBOX_UPDATES_SERVICE, "CreateSandbox").is_none());
        assert_eq!(
            route(SERVICE, "StartSandbox"),
            Some(Route::Lifecycle(LifecycleOp::Start))
        );
        assert_eq!(
            binding_id(InstanceRole::Validate, "UpdateSandbox"),
            "arc-v-update-sandbox"
        );
        assert_eq!(
            binding_id(InstanceRole::Validate, "CreateSshSession"),
            "arc-v-create-ssh-session"
        );
        assert_eq!(
            binding_id(InstanceRole::Audit, "UpdateConfig"),
            "arc-pc-update-config"
        );
        let forbidden = INTERCEPTABLE
            .iter()
            .filter(|m| matches!(route(service_of(m), m), Some(Route::Forbidden(_))))
            .count();
        assert_eq!(forbidden, ForbiddenMethod::ALL.len());
    }
}
