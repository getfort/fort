//! The RPCs each interceptor registration binds (design/07 §2.3, §3.4; R39, ICP-007). One list
//! for `gateway.toml` and for the interceptor's `Describe` manifest, so the two cannot differ.

/// The service of every bound RPC but `UpdateSandbox`.
pub const SERVICE: &str = "openshell.v1.OpenShell";

/// The optional `SandboxUpdates` service of OpenShell v0.1.9, which holds only `UpdateSandbox`.
pub const SANDBOX_UPDATES_SERVICE: &str = "openshell.v1.SandboxUpdates";

/// The service a bound RPC belongs to. RPC names are unique across OpenShell's services.
#[must_use]
pub fn service_of(rpc: &str) -> &'static str {
    if rpc == "UpdateSandbox" {
        SANDBOX_UPDATES_SERVICE
    } else {
        SERVICE
    }
}

/// `<service>/<method>`, the form `gateway.toml` and `Describe` select an RPC by.
#[must_use]
pub fn route_of(rpc: &str) -> String {
    format!("{}/{rpc}", service_of(rpc))
}

/// `fort`: `validate`, `fail_closed`, on every interceptable RPC of OpenShell v0.1.9
/// (`crates/openshell-gateway-interceptors/src/routes.rs` at `ce58cf8`, both services) but
/// `StopSandbox`, in design/07 §3.4's order. Stop stays unbound so the stop switch never depends
/// on the interceptor or the gateway's extension credential (owner decision `1A` on #442,
/// ICP-007's exception).
pub const VALIDATE_RPCS: [&str; 29] = [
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

/// `fort-audit`: `post_commit`, `fail_open` (OpenShell's rule), on the 12 audited RPCs.
pub const AUDIT_RPCS: [&str; 12] = [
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
