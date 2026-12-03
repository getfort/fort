//! The RBAC-003 method-rule types (design/06 §2.6, R92). `build.rs` generates
//! [`crate::permissions::METHOD_RULES`] typed by them; `fort-api::authz` re-exports them.

use fort_core::identity::Permission;

use crate::v1::ScopeSource;

/// The authorisation rule of one RPC: its `(fort.v1.permission)` and `(fort.v1.scope)` options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MethodRule {
    /// gRPC path, e.g. `/fort.v1.AgentService/GetAgent`.
    pub path: &'static str,
    /// What the caller must hold.
    pub permission: RulePermission,
    /// Where the permission is checked.
    pub scope: RuleScope,
    /// Fully qualified request message, e.g. `fort.v1.GetAgentRequest`.
    pub request_type: &'static str,
    /// Whether the scope is read from the first message of a client stream.
    pub client_streaming: bool,
}

/// The `(fort.v1.permission)` option (RBAC-003).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RulePermission {
    /// No authentication: `SystemService.Health` and `SystemService.GetAuthConfig` only.
    None,
    /// Any authenticated principal.
    Authenticated,
    /// Reserved for an RPC whose effect needs a completed step-up; no v0 RPC declares it, and the
    /// authz layer denies it until it is defined.
    StepUp,
    /// A permission from the catalogue.
    Perm(Permission),
}

/// The Rust form of the proto `ScopeRule` option.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleScope {
    /// Where the scope comes from.
    pub source: ScopeSource,
    /// Dotted path of the request's string field; empty when the source takes none.
    pub field: &'static str,
}
