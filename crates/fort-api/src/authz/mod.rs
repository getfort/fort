//! The authz tower layer (design/06 §2.6): applied once to the whole router, so handlers are
//! only reachable through it. Per request: rule lookup (unknown path → UNIMPLEMENTED), framing
//! and size check of the first message (API-009), authentication, `prost-reflect` decoding,
//! scope resolution and the permission check. It fails closed: any error refuses the call.

pub(crate) mod body;
pub mod decode;
mod deferred;
pub mod denials;
mod layer;
pub mod normalize;
pub mod scope;
pub mod types;

use fort_core::identity::AuthzTarget;

pub use deferred::{Authorized, DeferredAuthz};
pub use fort_proto::permissions::METHOD_RULES;
pub(crate) use layer::Entry;
pub use layer::{AuthzLayer, AuthzService, Shared};
pub use scope::{RepoScopeLookup, Resolution, ScopeLookup, ScopeRepos};
pub use types::{
    CallContext, MethodRule, ResolvedScope, RulePermission, RuleScope, Transport, call_context,
};

/// The rule of a gRPC path, if any.
pub fn rule_for(path: &str) -> Option<&'static MethodRule> {
    METHOD_RULES.iter().find(|r| r.path == path)
}

/// `Service.Method` of a path: `/fort.v1.AgentService/GetAgent` → `AgentService.GetAgent`.
pub fn rpc_name(path: &str) -> String {
    path.trim_start_matches("/fort.v1.").replacen('/', ".", 1)
}

/// A target as `MissingPermission.scope` writes it: `global` | `project:<id>`.
pub fn scope_text(t: AuthzTarget) -> String {
    match t {
        AuthzTarget::System | AuthzTarget::AnyProject => "global".to_owned(),
        AuthzTarget::Project(p) => format!("project:{p}"),
    }
}

/// Start-up check (design/06 §2.6): every method of every served service has a rule. `Err`
/// names the first that has none.
pub fn check_routes(services: &[&str]) -> Result<(), String> {
    let pool = decode::pool().map_err(|_| "descriptor pool".to_owned())?;
    for name in services {
        let service = pool
            .get_service_by_name(name)
            .ok_or_else(|| (*name).to_owned())?;
        for m in service.methods() {
            let path = format!("/{name}/{}", m.name());
            if rule_for(&path).is_none() {
                return Err(path);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "console_entry_tests.rs"]
mod console_entry_tests;
#[cfg(test)]
#[path = "layer_tests.rs"]
pub(crate) mod layer_tests;
#[cfg(test)]
pub(crate) mod test_support;
