//! A set-logic engine for the human model, shaped like design/05 §2.13's Cedar model: a binding
//! covers a principal (or a group of its token) at its scope, a project binding never reaches
//! the system, a binding to a project missing from the set matches nothing, and break-glass is
//! allowed by its built-in rule. `fort-api` can't depend on `fort-warden-cedar`, `fort-authz`'s
//! own test engine is private to it, and `ReferenceEngine` has no authorisation.

use std::sync::Arc;

use fort_authz::targets::applies;
use fort_core::EngineId;
use fort_core::identity::Scope;
use fort_core::policy_ir::PolicyIr;
use fort_warden_policy::authz_ir::{AuthzPrincipal, AuthzResource, BindingIr, Subject};
use fort_warden_policy::{
    AuthzIr, AuthzRequest, AuthzVerdict, EngineArtifacts, EngineFailure, LoadedAuthz, LoadedPolicy,
    ModelCallContext, PolicyEngine, PolicyError, ToolCallContext, Verdict,
};

/// See the module doc.
pub(super) struct SetEngine;

fn covers(ir: &AuthzIr, b: &BindingIr, r: &AuthzRequest) -> bool {
    let subject = match (&b.subject, &r.principal) {
        (Subject::User(a), AuthzPrincipal::User { id, .. })
        | (Subject::ServiceAccount(a), AuthzPrincipal::ServiceAccount { id }) => a == id,
        (Subject::Group(g), AuthzPrincipal::User { groups, .. }) => groups.contains(g),
        _ => false,
    };
    let scope = match (&b.scope, &r.resource) {
        (Scope::Global, AuthzResource::System) => true,
        (Scope::Global, AuthzResource::Project(p)) => ir.projects.contains(p),
        (Scope::Project(s), AuthzResource::Project(p)) => {
            s == p && ir.projects.contains(p) && r.permission.resource_kinds().project
        }
        (Scope::Project(_), AuthzResource::System) => false,
    };
    let granted = ir
        .roles
        .get(&b.role)
        .is_some_and(|p| p.contains(&r.permission));
    subject && scope && granted
}

impl PolicyEngine for SetEngine {
    fn id(&self) -> EngineId {
        EngineId::new("set@test").unwrap()
    }

    fn load(&self, _ir: &PolicyIr) -> Result<LoadedPolicy, PolicyError> {
        Err(PolicyError::NotImplemented)
    }

    fn decide_tool_call(&self, p: &LoadedPolicy, _c: &ToolCallContext<'_>) -> Verdict {
        Verdict::error(p, EngineFailure::Unsupported)
    }

    fn decide_model_call(&self, p: &LoadedPolicy, _c: &ModelCallContext) -> Verdict {
        Verdict::error(p, EngineFailure::Unsupported)
    }

    fn load_authz(&self, ir: &AuthzIr) -> Result<LoadedAuthz, PolicyError> {
        Ok(LoadedAuthz::new(
            self.id(),
            ir.revision,
            Arc::new(ir.clone()),
        ))
    }

    fn authorize(&self, p: &LoadedAuthz, r: &AuthzRequest) -> AuthzVerdict {
        let Some(ir) = p.inner().downcast_ref::<AuthzIr>() else {
            return AuthzVerdict::error(self.id(), EngineFailure::Internal);
        };
        if !applies(r.permission, &r.resource) {
            return AuthzVerdict::error(self.id(), EngineFailure::Request);
        }
        let determining: Vec<String> = if r.principal == AuthzPrincipal::BreakGlass {
            vec!["builtin:break-glass".to_owned()]
        } else {
            ir.bindings
                .iter()
                .filter(|b| covers(ir, b, r))
                .map(|b| format!("binding:{}", b.id))
                .collect()
        };
        AuthzVerdict {
            allowed: !determining.is_empty(),
            determining,
            engine: self.id(),
            error: None,
        }
    }

    fn export(&self, _p: &LoadedPolicy) -> EngineArtifacts {
        EngineArtifacts::default()
    }
}
