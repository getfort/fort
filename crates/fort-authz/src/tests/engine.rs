//! A test engine for the human model: set logic shaped like the Cedar model of design/05
//! §2.13, so `fort-authz` is tested without depending on the Cedar crate (the R-02 differential
//! in `fort-warden-cedar` ties the two together). Like Cedar it gives an error verdict for a
//! permission asked on a resource kind it does not apply to, and a binding to a project missing
//! from the set matches nothing. Switches inject a load failure and an authorize error, everywhere or on one resource.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use fort_core::EngineId;
use fort_core::identity::Scope;
use fort_core::policy_ir::PolicyIr;
use fort_warden_policy::authz_ir::{AuthzPrincipal, AuthzResource, BindingIr, Subject};
use fort_warden_policy::{
    AuthzIr, AuthzRequest, AuthzVerdict, EngineArtifacts, EngineFailure, LoadedAuthz, LoadedPolicy,
    ModelCallContext, PolicyEngine, PolicyError, ToolCallContext, Verdict,
};

use crate::targets::applies;

#[derive(Default)]
pub(crate) struct SetEngine {
    pub(crate) load_fails: AtomicBool,
    pub(crate) authorize_fails: AtomicBool,
    /// Fail only the evaluations on this resource.
    pub(crate) fault_on: Mutex<Option<AuthzResource>>,
    /// Runs once, when this resource is first evaluated (after the set was handed in).
    pub(crate) on_authorize: Mutex<Option<(AuthzResource, Hook)>>,
}

pub(crate) type Hook = Box<dyn FnOnce() + Send>;

impl SetEngine {
    pub(crate) fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }
}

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
    subject
        && scope
        && ir
            .roles
            .get(&b.role)
            .is_some_and(|p| p.contains(&r.permission))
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
        if self.load_fails.load(Ordering::SeqCst) {
            return Err(PolicyError::Validation("injected load failure".to_owned()));
        }
        if let Some(b) = ir.bindings.iter().find(|b| !ir.roles.contains_key(&b.role)) {
            return Err(PolicyError::Internal(format!("unknown role {}", b.role)));
        }
        Ok(LoadedAuthz::new(
            self.id(),
            ir.revision,
            Arc::new(ir.clone()),
        ))
    }

    fn authorize(&self, p: &LoadedAuthz, r: &AuthzRequest) -> AuthzVerdict {
        let mut hook = self.on_authorize.lock().unwrap();
        if hook.as_ref().is_some_and(|(at, _)| *at == r.resource)
            && let Some((_, run)) = hook.take()
        {
            drop(hook);
            run();
        }
        let targeted = *self.fault_on.lock().unwrap() == Some(r.resource);
        if targeted || self.authorize_fails.load(Ordering::SeqCst) {
            return AuthzVerdict::error(self.id(), EngineFailure::Eval);
        }
        let Some(ir) = p.inner().downcast_ref::<AuthzIr>() else {
            return AuthzVerdict::error(self.id(), EngineFailure::Internal);
        };
        if !applies(r.permission, &r.resource) {
            return AuthzVerdict::error(self.id(), EngineFailure::Request);
        }
        let mut determining: Vec<String> = if r.principal == AuthzPrincipal::BreakGlass {
            vec!["builtin:break-glass".to_owned()]
        } else {
            ir.bindings
                .iter()
                .filter(|b| covers(ir, b, r))
                .map(|b| format!("binding:{}", b.id))
                .collect()
        };
        determining.sort();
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
