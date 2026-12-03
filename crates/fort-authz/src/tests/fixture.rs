//! The design/05 §7.4 fixture (`fort_testkit::rbac_matrix`) as an `AuthzIr`, and an
//! [`Authorizer`] over the set-logic engine with it loaded.

use std::collections::BTreeMap;
use std::sync::Arc;

use fort_core::identity::{Caller, PrincipalKind, RoleName};
use fort_store::types::{Binding, BindingSubject};
use fort_testkit::{RbacFixture, rbac_matrix};
use fort_warden_policy::AuthzIr;
use fort_warden_policy::authz_ir::{BindingIr, Subject};

use super::engine::SetEngine;
use crate::authorizer::Authorizer;
use crate::catalogue::BUILTIN_ROLES;

pub(crate) fn binding_ir(b: &Binding) -> BindingIr {
    let subject = match &b.subject {
        BindingSubject::Principal {
            id,
            kind: PrincipalKind::User | PrincipalKind::LocalUser,
        } => Subject::User(*id),
        BindingSubject::Principal {
            id,
            kind: PrincipalKind::ServiceAccount,
        } => Subject::ServiceAccount(*id),
        BindingSubject::Group(g) => Subject::Group(g.clone()),
    };
    BindingIr {
        id: b.id,
        subject,
        role: b.role.clone(),
        scope: b.scope,
    }
}

/// The built-in roles plus the fixture's custom ones, its projects and every binding.
pub(crate) fn ir_of(f: &RbacFixture) -> AuthzIr {
    let mut roles: BTreeMap<RoleName, _> = BUILTIN_ROLES
        .iter()
        .map(|(n, perms)| (RoleName::new(*n).unwrap(), perms.iter().copied().collect()))
        .collect();
    for r in &f.roles {
        roles.insert(r.name.clone(), r.permissions.iter().copied().collect());
    }
    let mut bindings: Vec<BindingIr> = f
        .principals
        .iter()
        .flat_map(|p| p.bindings.iter().map(binding_ir))
        .collect();
    bindings.sort_by_key(|b| b.id);
    AuthzIr {
        revision: 1,
        projects: f.projects.iter().map(|p| p.id).collect(),
        roles,
        bindings,
    }
}

pub(crate) struct Matrix {
    pub(crate) f: RbacFixture,
    pub(crate) ir: AuthzIr,
    pub(crate) engine: Arc<SetEngine>,
    pub(crate) authz: Authorizer,
}

impl Matrix {
    pub(crate) fn caller(&self, name: &str) -> Caller {
        self.f.get(name).unwrap().caller.clone()
    }
}

/// The matrix, loaded.
pub(crate) fn matrix() -> Matrix {
    let f = rbac_matrix().unwrap();
    let ir = ir_of(&f);
    let engine = SetEngine::shared();
    let authz = Authorizer::new(engine.clone());
    authz.rebuild(&ir).unwrap();
    Matrix {
        f,
        ir,
        engine,
        authz,
    }
}
