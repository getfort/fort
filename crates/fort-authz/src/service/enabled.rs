//! [`EnabledOnly`]: the authoriser, with every disabled principal holding nothing. Disabling
//! keeps a principal's bindings, and the authorisation set has no disabled state, so without
//! this an already-open watch, whose caller was authenticated before the disable, would keep
//! its grants after a rescope (group grants included). A poisoned lock denies (fail closed).

use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};

use fort_core::PrincipalId;
use fort_core::identity::{
    AuthzTarget, Caller, CallerPrincipal, Permission, PermissionCheck, ProjectSet,
};

use crate::authorizer::Authorizer;

/// `PermissionCheck` over the authoriser that refuses disabled principals.
pub struct EnabledOnly {
    authz: Arc<Authorizer>,
    disabled: Arc<RwLock<BTreeSet<PrincipalId>>>,
}

impl std::fmt::Debug for EnabledOnly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnabledOnly").finish_non_exhaustive()
    }
}

impl EnabledOnly {
    /// Over `authz`, with the service's disabled set.
    pub(crate) fn new(
        authz: Arc<Authorizer>,
        disabled: Arc<RwLock<BTreeSet<PrincipalId>>>,
    ) -> Self {
        Self { authz, disabled }
    }

    /// True if `caller` is a principal in the disabled set, or the set can't be read.
    fn refused(&self, caller: &Caller) -> bool {
        match caller.principal {
            CallerPrincipal::BreakGlass => false,
            CallerPrincipal::Principal { id, .. } => {
                self.disabled.read().map_or(true, |set| set.contains(&id))
            }
        }
    }
}

impl PermissionCheck for EnabledOnly {
    fn check(&self, caller: &Caller, perm: Permission, target: AuthzTarget) -> bool {
        !self.refused(caller) && PermissionCheck::check(&*self.authz, caller, perm, target)
    }

    fn allowed_projects(&self, caller: &Caller, perm: Permission) -> ProjectSet {
        if self.refused(caller) {
            return ProjectSet::Some(BTreeSet::new());
        }
        PermissionCheck::allowed_projects(&*self.authz, caller, perm)
    }
}
