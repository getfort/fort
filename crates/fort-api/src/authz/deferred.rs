//! The deferred-authorisation guard of `ApplyBundle` (RBAC-005, design/06 §2.6): the layer
//! forwards with [`DeferredAuthz`], and the handler must complete it before any effect.

use std::sync::Arc;

use fort_core::identity::{AuthzTarget, Caller, Permission, PermissionCheck};
use fort_proto::v1::MissingPermission;

use super::denials::DenialLog;
use super::scope_text;
use crate::error::ApiError;

/// Proof that the requirements held; only [`DeferredAuthz::require_all`] and
/// [`DeferredAuthz::require_any`] make one.
#[derive(Debug)]
pub struct Authorized(());

/// The pending authorisation of one deferred RPC. Inserted into the request extensions.
#[must_use = "deferred authorisation must be completed before any effect"]
#[derive(Clone)]
pub struct DeferredAuthz {
    caller: Arc<Caller>,
    authz: Arc<dyn PermissionCheck>,
    denials: Arc<DenialLog>,
    rpc: String,
}

impl std::fmt::Debug for DeferredAuthz {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeferredAuthz")
            .field("rpc", &self.rpc)
            .finish_non_exhaustive()
    }
}

impl DeferredAuthz {
    pub(crate) fn new(
        caller: Arc<Caller>,
        authz: Arc<dyn PermissionCheck>,
        denials: Arc<DenialLog>,
        rpc: String,
    ) -> Self {
        Self {
            caller,
            authz,
            denials,
            rpc,
        }
    }

    /// Checks every `(permission, target, object)`; all missing pairs are counted, ledgered and
    /// returned together in one `PERMISSION_DENIED`. An empty list is a handler bug.
    pub fn require_all(
        self,
        reqs: &[(Permission, AuthzTarget, String)],
    ) -> Result<Authorized, ApiError> {
        if reqs.is_empty() {
            return Err(ApiError::Internal);
        }
        let mut missing = Vec::new();
        for (perm, target, object) in reqs {
            if !self.authz.check(&self.caller, *perm, *target) {
                let scope = scope_text(*target);
                self.denials.record(&self.caller, &self.rpc, *perm, &scope);
                missing.push(MissingPermission {
                    permission: perm.as_str().to_owned(),
                    scope,
                    object: object.clone(),
                });
            }
        }
        if missing.is_empty() {
            Ok(Authorized(()))
        } else {
            Err(ApiError::Forbidden(missing))
        }
    }

    /// Passes when the caller holds any one `(permission, target, object)` (a no-change apply,
    /// decision C). Otherwise every pair is counted, ledgered and returned in one
    /// `PERMISSION_DENIED`. An empty list is a handler bug.
    pub fn require_any(
        self,
        reqs: &[(Permission, AuthzTarget, String)],
    ) -> Result<Authorized, ApiError> {
        if reqs.is_empty() {
            return Err(ApiError::Internal);
        }
        let held = |(perm, target, _): &(Permission, AuthzTarget, String)| {
            self.authz.check(&self.caller, *perm, *target)
        };
        if reqs.iter().any(held) {
            return Ok(Authorized(()));
        }
        let missing = reqs
            .iter()
            .map(|(perm, target, object)| {
                let scope = scope_text(*target);
                self.denials.record(&self.caller, &self.rpc, *perm, &scope);
                MissingPermission {
                    permission: perm.as_str().to_owned(),
                    scope,
                    object: object.clone(),
                }
            })
            .collect();
        Err(ApiError::Forbidden(missing))
    }
}
