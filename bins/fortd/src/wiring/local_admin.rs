//! `LocalAdminService` (M25d): built only when local accounts are on, so with `auth.local` off
//! every call answers `FAILED_PRECONDITION local_accounts_off` after the root check and no
//! provisioner exists.

use std::sync::Arc;

use fort_api::LocalAdminApi;
use fort_authn::local::LocalAuth;
use fort_authz::IdentityService;
use fort_core::{Clock, OrgId};
use fort_store::sqlite::SqliteStore;

/// The service over the daemon's store, `local` and the identity service, or `None` with local
/// accounts off.
pub(crate) fn build(
    local: Option<&Arc<LocalAuth>>,
    identity: &Arc<IdentityService>,
    store: &Arc<SqliteStore>,
    org: &OrgId,
    clock: &Arc<dyn Clock>,
) -> Option<LocalAdminApi> {
    let local = local?;
    Some(LocalAdminApi::new(
        org.clone(),
        store.clone(),
        store.clone(),
        local.clone(),
        identity.clone(),
        clock.clone(),
    ))
}
