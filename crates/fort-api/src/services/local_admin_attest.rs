//! `AttestLocalPerson` (SPA-636, owner decision 2A): root records the person of a local account
//! made before Fort kept one. Only called after `require_root`. A person is recorded once and
//! never changed, and one person holds one local account; until it has one, the account confirms
//! no approval and no apply with its password.

use fort_core::PrincipalId;
use fort_proto::v1::{AttestLocalPersonRequest, AttestLocalPersonResponse};
use fort_store::StoreError;
use fort_store::types::LocalPersonAttestation;

use super::local_admin::{LocalAdminApi, Root};
use super::local_admin_stage::{backlog_ok, parse_person};
use crate::convert::common::parse_id;
use crate::error::ApiError;

pub(super) async fn run(
    api: &LocalAdminApi,
    _root: &Root,
    req: &AttestLocalPersonRequest,
) -> Result<AttestLocalPersonResponse, ApiError> {
    let principal: PrincipalId = parse_id("principal_id", &req.principal_id)?;
    let person = parse_person(&req.person)?;
    backlog_ok(api).await?;
    let unit = LocalPersonAttestation {
        org_id: api.org.clone(),
        principal_id: principal,
        person,
        by: fort_core::ActorRef::break_glass(0),
        now: api.clock.now(),
    };
    match api.accounts.attest_person(&unit).await {
        Ok(_) => Ok(AttestLocalPersonResponse {}),
        Err(StoreError::Conflict) => Err(ApiError::Precondition {
            reason: "person_recorded",
            message: "this account already names its person, which is never changed",
        }),
        Err(StoreError::Constraint("local_accounts_person")) => Err(ApiError::AlreadyExists {
            reason: "person_taken",
        }),
        Err(e) => Err(e.into()),
    }
}
