//! `StageLocalAccount`: the first administrator, a new person, and a reissue (M25d). Only
//! called after `require_root`. The password is made here, stored only as its verifier, and
//! returned once; a failure at any step returns no password.

use std::time::Duration;

use fort_core::identity::{BindingId, PrincipalKind, RoleName, Scope};
use fort_core::local_auth::{LocalPerson, LocalUsername};
use fort_core::{ActorRef, PrincipalId};
use fort_proto::v1::stage_local_account_request::Mode;
use fort_proto::v1::stage_local_account_response::Outcome;
use fort_proto::v1::{StageLocalAccountRequest, StageLocalAccountResponse};
use fort_store::StoreError;
use fort_store::types::{
    BindingSubject, BootstrapProvision, LocalAccount, LocalAccountState, LocalCredentialRevocation,
    LocalEpochGuard, LocalTemporaryReset, NewBinding, NewLocalAccount,
};

use super::local_admin::{LocalAdminApi, Root};
use crate::convert::common::{parse_id, ts};
use crate::error::ApiError;

/// A temporary password works for this long.
const PASSWORD_LIFE: Duration = Duration::from_hours(24);

pub(super) async fn run(
    api: &LocalAdminApi,
    _root: &Root,
    req: &StageLocalAccountRequest,
) -> Result<StageLocalAccountResponse, ApiError> {
    match Mode::try_from(req.mode) {
        Ok(Mode::Bootstrap) => provision(api, req, true).await,
        Ok(Mode::Create) => provision(api, req, false).await,
        Ok(Mode::Reissue) => reissue(api, req).await,
        _ => Err(ApiError::invalid(
            "mode",
            "must be BOOTSTRAP, CREATE or REISSUE",
        )),
    }
}

/// Refuses a change while the ledger outbox is behind or unreadable (design/05 §3.10), as every
/// other identity change does; before anything is written.
pub(super) async fn backlog_ok(api: &LocalAdminApi) -> Result<(), ApiError> {
    api.identity
        .check_backlog()
        .await
        .map_err(crate::convert::identity::from_service)
}

/// The live authorisation set holds what the store holds, or the call fails (RBAC-012).
pub(super) async fn rebuilt(api: &LocalAdminApi) -> Result<(), ApiError> {
    api.identity.rebuild().await;
    if api.identity.degraded() {
        return Err(ApiError::Unavailable {
            reason: "authorization_rebuild",
            message: "the authorisation set could not be rebuilt; retry",
        });
    }
    Ok(())
}

fn username(req: &StageLocalAccountRequest) -> Result<LocalUsername, ApiError> {
    LocalUsername::new(req.username.clone()).map_err(|_| {
        ApiError::invalid(
            "username",
            "2 to 63 characters: a lowercase letter, then lowercase letters, digits and dashes",
        )
    })
}

/// The request's `person` (SPA-636): required to create a person, optional for the first
/// administrator (recorded later with `AttestLocalPerson`).
fn person(req: &StageLocalAccountRequest, first: bool) -> Result<Option<LocalPerson>, ApiError> {
    if req.person.is_empty() {
        return if first {
            Ok(None)
        } else {
            Err(ApiError::invalid(
                "person",
                "CREATE names the person the account is for",
            ))
        };
    }
    parse_person(&req.person).map(Some)
}

/// `person` as `StageLocalAccount` and `AttestLocalPerson` take it: ASCII letters lowercased, so
/// two spellings of one address are one person (coordinator decision on #441).
pub(super) fn parse_person(person: &str) -> Result<LocalPerson, ApiError> {
    LocalPerson::parse_typed(person)
        .map_err(|_| ApiError::invalid("person", "an email address, at most 254 bytes"))
}

fn unavailable() -> ApiError {
    ApiError::Unavailable {
        reason: "credential_unavailable",
        message: "a temporary password could not be made now; retry",
    }
}

/// `BOOTSTRAP` and `CREATE`: validated, then one store transaction.
#[allow(
    clippy::too_many_lines,
    reason = "one fail-closed sequence, read top to bottom"
)]
async fn provision(
    api: &LocalAdminApi,
    req: &StageLocalAccountRequest,
    first: bool,
) -> Result<StageLocalAccountResponse, ApiError> {
    if !req.principal_id.is_empty() {
        return Err(ApiError::invalid("principal_id", "only for REISSUE"));
    }
    let name = username(req)?;
    let person = person(req, first)?;
    let id = PrincipalId::from_ulid(ulid::Ulid::generate());
    let now = api.clock.now();
    let by = ActorRef::break_glass(0);
    let bindings = if first {
        if !req.bindings.is_empty() {
            return Err(ApiError::invalid("bindings", "not for BOOTSTRAP"));
        }
        vec![binding(api, id, "admin", Scope::Global, now)?]
    } else {
        if req.bindings.is_empty() {
            return Err(ApiError::invalid("bindings", "CREATE needs at least one"));
        }
        let mut v = Vec::new();
        for b in &req.bindings {
            let role = RoleName::new(b.role.clone())
                .map_err(|_| ApiError::invalid("bindings.role", "not a role name"))?;
            let scope = crate::convert::identity::scope(&b.scope)?;
            v.push(binding(api, id, role.as_str(), scope, now)?);
        }
        v
    };
    backlog_ok(api).await?;
    let staged = api
        .provisioner
        .stage_credential()
        .await
        .map_err(|_| unavailable())?;
    let unit = NewLocalAccount {
        id,
        org_id: api.org.clone(),
        username: name.clone(),
        person,
        display: name.to_string(),
        phc_hash: staged.phc.clone(),
        pepper_id: staged.pepper_id.clone(),
        expires_at: now.saturating_add(PASSWORD_LIFE),
        bindings,
        bootstrap_group_seen_after: None,
        created_by: by,
        now,
    };
    let account = if first {
        match api
            .accounts
            .provision_bootstrap(&unit)
            .await
            .map_err(create_error)?
        {
            BootstrapProvision::Created(a) => *a,
            BootstrapProvision::AdminExists { pending: Some(p) } => {
                return Ok(refusal(Outcome::NeedsReissue, Some(p)));
            }
            BootstrapProvision::AdminExists { pending: None } => {
                return Ok(refusal(Outcome::AdminExists, None));
            }
        }
    } else {
        api.accounts
            .provision_local(&unit)
            .await
            .map_err(create_error)?
    };
    // Written, and now live: the new person's permissions work the moment they finish setup.
    // A failed rebuild returns no password; the account stays `delivery_pending` and a `reset`
    // recovers it.
    super::local_admin_stage::rebuilt(api).await?;
    Ok(staged_response(&account, &staged))
}

fn binding(
    api: &LocalAdminApi,
    id: PrincipalId,
    role: &str,
    scope: Scope,
    now: fort_core::TimestampMs,
) -> Result<NewBinding, ApiError> {
    Ok(NewBinding {
        id: BindingId::from_ulid(ulid::Ulid::generate()),
        org_id: api.org.clone(),
        role: RoleName::new(role).map_err(|_| ApiError::Internal)?,
        scope,
        subject: BindingSubject::Principal {
            id,
            kind: PrincipalKind::LocalUser,
        },
        created_by: ActorRef::break_glass(0),
        now,
    })
}

fn create_error(e: StoreError) -> ApiError {
    match e {
        StoreError::Constraint("local_accounts_username" | "local_principal") => {
            ApiError::AlreadyExists {
                reason: "local_username_exists",
            }
        }
        StoreError::Constraint("local_accounts_person") => ApiError::AlreadyExists {
            reason: "person_taken",
        },
        StoreError::Constraint("role_bindings_role_fk") => {
            ApiError::invalid("bindings.role", "no such role")
        }
        StoreError::Constraint("role_bindings_project") => {
            ApiError::invalid("bindings.scope", "no such project")
        }
        e => e.into(),
    }
}

fn refusal(outcome: Outcome, principal: Option<PrincipalId>) -> StageLocalAccountResponse {
    StageLocalAccountResponse {
        outcome: outcome.into(),
        principal_id: principal.map(|p| p.to_string()).unwrap_or_default(),
        ..StageLocalAccountResponse::default()
    }
}

fn staged_response(
    a: &LocalAccount,
    s: &fort_authn::local::StagedCredential,
) -> StageLocalAccountResponse {
    StageLocalAccountResponse {
        outcome: Outcome::Staged.into(),
        principal_id: a.principal_id.to_string(),
        username: a.username.to_string(),
        epoch: a.credential_epoch.get(),
        expires_time: a.temporary_expires_at.map(ts),
        temporary_password: s.password.as_str().to_owned(),
    }
}

/// `REISSUE`: a disabled account's credentials are revoked (the old password dead) and the
/// operator is told to enable it and reissue; an enabled one gets a new temporary password at
/// the next epoch, and its sessions end before the call returns.
#[allow(
    clippy::too_many_lines,
    reason = "one fail-closed sequence, read top to bottom"
)]
async fn reissue(
    api: &LocalAdminApi,
    req: &StageLocalAccountRequest,
) -> Result<StageLocalAccountResponse, ApiError> {
    if !req.username.is_empty() || !req.bindings.is_empty() || !req.person.is_empty() {
        return Err(ApiError::invalid(
            "mode",
            "REISSUE takes only a principal_id",
        ));
    }
    let id: PrincipalId = parse_id("principal_id", &req.principal_id)?;
    let account = api
        .accounts
        .get_local(&api.org, &id)
        .await?
        .ok_or(ApiError::NotFound)?;
    backlog_ok(api).await?;
    let now = api.clock.now();
    let guard = LocalEpochGuard {
        org_id: api.org.clone(),
        principal_id: id,
        expected_epoch: account.credential_epoch,
        by: ActorRef::break_glass(0),
        now,
    };
    let disabled = api
        .principals
        .get_principal(&id)
        .await?
        .is_none_or(|p| p.disabled_at.is_some());
    if disabled {
        // Revoked first, so a leaked password never works again between the steps.
        if account.state != LocalAccountState::ResetRequired {
            api.accounts
                .revoke_credentials(&LocalCredentialRevocation { guard })
                .await
                .map_err(ApiError::from)?;
        }
        api.local.revoke_principal(&id);
        return Ok(StageLocalAccountResponse {
            outcome: Outcome::CredentialsRevoked.into(),
            principal_id: id.to_string(),
            username: account.username.to_string(),
            ..StageLocalAccountResponse::default()
        });
    }
    let staged = api
        .provisioner
        .stage_credential()
        .await
        .map_err(|_| unavailable())?;
    let reset = LocalTemporaryReset {
        guard,
        phc_hash: staged.phc.clone(),
        pepper_id: staged.pepper_id.clone(),
        expires_at: now.saturating_add(PASSWORD_LIFE),
    };
    let updated = api
        .accounts
        .reset_temporary(&reset)
        .await
        .map_err(|e| match e {
            StoreError::Conflict => ApiError::Precondition {
                reason: "credentials_changed",
                message: "the account changed while this ran; retry",
            },
            e => e.into(),
        })?;
    // Every old session and setup ticket ends before this returns (AUTH-016).
    api.local.revoke_principal(&id);
    super::local_admin_stage::rebuilt(api).await?;
    Ok(staged_response(&updated, &staged))
}
