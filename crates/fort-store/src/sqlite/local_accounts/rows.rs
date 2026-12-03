//! Local row decoding, epoch CAS and audit payloads.
use super::super::approvals::rows::{db_error, parse};
use crate::{
    StoreError,
    types::{LocalAccount, LocalAccountState, LocalEpochGuard, PhcHash},
};
use fort_core::ledger::payload::{
    EntryBody, IdentityChanged, LocalCredentialChangeReason, LocalCredentialChanged,
};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef, Via};
use fort_core::local_auth::{CredentialEpoch, LocalPerson, LocalUsername};
use fort_core::{ActorRef, OrgId, PrincipalId, TimestampMs};
use sqlx::SqliteConnection;

pub(super) struct Row {
    pub principal_id: String,
    pub org_id: String,
    pub username: String,
    pub person: Option<String>,
    pub password_phc: Option<String>,
    pub pepper_id: String,
    pub credential_epoch: i64,
    pub state: String,
    pub temporary_expires_at: Option<i64>,
    pub temporary_exchanged_at: Option<i64>,
    pub created_at: i64,
    pub created_by: String,
    pub credential_changed_at: i64,
    pub credential_changed_by: String,
}
impl TryFrom<Row> for LocalAccount {
    type Error = StoreError;
    fn try_from(row: Row) -> Result<Self, StoreError> {
        Ok(Self {
            principal_id: parse(&row.principal_id)?,
            org_id: OrgId::new(row.org_id).map_err(|_| StoreError::Corrupt)?,
            username: LocalUsername::new(row.username).map_err(|_| StoreError::Corrupt)?,
            person: row
                .person
                .map(LocalPerson::new)
                .transpose()
                .map_err(|_| StoreError::Corrupt)?,
            password_phc: row.password_phc.map(PhcHash),
            pepper_id: row.pepper_id,
            credential_epoch: CredentialEpoch::new(row.credential_epoch)
                .map_err(|_| StoreError::Corrupt)?,
            state: LocalAccountState::parse(&row.state)?,
            temporary_expires_at: row.temporary_expires_at.map(TimestampMs::from_millis),
            temporary_exchanged_at: row.temporary_exchanged_at.map(TimestampMs::from_millis),
            created_at: TimestampMs::from_millis(row.created_at),
            created_by: parse(&row.created_by)?,
            credential_changed_at: TimestampMs::from_millis(row.credential_changed_at),
            credential_changed_by: parse(&row.credential_changed_by)?,
        })
    }
}
pub(super) async fn get(
    connection: &mut SqliteConnection,
    org: &OrgId,
    principal: &PrincipalId,
) -> Result<Option<LocalAccount>, StoreError> {
    let (org, principal) = (org.as_str(), principal.to_string());
    let row=sqlx::query_as!(Row,"SELECT principal_id,org_id,username,person,password_phc,pepper_id,credential_epoch,state,temporary_expires_at,temporary_exchanged_at,created_at,created_by,credential_changed_at,credential_changed_by FROM local_accounts WHERE org_id=?1 AND principal_id=?2",org,principal).fetch_optional(connection).await.map_err(db_error)?;
    row.map(TryInto::try_into).transpose()
}
pub(super) async fn checked(
    connection: &mut SqliteConnection,
    guard: &LocalEpochGuard,
    enabled: bool,
) -> Result<LocalAccount, StoreError> {
    let account = get(connection, &guard.org_id, &guard.principal_id)
        .await?
        .ok_or(StoreError::NotFound)?;
    if account.credential_epoch != guard.expected_epoch {
        return Err(StoreError::Conflict);
    }
    let id = guard.principal_id.to_string();
    let principal = sqlx::query!("SELECT kind,disabled_at FROM principals WHERE id=?1", id)
        .fetch_one(connection)
        .await
        .map_err(db_error)?;
    if principal.kind != "local_user" || (enabled && principal.disabled_at.is_some()) {
        return Err(StoreError::Conflict);
    }
    Ok(account)
}
pub(super) async fn save(
    connection: &mut SqliteConnection,
    old: &LocalAccount,
    account: &LocalAccount,
) -> Result<(), StoreError> {
    let (id, org) = (account.principal_id.to_string(), account.org_id.as_str());
    let (hash, epoch, state) = (
        account
            .password_phc
            .as_ref()
            .map(|principal| principal.0.as_str()),
        account.credential_epoch.get(),
        account.state.as_str(),
    );
    let (exp, exchanged) = (
        account.temporary_expires_at.map(TimestampMs::as_millis),
        account.temporary_exchanged_at.map(TimestampMs::as_millis),
    );
    let (at, by) = (
        account.credential_changed_at.as_millis(),
        account.credential_changed_by.as_str(),
    );
    let (prev, marker) = (
        old.credential_epoch.get(),
        old.temporary_exchanged_at.map(TimestampMs::as_millis),
    );
    let sequence=sqlx::query!("UPDATE local_accounts SET password_phc=?1,pepper_id=?2,credential_epoch=?3,state=?4,temporary_expires_at=?5,temporary_exchanged_at=?6,credential_changed_at=?7,credential_changed_by=?8 WHERE principal_id=?9 AND org_id=?10 AND credential_epoch=?11 AND temporary_exchanged_at IS ?12",hash,account.pepper_id,epoch,state,exp,exchanged,at,by,id,org,prev,marker).execute(connection).await.map_err(db_error)?;
    if sequence.rows_affected() != 1 {
        return Err(StoreError::Conflict);
    }
    Ok(())
}
pub(super) fn event(
    account: &LocalAccount,
    guard: &LocalEpochGuard,
    reason: LocalCredentialChangeReason,
) -> Result<LedgerDraft, StoreError> {
    draft(
        &guard.by,
        guard.now,
        IdentityChanged::LocalCredentialChanged(LocalCredentialChanged {
            by: guard.by.clone(),
            principal_id: account.principal_id,
            credential_epoch: account.credential_epoch,
            reason,
        }),
    )
}
pub(super) fn draft(
    by: &ActorRef,
    at: TimestampMs,
    body: IdentityChanged,
) -> Result<LedgerDraft, StoreError> {
    let actor = if let Some(principal_id) = by.principal_id() {
        Actor::Principal {
            principal_id,
            via: Via::Api,
            display: None,
        }
    } else if let Some(uid) = by.as_str().strip_prefix("break-glass:") {
        Actor::BreakGlass {
            uid: uid.parse().map_err(|_| StoreError::Corrupt)?,
        }
    } else if by.is_system() {
        Actor::System {}
    } else {
        return Err(StoreError::Constraint("local_actor"));
    };
    LedgerDraft::new(
        StreamRef::System.id(),
        at,
        actor,
        None,
        EntryBody::IdentityChanged(body),
    )
    .map_err(|_| StoreError::Corrupt)
}
