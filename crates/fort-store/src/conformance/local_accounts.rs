//! Local account contract suite, identical for SQLite and `FakeStore`.
mod bootstrap;
mod decisions;
mod fixtures;
mod legacy;
mod person;
use super::fixtures::{T0, at, ulid};
use super::{Ctx, Outcome, check_eq};
use crate::repos::LocalAccountRepo;
use crate::types::{
    BindingSubject, DecideRow, DecisionUnit, LocalAccount, LocalAccountState,
    LocalCredentialRevocation, LocalDelivery, LocalEpochGuard, LocalPasswordActivation,
    LocalTemporaryExchange, LocalTemporaryReset, NewBinding, NewLocalAccount, OutboxItem, PhcHash,
    SetupTicketHash, UserSeen,
};
pub use decisions::prepared_decision;
pub use decisions::race_reset_decide;
use fort_core::local_auth::{CredentialEpoch, LocalPerson, LocalUsername};
use fort_core::{ActorRef, OrgId, PrincipalId};
pub use legacy::legacy_vote_voided;

/// All stores running the local lifecycle suite.
pub trait LocalStore: LocalAccountRepo + super::approvals::ApprovalStore {}
impl<T: LocalAccountRepo + super::approvals::ApprovalStore> LocalStore for T {}
/// Runs each case against a fresh shared state.
pub async fn run<S: LocalStore>(fresh: impl AsyncFn() -> S) -> Outcome {
    auth_015_temporary_exchange_once(&fresh().await).await?;
    auth_016_reset_epoch_cas(&fresh().await).await?;
    rbac_010_local_cannot_assert_groups(&fresh().await).await?;
    decisions::run(&fresh).await?;
    bootstrap::run(&fresh).await?;
    person::run(&fresh).await?;
    accounts(&fresh).await
}
async fn accounts<S: LocalStore>(fresh: &impl AsyncFn() -> S) -> Outcome {
    disabled(&fresh().await).await?;
    rbac_007_local_admin_counts(&fresh().await).await?;
    failed_invalidation_rolls_back(&fresh().await).await
}
/// Local fixture, a verifier placeholder rather than any usable password.
pub fn account(sequence: u128) -> Result<NewLocalAccount, super::Failure> {
    const CASE: &str = "local_fixture";
    Ok(NewLocalAccount {
        id: PrincipalId::from_ulid(ulid(sequence)),
        org_id: OrgId::default(),
        username: LocalUsername::new(format!("person-{sequence}")).ctx(CASE)?,
        person: Some(LocalPerson::new(format!("person-{sequence}@example.com")).ctx(CASE)?),
        display: String::new(),
        phc_hash: PhcHash("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".into()),
        pepper_id: "local-password-v1".into(),
        expires_at: at(T0 + 86_400_000),
        bindings: vec![],
        bootstrap_group_seen_after: None,
        created_by: ActorRef::break_glass(0),
        now: at(T0),
    })
}
/// A CAS guard for this fixture.
pub fn guard(account: &LocalAccount) -> LocalEpochGuard {
    LocalEpochGuard {
        org_id: account.org_id.clone(),
        principal_id: account.principal_id,
        expected_epoch: account.credential_epoch,
        by: ActorRef::principal(account.principal_id),
        now: at(T0 + 1),
    }
}
async fn auth_015_temporary_exchange_once(store: &impl LocalStore) -> Outcome {
    // contract: AUTH-015
    const CASE: &str = "auth_015_temporary_exchange_once";
    let account = store
        .provision_local(&self::account(5000)?)
        .await
        .ctx(CASE)?;
    let account = store
        .activate_delivery(&LocalDelivery {
            guard: guard(&account),
        })
        .await
        .ctx(CASE)?;
    let unit = LocalTemporaryExchange {
        guard: guard(&account),
        ticket_hash: SetupTicketHash([7; 32]),
        expires_at: at(T0 + 600_000),
    };
    let ticket = store.exchange_temporary(&unit).await.ctx(CASE)?;
    check_eq(
        CASE,
        "ticket epoch",
        &ticket.credential_epoch,
        &account.credential_epoch,
    )?;
    check_eq(
        CASE,
        "exchange replay",
        &store.exchange_temporary(&unit).await.err(),
        &Some(crate::StoreError::Conflict),
    )?;
    let consumed = store
        .get_local(&account.org_id, &account.principal_id)
        .await
        .ctx(CASE)?
        .ctx(CASE)?;
    exchanged(&account, &consumed)?;
    let next = store
        .activate_password(&LocalPasswordActivation {
            guard: guard(&account),
            ticket_hash: unit.ticket_hash,
            phc_hash: PhcHash("permanent-verifier".into()),
            pepper_id: account.pepper_id.clone(),
        })
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "permanent state",
        &next.state,
        &LocalAccountState::Active,
    )?;
    check_eq(CASE, "advanced epoch", &next.credential_epoch.get(), &2)?;
    check_eq(
        CASE,
        "cleared temporary metadata",
        &next.temporary_exchanged_at,
        &None,
    )
}
async fn auth_016_reset_epoch_cas(store: &impl LocalStore) -> Outcome {
    // contract: AUTH-016
    const CASE: &str = "auth_016_reset_epoch_cas";
    let account = store
        .provision_local(&self::account(5001)?)
        .await
        .ctx(CASE)?;
    let reset = LocalTemporaryReset {
        guard: guard(&account),
        phc_hash: PhcHash("reset-verifier".into()),
        pepper_id: account.pepper_id.clone(),
        expires_at: at(T0 + 86_400_000),
    };
    let barrier = store.reset_temporary(&reset).await.ctx(CASE)?;
    check_eq(
        CASE,
        "old CAS refuses",
        &store.reset_temporary(&reset).await.err(),
        &Some(crate::StoreError::Conflict),
    )?;
    check_eq(
        CASE,
        "new epoch",
        &barrier.credential_epoch,
        &CredentialEpoch::new(2).ctx(CASE)?,
    )?;
    let connection = store
        .revoke_credentials(&LocalCredentialRevocation {
            guard: guard(&barrier),
        })
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "revoked state",
        &connection.state,
        &LocalAccountState::ResetRequired,
    )?;
    check_eq(CASE, "revoked PHC", &connection.password_phc, &None)
}
async fn rbac_010_local_cannot_assert_groups(store: &impl LocalStore) -> Outcome {
    // contract: RBAC-010
    const CASE: &str = "rbac_010_local_cannot_assert_groups";
    let account = store
        .provision_local(&self::account(5002)?)
        .await
        .ctx(CASE)?;
    let seen = UserSeen {
        at: at(T0 + 1),
        groups: Some(vec![
            fort_core::identity::GroupKey::new("https://idp.example".parse().ctx(CASE)?, "admins")
                .ctx(CASE)?,
        ]),
    };
    check_eq(
        CASE,
        "local touch refused",
        &store.touch_user(&account.principal_id, &seen).await.err(),
        &Some(crate::StoreError::Constraint("oidc_user_required")),
    )?;
    let token = super::identity::token(12, account.principal_id, CASE)?;
    check_eq(
        CASE,
        "local token refused",
        &store
            .insert_token(&token, super::fixtures::draft(CASE)?)
            .await
            .err(),
        &Some(crate::StoreError::Constraint(
            "token_service_account_required",
        )),
    )?;
    check_eq(
        CASE,
        "local placeholder refused",
        &store
            .claim_placeholder(&account.principal_id, "other")
            .await
            .err(),
        &Some(crate::StoreError::Constraint("oidc_user_required")),
    )
}

/// Activate a fixture using only the public repository contract.
pub async fn active(
    store: &impl LocalStore,
    sequence: u128,
) -> Result<LocalAccount, super::Failure> {
    active_in_org(store, sequence, OrgId::default()).await
}
/// Activated account in a specified org for isolation tests.
pub async fn active_in_org(
    store: &impl LocalStore,
    sequence: u128,
    org: OrgId,
) -> Result<LocalAccount, super::Failure> {
    let mut unit = self::account(sequence)?;
    unit.org_id = org;
    active_unit(store, &unit, sequence).await
}
/// Activates `unit`, made like [`account`]`(sequence)`, with its person or none (SPA-636).
pub async fn active_unit(
    store: &impl LocalStore,
    unit: &NewLocalAccount,
    sequence: u128,
) -> Result<LocalAccount, super::Failure> {
    const CASE: &str = "local_active_fixture";
    let account = store.provision_local(unit).await.ctx(CASE)?;
    let account = store
        .activate_delivery(&LocalDelivery {
            guard: guard(&account),
        })
        .await
        .ctx(CASE)?;
    let hash = SetupTicketHash(
        [u8::try_from(sequence % 255).map_err(|_| super::Failure {
            case: CASE,
            detail: "id".into(),
        })?; 32],
    );
    store
        .exchange_temporary(&LocalTemporaryExchange {
            guard: guard(&account),
            ticket_hash: hash,
            expires_at: at(T0 + 600_000),
        })
        .await
        .ctx(CASE)?;
    store
        .activate_password(&LocalPasswordActivation {
            guard: guard(&account),
            ticket_hash: hash,
            phc_hash: PhcHash("permanent-verifier".into()),
            pepper_id: account.pepper_id,
        })
        .await
        .ctx(CASE)
}
async fn disabled(store: &impl LocalStore) -> Outcome {
    // contract: AUTH-016
    const CASE: &str = "auth_016_disable_reenable_preserves_password_only";
    let account = active(store, 5100).await?;
    for disabled in [true, false] {
        store
            .set_disabled(
                &account.principal_id,
                disabled,
                at(T0 + 2),
                super::fixtures::draft(CASE)?,
            )
            .await
            .ctx(CASE)?;
    }
    let barrier = store
        .get_local(&account.org_id, &account.principal_id)
        .await
        .ctx(CASE)?
        .ctx(CASE)?;
    check_eq(
        CASE,
        "retained permanent verifier",
        &account.password_phc,
        &barrier.password_phc,
    )?;
    check_eq(
        CASE,
        "never reused old epoch",
        &barrier.credential_epoch.get(),
        &(account.credential_epoch.get() + 2),
    )?;
    let tmp = store
        .provision_local(&self::account(5101)?)
        .await
        .ctx(CASE)?;
    for disabled in [true, false] {
        store
            .set_disabled(
                &tmp.principal_id,
                disabled,
                at(T0 + 2),
                super::fixtures::draft(CASE)?,
            )
            .await
            .ctx(CASE)?;
    }
    let tmp = store
        .get_local(&tmp.org_id, &tmp.principal_id)
        .await
        .ctx(CASE)?
        .ctx(CASE)?;
    check_eq(
        CASE,
        "temporary authority stays revoked",
        &tmp.state,
        &LocalAccountState::ResetRequired,
    )?;
    check_eq(CASE, "temporary hash cleared", &tmp.password_phc, &None)
}
/// Both backends run the same concurrently released temporary exchanges.
pub async fn race_exchange<S: LocalStore + 'static>(store: std::sync::Arc<S>) -> Outcome {
    // contract: AUTH-015
    const CASE: &str = "auth_015_concurrent_temporary_exchange";
    let account = store
        .provision_local(&self::account(5200)?)
        .await
        .ctx(CASE)?;
    let account = store
        .activate_delivery(&LocalDelivery {
            guard: guard(&account),
        })
        .await
        .ctx(CASE)?;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    for sequence in [1, 2] {
        let (store, barrier, guard) = (store.clone(), barrier.clone(), guard(&account));
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            store
                .exchange_temporary(&LocalTemporaryExchange {
                    guard,
                    ticket_hash: SetupTicketHash([sequence; 32]),
                    expires_at: at(T0 + 600_000),
                })
                .await
        }));
    }
    let mut wins = 0;
    for task in tasks {
        if task.await.ctx(CASE)?.is_ok() {
            wins += 1;
        }
    }
    check_eq(CASE, "one winner", &wins, &1)
}

async fn rbac_007_local_admin_counts(store: &impl LocalStore) -> Outcome {
    // contract: RBAC-007
    use fort_core::identity::{BindingId, PrincipalKind, Scope};
    const CASE: &str = "rbac_007_local_admin_counts";
    let mut unit = self::account(5300)?;
    unit.bootstrap_group_seen_after = Some(at(T0 - 100));
    unit.bindings.push(NewBinding {
        id: BindingId::from_ulid(ulid(5301)),
        org_id: unit.org_id.clone(),
        role: "admin".parse().ctx(CASE)?,
        scope: Scope::Global,
        subject: BindingSubject::Principal {
            id: unit.id,
            kind: PrincipalKind::LocalUser,
        },
        created_by: unit.created_by.clone(),
        now: unit.now,
    });
    let account = store.provision_local(&unit).await.ctx(CASE)?;
    let admins = store
        .admin_holders(&unit.org_id, at(T0 - 100))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "local admin counted",
        &admins.principals.contains(&account.principal_id),
        &true,
    )?;
    let mut vote = self::account(5302)?;
    vote.bootstrap_group_seen_after = unit.bootstrap_group_seen_after;
    vote.bindings = unit.bindings;
    for barrier in &mut vote.bindings {
        barrier.id = BindingId::from_ulid(ulid(5303));
        barrier.subject = BindingSubject::Principal {
            id: vote.id,
            kind: PrincipalKind::LocalUser,
        };
    }
    check_eq(
        CASE,
        "no second automatic admin",
        &store.provision_local(&vote).await.err(),
        &Some(crate::StoreError::Conflict),
    )
}

async fn failed_invalidation_rolls_back(store: &impl LocalStore) -> Outcome {
    // contract: AUTH-016, APR-006, LED-017
    const CASE: &str = "apr_006_local_failed_invalidation_rolls_back";
    let account = active(store, 5400).await?;
    let before = store.pending(500).await.ctx(CASE)?;
    let mut guard = guard(&account);
    guard.by = ActorRef::plugin("xx").ctx(CASE)?;
    check_eq(
        CASE,
        "failed audit rolls back",
        &store
            .revoke_credentials(&LocalCredentialRevocation { guard })
            .await
            .err(),
        &Some(crate::StoreError::Constraint("local_actor")),
    )?;
    check_eq(
        CASE,
        "no account changes",
        &store
            .get_local(&account.org_id, &account.principal_id)
            .await
            .ctx(CASE)?,
        &Some(account),
    )?;
    check_eq(
        CASE,
        "no outbox changes",
        &store.pending(500).await.ctx(CASE)?,
        &before,
    )
}

fn exchanged(account: &LocalAccount, consumed: &LocalAccount) -> Outcome {
    const CASE: &str = "auth_015_temporary_exchange_once";
    check_eq(
        CASE,
        "comparison verifier retained",
        &consumed.password_phc,
        &account.password_phc,
    )?;
    check_eq(
        CASE,
        "exchange consumed",
        &consumed.temporary_exchanged_at.is_some(),
        &true,
    )
}

/// Two first-admin provisions race through the same public repository contract.
pub async fn race_bootstrap<S: LocalStore + 'static>(store: std::sync::Arc<S>) -> Outcome {
    // contract: RBAC-007
    use fort_core::identity::{BindingId, PrincipalKind, Scope};
    const CASE: &str = "rbac_007_concurrent_local_bootstrap";
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    for sequence in [5900, 5902] {
        let mut unit = self::account(sequence)?;
        unit.bootstrap_group_seen_after = Some(at(T0 - 100));
        unit.bindings.push(NewBinding {
            id: BindingId::from_ulid(ulid(sequence + 1)),
            org_id: unit.org_id.clone(),
            role: "admin".parse().ctx(CASE)?,
            scope: Scope::Global,
            subject: BindingSubject::Principal {
                id: unit.id,
                kind: PrincipalKind::LocalUser,
            },
            created_by: unit.created_by.clone(),
            now: unit.now,
        });
        let (store, barrier) = (store.clone(), barrier.clone());
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            store.provision_local(&unit).await
        }));
    }
    let mut winners = 0;
    for task in tasks {
        match task.await.ctx(CASE)? {
            Ok(_) => winners += 1,
            Err(crate::StoreError::Conflict) => {}
            Err(error) => {
                return Err(super::Failure {
                    case: CASE,
                    detail: format!("unexpected provision failure: {error:?}"),
                });
            }
        }
    }
    check_eq(CASE, "exactly one winner", &winners, &1)?;
    let holders = store
        .admin_holders(&OrgId::default(), at(T0 - 100))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "exactly one global admin",
        &holders.principals.len(),
        &1,
    )?;
    check_eq(
        CASE,
        "only committed account/binding audits",
        &store.pending(500).await.ctx(CASE)?.len(),
        &2,
    )
}
