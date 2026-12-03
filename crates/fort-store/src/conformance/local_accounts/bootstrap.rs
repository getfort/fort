//! `provision_bootstrap` (M25d): the first administrator is created once; an existing
//! administrator, a pending one and a group binding (observed or not) each answer without
//! writing.
use super::super::fixtures::{T0, at, draft, ulid};
use super::{Ctx, LocalStore, Outcome, account, check_eq, guard};
use crate::types::{
    BindingSubject, BootstrapProvision, LocalDelivery, NewBinding, NewLocalAccount,
};
use fort_core::identity::{BindingId, GroupKey, IssuerUrl, PrincipalKind, Scope};

/// A bootstrap unit for account `n`: `admin @ global` for itself.
fn unit(n: u128, case: &'static str) -> Result<NewLocalAccount, super::super::Failure> {
    let mut u = account(n)?;
    u.bindings.push(NewBinding {
        id: BindingId::from_ulid(ulid(n + 1)),
        org_id: u.org_id.clone(),
        role: "admin".parse().ctx(case)?,
        scope: Scope::Global,
        subject: BindingSubject::Principal {
            id: u.id,
            kind: PrincipalKind::LocalUser,
        },
        created_by: u.created_by.clone(),
        now: u.now,
    });
    Ok(u)
}

pub(super) async fn run<S: LocalStore>(fresh: &impl AsyncFn() -> S) -> Outcome {
    first_then_exists(&fresh().await).await?;
    group_binding_blocks(&fresh().await).await?;
    refuses_a_unit_that_is_not_the_first_admin(&fresh().await).await?;
    unknown_role_is_named_and_writes_nothing(&fresh().await).await
}

async fn first_then_exists(store: &impl LocalStore) -> Outcome {
    // contract: OPS-019
    const CASE: &str = "ops_019_provision_bootstrap_first_then_exists";
    let first = unit(6000, CASE)?;
    let BootstrapProvision::Created(created) = store.provision_bootstrap(&first).await.ctx(CASE)?
    else {
        return Err(super::super::Failure {
            case: CASE,
            detail: "the first administrator was refused".into(),
        });
    };
    let outbox = store.pending(500).await.ctx(CASE)?.len();
    // A second install while the first is still waiting for its delivery: the answer names it.
    let second = unit(6010, CASE)?;
    check_eq(
        CASE,
        "pending admin first",
        &matches!(
            store.provision_bootstrap(&second).await.ctx(CASE)?,
            BootstrapProvision::AdminExists { pending: Some(p) } if p == created.principal_id
        ),
        &true,
    )?;
    check_eq(
        CASE,
        "nothing written",
        &(
            store
                .get_local(&second.org_id, &second.id)
                .await
                .ctx(CASE)?,
            store.pending(500).await.ctx(CASE)?.len(),
        ),
        &(None, outbox),
    )?;
    // Once the delivery is acknowledged the administrator is real: no pending one to recover.
    store
        .activate_delivery(&LocalDelivery {
            guard: guard(&created),
        })
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "an acknowledged administrator",
        &matches!(
            store.provision_bootstrap(&second).await.ctx(CASE)?,
            BootstrapProvision::AdminExists { pending: None }
        ),
        &true,
    )
}

async fn group_binding_blocks(store: &impl LocalStore) -> Outcome {
    // contract: OPS-019
    const CASE: &str = "ops_019_group_binding_blocks_bootstrap";
    // An administrator group nobody has been seen in still counts.
    let group = GroupKey::new(
        IssuerUrl::new("https://idp.example.com").ctx(CASE)?,
        "admins",
    )
    .ctx(CASE)?;
    let b = NewBinding {
        id: BindingId::from_ulid(ulid(6100)),
        org_id: fort_core::OrgId::default(),
        role: "admin".parse().ctx(CASE)?,
        scope: Scope::Global,
        subject: BindingSubject::Group(group),
        created_by: fort_core::ActorRef::system(),
        now: at(T0),
    };
    store.insert_binding(&b, draft(CASE)?).await.ctx(CASE)?;
    let u = unit(6101, CASE)?;
    check_eq(
        CASE,
        "an unobserved group still blocks",
        &matches!(
            store.provision_bootstrap(&u).await.ctx(CASE)?,
            BootstrapProvision::AdminExists { pending: None }
        ),
        &true,
    )?;
    check_eq(
        CASE,
        "nothing written",
        &store.get_local(&u.org_id, &u.id).await.ctx(CASE)?,
        &None,
    )
}

async fn refuses_a_unit_that_is_not_the_first_admin(store: &impl LocalStore) -> Outcome {
    // contract: OPS-019
    const CASE: &str = "ops_019_provision_bootstrap_needs_its_own_admin_binding";
    let plain = account(6200)?;
    check_eq(
        CASE,
        "no admin binding",
        &store.provision_bootstrap(&plain).await.err(),
        &Some(crate::StoreError::Constraint("local_bootstrap_binding")),
    )?;
    let mut cutoff = unit(6210, CASE)?;
    cutoff.bootstrap_group_seen_after = Some(at(T0 - 100));
    check_eq(
        CASE,
        "no group cutoff",
        &store.provision_bootstrap(&cutoff).await.err(),
        &Some(crate::StoreError::Constraint("local_bootstrap_binding")),
    )
}

async fn unknown_role_is_named_and_writes_nothing(store: &impl LocalStore) -> Outcome {
    // contract: OPS-019
    const CASE: &str = "ops_019_provision_local_unknown_role_is_named_and_writes_nothing";
    let mut u = account(6300)?;
    u.bindings.push(NewBinding {
        id: BindingId::from_ulid(ulid(6301)),
        org_id: u.org_id.clone(),
        role: "no-such-role".parse().ctx(CASE)?,
        scope: Scope::Global,
        subject: BindingSubject::Principal {
            id: u.id,
            kind: PrincipalKind::LocalUser,
        },
        created_by: u.created_by.clone(),
        now: u.now,
    });
    let outbox = store.pending(500).await.ctx(CASE)?.len();
    // The same named error on every store: the API turns it into an argument error, not INTERNAL.
    check_eq(
        CASE,
        "an unknown role",
        &store.provision_local(&u).await.err(),
        &Some(crate::StoreError::Constraint("role_bindings_role_fk")),
    )?;
    check_eq(
        CASE,
        "nothing written",
        &(
            store.get_local(&u.org_id, &u.id).await.ctx(CASE)?,
            store.pending(500).await.ctx(CASE)?.len(),
        ),
        &(None, outbox),
    )
}
