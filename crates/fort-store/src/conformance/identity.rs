//! `IdentityRepo`: unique users, service-account names, token prefixes, bindings and Slack
//! links; each ✉ unit writes its one outbox row or, when refused, nothing; deleting a service
//! account revokes its tokens and removes its bindings in one transaction.

use fort_core::identity::{
    BindingId, GroupKey, IssuerUrl, Permission, PrincipalKind, RoleName, Scope, ServiceAccountName,
    SlackTeamId, SlackUserId, TokenId, TokenPrefix,
};
use fort_core::{ActorRef, OrgId, PrincipalId};

use super::fixtures::{T0, at, draft, ulid};
use super::outbox::user;
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{IdentityRepo, LedgerOutboxRepo};
use crate::types::{
    BindOutcome, Binding, BindingFilter, BindingSubject, NewBinding, NewServiceAccount, NewToken,
    PhcHash, Role, TokenInfo, UserSeen,
};

/// Runs every `IdentityRepo` case, each on a fresh store.
pub async fn run<S: IdentityRepo + LedgerOutboxRepo>(fresh: impl AsyncFn() -> S) -> Outcome {
    service_accounts_and_tokens(&fresh().await).await?;
    users_groups_and_slack(&fresh().await).await?;
    super::identity_placeholder::run(fresh).await
}

pub(super) async fn rows(s: &impl LedgerOutboxRepo, case: &'static str) -> Result<usize, Failure> {
    Ok(s.pending(500).await.ctx(case)?.len())
}

/// `refused` is `Constraint(name)` and the outbox did not grow.
pub(super) async fn constraint<T: std::fmt::Debug>(
    s: &impl LedgerOutboxRepo,
    before: usize,
    refused: Result<T, StoreError>,
    name: &'static str,
    case: &'static str,
) -> Outcome {
    check_eq(
        case,
        name,
        &refused.err(),
        &Some(StoreError::Constraint(name)),
    )?;
    check_eq(
        case,
        &format!("{name}: outbox rows"),
        &rows(s, case).await?,
        &before,
    )
}

pub(super) fn token(n: u128, owner: PrincipalId, case: &'static str) -> Result<NewToken, Failure> {
    Ok(NewToken {
        id: TokenId::from_ulid(ulid(n)),
        org_id: OrgId::default(),
        principal_id: owner,
        prefix: TokenPrefix::new("abcdefgh23").ctx(case)?,
        phc_hash: PhcHash("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".to_owned()),
        pepper_id: "p1".to_owned(),
        description: String::new(),
        created_by: ActorRef::system(),
        now: at(T0),
        expires_at: at(T0 + 1_000),
    })
}

/// Service account `deployer` and its token; a duplicate name or prefix is refused.
pub(super) async fn account_and_token<S: IdentityRepo + LedgerOutboxRepo>(
    s: &S,
    case: &'static str,
) -> Result<(PrincipalId, TokenInfo), Failure> {
    let sa = NewServiceAccount {
        id: PrincipalId::from_ulid(ulid(1)),
        org_id: OrgId::default(),
        name: ServiceAccountName::new("deployer").ctx(case)?,
        display: String::new(),
        created_by: ActorRef::system(),
        now: at(T0),
    };
    let p = s
        .create_service_account(&sa, draft(case)?)
        .await
        .ctx(case)?;
    check_eq(case, "kind", &p.kind, &PrincipalKind::ServiceAccount)?;
    let before = rows(s, case).await?;
    let dup = NewServiceAccount {
        id: PrincipalId::from_ulid(ulid(2)),
        ..sa.clone()
    };
    let refused = s.create_service_account(&dup, draft(case)?).await;
    constraint(s, before, refused, "principals_sa_name", case).await?;
    let info = s
        .insert_token(&token(10, sa.id, case)?, draft(case)?)
        .await
        .ctx(case)?;
    let refused = s.insert_token(&token(11, sa.id, case)?, draft(case)?).await;
    constraint(s, before + 1, refused, "tokens_prefix", case).await?;
    let active = s.count_active_tokens(&sa.id, at(T0)).await.ctx(case)?;
    check_eq(case, "active tokens", &active, &1)?;
    Ok((sa.id, info))
}

/// Binds `sa` to a custom role; the same binding again is `Existing` without an outbox row,
/// and the bound role cannot be deleted.
async fn bound_role<S: IdentityRepo + LedgerOutboxRepo>(
    s: &S,
    sa: PrincipalId,
    case: &'static str,
) -> Result<Binding, Failure> {
    let org = OrgId::default();
    let role = Role {
        name: RoleName::new("ops-reader").ctx(case)?,
        description: String::new(),
        permissions: vec![Permission::AgentsRead],
        builtin: false,
    };
    s.put_role(&org, &role, draft(case)?).await.ctx(case)?;
    let bind = |n| NewBinding {
        id: BindingId::from_ulid(ulid(n)),
        org_id: org.clone(),
        role: role.name.clone(),
        scope: Scope::Global,
        subject: subject(sa),
        created_by: ActorRef::system(),
        now: at(T0),
    };
    let first = s.insert_binding(&bind(20), draft(case)?).await.ctx(case)?;
    let BindOutcome::Created(binding) = first else {
        return Err(Failure {
            case,
            detail: format!("first binding: {first:?}"),
        });
    };
    let before = rows(s, case).await?;
    let again = s.insert_binding(&bind(21), draft(case)?).await.ctx(case)?;
    check_eq(
        case,
        "same binding again",
        &again,
        &BindOutcome::Existing(binding.clone()),
    )?;
    check_eq(
        case,
        "outbox after Existing",
        &rows(s, case).await?,
        &before,
    )?;
    let refused = s.delete_role(&org, &role.name, draft(case)?).await;
    constraint(s, before, refused, "role_bindings_role", case).await?;
    Ok(binding)
}

fn subject(sa: PrincipalId) -> BindingSubject {
    BindingSubject::Principal {
        id: sa,
        kind: PrincipalKind::ServiceAccount,
    }
}

async fn service_accounts_and_tokens<S: IdentityRepo + LedgerOutboxRepo>(s: &S) -> Outcome {
    const CASE: &str = "identity_service_accounts_and_tokens";
    let (sa, info) = account_and_token(s, CASE).await?;
    let binding = bound_role(s, sa, CASE).await?;
    let before = rows(s, CASE).await?;
    let deleted = s
        .delete_service_account(&sa, draft(CASE)?)
        .await
        .ctx(CASE)?;
    let disabled = deleted.principal.disabled_at.is_some();
    let got = (deleted.revoked_tokens, deleted.removed_bindings, disabled);
    check_eq(
        CASE,
        "deleted account",
        &got,
        &(vec![info.id], vec![binding.id], true),
    )?;
    check_eq(
        CASE,
        "outbox after delete",
        &rows(s, CASE).await?,
        &(before + 1),
    )?;
    let active = s.count_active_tokens(&sa, at(T0)).await.ctx(CASE)?;
    check_eq(CASE, "active tokens after delete", &active, &0)?;
    let filter = BindingFilter {
        org: OrgId::default(),
        subject: Some(subject(sa)),
        role: None,
        scope: None,
    };
    let left = s.list_bindings(&filter).await.ctx(CASE)?;
    check_eq(CASE, "bindings after delete", &left, &vec![])?;
    // The verify path still finds a revoked token, and must refuse it itself.
    let stored = s
        .find_token_by_prefix(&info.prefix)
        .await
        .ctx(CASE)?
        .ctx(CASE)?;
    check_eq(
        CASE,
        "revoked token found",
        &stored.info.revoked_at.is_some(),
        &true,
    )
}

async fn users_groups_and_slack<S: IdentityRepo + LedgerOutboxRepo>(s: &S) -> Outcome {
    const CASE: &str = "identity_users_groups_and_slack";
    let org = OrgId::default();
    let alice = user(1, "alice", CASE)?;
    let bob = user(2, "bob", CASE)?;
    s.create_user(&alice, draft(CASE)?).await.ctx(CASE)?;
    s.create_user(&bob, draft(CASE)?).await.ctx(CASE)?;
    let found = s
        .find_user_by_oidc(&org, &alice.iss, "alice")
        .await
        .ctx(CASE)?;
    check_eq(CASE, "find by oidc", &found.map(|p| p.id), &Some(alice.id))?;

    let iss = IssuerUrl::new("https://idp.example.com").ctx(CASE)?;
    let groups = vec![
        GroupKey::new(iss.clone(), "a-team").ctx(CASE)?,
        GroupKey::new(iss, "b-team").ctx(CASE)?,
    ];
    let seen = UserSeen {
        at: at(T0 + 5),
        groups: Some(groups.clone()),
    };
    s.touch_user(&alice.id, &seen).await.ctx(CASE)?;
    // A token without a group claim leaves the stored groups.
    s.touch_user(
        &alice.id,
        &UserSeen {
            at: at(T0 + 6),
            groups: None,
        },
    )
    .await
    .ctx(CASE)?;
    let p = s.get_principal(&alice.id).await.ctx(CASE)?.ctx(CASE)?;
    let got = (p.groups, p.groups_observed_at, p.last_seen_at);
    check_eq(
        CASE,
        "after touch_user",
        &got,
        &(groups, Some(at(T0 + 5)), Some(at(T0 + 6))),
    )?;

    slack_links(s, alice.id, bob.id, CASE).await
}

/// A Slack user links to one principal at a time.
async fn slack_links<S: IdentityRepo + LedgerOutboxRepo>(
    s: &S,
    alice: PrincipalId,
    bob: PrincipalId,
    case: &'static str,
) -> Outcome {
    let team = SlackTeamId::new("T0123").ctx(case)?;
    let member = SlackUserId::new("U0456").ctx(case)?;
    s.link_slack(&alice, &team, &member, draft(case)?)
        .await
        .ctx(case)?;
    let linked = s
        .find_by_slack(&team, &member)
        .await
        .ctx(case)?
        .map(|p| p.id);
    check_eq(case, "find by slack", &linked, &Some(alice))?;
    let link = Some((team.clone(), member.clone()));
    check_eq(
        case,
        "slack_link_of",
        &s.slack_link_of(&alice).await.ctx(case)?,
        &link,
    )?;
    check_eq(
        case,
        "bob unlinked",
        &s.slack_link_of(&bob).await.ctx(case)?,
        &None,
    )?;
    let before = rows(s, case).await?;
    let refused = s.link_slack(&bob, &team, &member, draft(case)?).await;
    constraint(s, before, refused, "slack_links_user", case).await?;
    s.unlink_slack(&alice, draft(case)?).await.ctx(case)?;
    check_eq(
        case,
        "after unlink",
        &s.find_by_slack(&team, &member).await.ctx(case)?,
        &None,
    )?;
    check_eq(
        case,
        "link after unlink",
        &s.slack_link_of(&alice).await.ctx(case)?,
        &None,
    )?;
    let again = s.unlink_slack(&alice, draft(case)?).await.err();
    check_eq(case, "unlink twice", &again, &Some(StoreError::NotFound))
}
