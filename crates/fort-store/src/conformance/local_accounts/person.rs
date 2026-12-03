//! One person, one local account (SPA-636, owner decision 2A): the store refuses a second
//! account for a person, and a local account with no person recorded starts and completes no
//! local decision.
use super::super::fixtures::{EXPIRY, approval, challenge, human_unit, world};
use super::{Ctx, DecideRow, LocalStore, OrgId, Outcome, T0, account, active_unit, at, check_eq};
use crate::StoreError;
use crate::repos::{ApprovalRepo, StepUpRepo};
use crate::types::LocalPersonAttestation;
use fort_core::ActorRef;
use fort_core::approval::{StepUpMethod, StepUpVia};
use fort_core::ledger::payload::{EntryBody, IdentityChanged};
use fort_core::local_auth::LocalPerson;

pub(super) async fn run<S: LocalStore>(fresh: &impl AsyncFn() -> S) -> Outcome {
    one_person_one_account(&fresh().await).await?;
    decision_needs_a_person(&fresh().await).await
}

fn person(s: &str, case: &'static str) -> Result<LocalPerson, super::super::Failure> {
    LocalPerson::new(s).ctx(case)
}

fn attestation(account: &super::LocalAccount, person: LocalPerson) -> LocalPersonAttestation {
    LocalPersonAttestation {
        org_id: OrgId::default(),
        principal_id: account.principal_id,
        person,
        by: ActorRef::break_glass(0),
        now: at(T0 + 3),
    }
}

/// The ledger entries written since `before` that are `local_person_attested`.
async fn attested(
    s: &impl LocalStore,
    before: usize,
    case: &'static str,
) -> Result<usize, super::super::Failure> {
    let all = s.pending(500).await.ctx(case)?;
    Ok(all
        .iter()
        .skip(before)
        .filter(|o| {
            matches!(
                o.draft.body(),
                EntryBody::IdentityChanged(IdentityChanged::LocalPersonAttested(_))
            )
        })
        .count())
}

async fn one_person_one_account(s: &impl LocalStore) -> Outcome {
    // contract: APR-003 (SPA-636: one person holds one local account, so two local accounts are
    // never one person counted twice); APR-021
    const CASE: &str = "local_accounts_one_person_one_account";
    let first = s.provision_local(&account(6001)?).await.ctx(CASE)?;
    let before = s.pending(500).await.ctx(CASE)?.len();
    let mut twin = account(6002)?;
    twin.person = first.person.clone();
    check_eq(
        CASE,
        "second account for the same person",
        &s.provision_local(&twin).await.err(),
        &Some(StoreError::Constraint("local_accounts_person")),
    )?;
    let none = s.get_local(&OrgId::default(), &twin.id).await.ctx(CASE)?;
    check_eq(
        CASE,
        "nothing written",
        &none.map(|a| a.principal_id),
        &None,
    )?;
    let after = s.pending(500).await.ctx(CASE)?.len();
    check_eq(CASE, "no ledger entry", &after, &before)?;
    attest_once(s, &first).await
}

async fn attest_once(s: &impl LocalStore, first: &super::LocalAccount) -> Outcome {
    // contract: APR-003 (SPA-636: a person is recorded once, by root, never one another account
    // holds, and never changed)
    const CASE: &str = "local_accounts_attest_once";
    let mut legacy = account(6003)?;
    legacy.person = None;
    let legacy = s.provision_local(&legacy).await.ctx(CASE)?;
    check_eq(CASE, "made with none", &legacy.person, &None)?;
    let taken = first.person.clone().ctx(CASE)?;
    check_eq(
        CASE,
        "attest a person another account holds",
        &s.attest_person(&attestation(&legacy, taken)).await.err(),
        &Some(StoreError::Constraint("local_accounts_person")),
    )?;
    let mut by_admin = attestation(&legacy, person("carol@example.com", CASE)?);
    by_admin.by = ActorRef::principal(first.principal_id);
    check_eq(
        CASE,
        "only root attests",
        &s.attest_person(&by_admin).await.err(),
        &Some(StoreError::Constraint("local_attest_actor")),
    )?;
    let before = s.pending(500).await.ctx(CASE)?.len();
    let carol = person("carol@example.com", CASE)?;
    let done = s
        .attest_person(&attestation(&legacy, carol.clone()))
        .await
        .ctx(CASE)?;
    check_eq(CASE, "attested", &done.person, &Some(carol))?;
    check_eq(CASE, "one entry", &attested(s, before, CASE).await?, &1)?;
    check_eq(
        CASE,
        "a person is never changed",
        &s.attest_person(&attestation(&legacy, person("dave@example.com", CASE)?))
            .await
            .err(),
        &Some(StoreError::Conflict),
    )?;
    let mut unknown = attestation(&legacy, person("erin@example.com", CASE)?);
    unknown.principal_id = account(6009)?.id;
    check_eq(
        CASE,
        "no such account",
        &s.attest_person(&unknown).await.err(),
        &Some(StoreError::NotFound),
    )
}

async fn decision_needs_a_person(store: &impl LocalStore) -> Outcome {
    // contract: APR-003 (SPA-636: a local account whose person is not recorded can neither start
    // nor complete a local decision, so it cannot stand in for a second person)
    const CASE: &str = "local_decision_needs_a_person";
    let w0 = world(store, false, CASE).await?;
    let ask = approval(&w0, 7300, 1, CASE)?;
    let _ = ApprovalRepo::open(store, &ask, &[]).await.ctx(CASE)?;
    let mut unit = account(6101)?;
    unit.person = None;
    let held = active_unit(store, &unit, 6101).await?;
    let mut chal = challenge(&ask, held.principal_id, 7301, 9, EXPIRY, CASE)?;
    chal.method = StepUpMethod::LocalPassword;
    chal.local_credential_epoch = Some(held.credential_epoch);
    check_eq(
        CASE,
        "no local challenge without a person",
        &StepUpRepo::create(store, &chal, 3).await.err(),
        &Some(StoreError::Constraint("local_person_unrecorded")),
    )?;
    let mut decide = human_unit(
        &ask,
        &w0,
        held.principal_id,
        Some((chal.id, Some(9))),
        7302,
        CASE,
    )?;
    decide.via = StepUpVia::LocalPassword;
    decide.local_credential_epoch = Some(held.credential_epoch);
    decide.step_up_ref = format!("local_password:{}:{}", chal.id, held.credential_epoch.get());
    check_eq(
        CASE,
        "no local decision without a person",
        &store.decide_and_grant(&decide).await.ctx(CASE)?,
        &DecideRow::CredentialChanged,
    )?;
    let (_, decided) = ApprovalRepo::get(store, ask.id)
        .await
        .ctx(CASE)?
        .ctx(CASE)?;
    check_eq(CASE, "nothing recorded", &decided.len(), &0)?;
    store
        .attest_person(&attestation(&held, person("frank@example.com", CASE)?))
        .await
        .ctx(CASE)?;
    StepUpRepo::create(store, &chal, 3).await.ctx(CASE)?;
    Ok(())
}
