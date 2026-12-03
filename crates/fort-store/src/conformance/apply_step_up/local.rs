//! `ApplyStepUpRepo` with a local approver (M08h5, AUTH-019): a local-password row is begun for
//! an active account at its credential epoch, completed and spent only while the account is
//! still there, and never mixed with an OIDC proof. Identical for SQLite and `FakeStore`.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    reason = "conformance cases read as a script: one setup, one assertion per line"
)]

use fort_core::approval::{ChallengeState, StepUpMethod};
use fort_core::ledger::payload::{EntryBody, StepUpRecordMethod};
use fort_core::ledger::{Actor, Via};
use fort_core::local_auth::CredentialEpoch;
use fort_core::runtime::ApplyId;
use fort_core::stepup::{ApplyPurpose, StepUpEvidence, StepUpProof};
use fort_core::{ActorRef, ChallengeId, PrincipalId};

use super::super::fixtures::{T0, at, draft, ulid};
use super::super::local_accounts::{account, guard};
use super::{ApplyStepUpStore, TTL, key, principal, proof, row};
use crate::conformance::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::LocalAccountRepo;
use crate::types::{
    ApplyStepUp, LocalAccount, LocalDelivery, LocalPasswordActivation, LocalTemporaryExchange,
    LocalTemporaryReset, PhcHash, SetupTicketHash,
};

/// What the local cases need.
pub trait ApplyLocalStore: ApplyStepUpStore + LocalAccountRepo {}
impl<T: ApplyStepUpStore + LocalAccountRepo> ApplyLocalStore for T {}

/// Runs every local case, each on a fresh store.
pub async fn run<S: ApplyLocalStore>(fresh: impl AsyncFn() -> S) -> Outcome {
    local_row_completes_and_is_spent_at_its_epoch(&fresh().await).await?;
    local_row_voided_by_reset_disable_or_revoke(&fresh().await).await?;
    revoked_newer_row_does_not_shadow_an_older_one(&fresh().await).await?;
    proof_method_and_epoch_must_match_the_row(&fresh().await).await?;
    mismatched_method_and_epoch_are_refused_at_create(&fresh().await).await
}

/// An active local account `n` (epoch 2) the way the install provisions one.
pub async fn active_local<S: ApplyLocalStore>(
    s: &S,
    n: u128,
    case: &'static str,
) -> Result<LocalAccount, Failure> {
    let made = s.provision_local(&account(7000 + n)?).await.ctx(case)?;
    let made = s
        .activate_delivery(&LocalDelivery {
            guard: guard(&made),
        })
        .await
        .ctx(case)?;
    let ticket = SetupTicketHash([200 + u8::try_from(n % 50).ctx(case)?; 32]);
    s.exchange_temporary(&LocalTemporaryExchange {
        guard: guard(&made),
        ticket_hash: ticket,
        expires_at: at(T0 + 600_000),
    })
    .await
    .ctx(case)?;
    s.activate_password(&LocalPasswordActivation {
        guard: guard(&made),
        ticket_hash: ticket,
        phc_hash: PhcHash("permanent-verifier".into()),
        pepper_id: made.pepper_id.clone(),
    })
    .await
    .ctx(case)
}

/// A waiting pre-approval `n` begun by `challenger` for the local approver `who` at `epoch`.
pub fn local_row(
    n: u128,
    who: PrincipalId,
    epoch: CredentialEpoch,
    challenger: &ActorRef,
    case: &'static str,
) -> Result<ApplyStepUp, Failure> {
    let mut r = row(
        n,
        who,
        ApplyPurpose::Preapprove,
        challenger,
        T0 + 600_000,
        case,
    )?;
    r.method = StepUpMethod::LocalPassword;
    r.local_credential_epoch = Some(epoch);
    // The binding is the same four values plus the approver; the epoch is a guard, not part of it.
    r.binding_digest = r.binding().challenge_binding(r.id);
    Ok(r)
}

/// The proof of the approver's password for `r`, as `LocalChallengeProvider::verify_from` returns it.
pub fn local_proof(r: &ApplyStepUp, epoch: CredentialEpoch) -> StepUpProof {
    StepUpProof {
        challenge: Some(r.id),
        method: StepUpMethod::LocalPassword,
        principal: r.principal_id,
        binding_digest: r.binding_digest,
        verified_at: at(T0 + 1_000),
        auth_time: None,
        groups: Vec::new(),
        evidence: StepUpEvidence::LocalPassword {
            credential_epoch: epoch,
        },
    }
}

fn bad_proof(r: &ApplyStepUp) -> Result<StepUpProof, Failure> {
    // An OIDC proof for the row's binding and challenge.
    Ok(StepUpProof {
        method: StepUpMethod::OidcDevice {
            issuer: fort_core::identity::IssuerName::new("corp").ctx("local_bad_proof")?,
        },
        ..proof(r, "local_bad_proof")?
    })
}

async fn challenger<S: ApplyLocalStore>(s: &S, case: &'static str) -> Result<ActorRef, Failure> {
    Ok(ActorRef::principal(principal(s, 0, case).await?))
}

/// A local row completes at the epoch it was begun against, writes `bundle_preapproved` as a
/// local-password pre-approval (no issuer, no `auth_time`), and is spent once.
async fn local_row_completes_and_is_spent_at_its_epoch<S: ApplyLocalStore>(s: &S) -> Outcome {
    const CASE: &str = "auth_019_local_row_completes_and_is_spent_at_its_epoch";
    let by = challenger(s, CASE).await?;
    let who = active_local(s, 1, CASE).await?;
    let r = local_row(1, who.principal_id, who.credential_epoch, &by, CASE)?;
    s.create(&r, 3).await.ctx(CASE)?;
    let before = s.pending(500).await.ctx(CASE)?.len();
    let done = s
        .complete(
            r.id,
            &local_proof(&r, who.credential_epoch),
            TTL,
            at(T0 + 5_000),
        )
        .await
        .ctx(CASE)?;
    check_eq(CASE, "state", &done.state, &ChallengeState::Completed)?;
    let ev = done.evidence.clone().ctx(CASE)?;
    check_eq(CASE, "method", &ev.method.as_str(), &"local_password")?;
    check_eq(CASE, "no issuer", &ev.idp_iss, &None)?;
    check_eq(CASE, "no auth_time", &ev.auth_time, &None)?;
    check_eq(CASE, "no token hash", &ev.id_token_sha256, &None)?;
    check_eq(
        CASE,
        "step_up_ref",
        &ev.step_up_ref,
        &format!("local_password:{}:{}", r.id, who.credential_epoch.get()),
    )?;
    check_eq(
        CASE,
        "read back",
        &s.get(r.id).await.ctx(CASE)?.ctx(CASE)?,
        &done,
    )?;
    // One ledger row, a local-password pre-approval by the approver, never an OIDC sign-in.
    let drafts: Vec<_> = s
        .pending(500)
        .await
        .ctx(CASE)?
        .into_iter()
        .map(|i| i.draft)
        .collect();
    check_eq(CASE, "one outbox row", &drafts.len(), &(before + 1))?;
    let last = drafts.last().ctx(CASE)?;
    let EntryBody::BundlePreapproved(p) = last.body() else {
        return Err(Failure {
            case: CASE,
            detail: "not bundle_preapproved".to_owned(),
        });
    };
    check_eq(
        CASE,
        "ledger method",
        &p.method,
        &StepUpRecordMethod::LocalPassword,
    )?;
    check_eq(CASE, "ledger idp_iss", &p.idp_iss, &None)?;
    check_eq(CASE, "ledger auth_time", &p.auth_time, &None)?;
    check_eq(CASE, "ledger by", &p.by, &who.principal_id)?;
    let Actor::Principal { via, .. } = last.actor() else {
        return Err(Failure {
            case: CASE,
            detail: "actor is not a principal".to_owned(),
        });
    };
    check_eq(CASE, "ledger via", via, &Via::LocalPassword)?;
    // Found by the pre-approval key, spent exactly once at the same epoch.
    let k = key(&r);
    let found = s.find_valid(&k, at(T0 + 6_000)).await.ctx(CASE)?;
    check_eq(CASE, "found", &found.map(|f| f.id), &Some(r.id))?;
    let apply = ApplyId::from_ulid(ulid(90));
    s.consume(r.id, &k, apply, at(T0 + 7_000)).await.ctx(CASE)?;
    check_eq(
        CASE,
        "second spend",
        &s.consume(r.id, &k, apply, at(T0 + 8_000)).await.err(),
        &Some(StoreError::Conflict),
    )
}

/// A reset, a disable (even one undone) or a revoke after the challenge began: `complete` is
/// refused before the proof is stored, and a completed pre-approval is refused at spend. Nothing
/// is written by a refusal.
async fn local_row_voided_by_reset_disable_or_revoke<S: ApplyLocalStore>(s: &S) -> Outcome {
    const CASE: &str = "auth_019_local_proof_void_after_reset_or_disable";
    let by = challenger(s, CASE).await?;

    // Before complete: a password reset moves the epoch.
    let a = active_local(s, 2, CASE).await?;
    let r = local_row(2, a.principal_id, a.credential_epoch, &by, CASE)?;
    s.create(&r, 3).await.ctx(CASE)?;
    s.reset_temporary(&LocalTemporaryReset {
        guard: guard(&a),
        phc_hash: PhcHash("reset-verifier".into()),
        pepper_id: a.pepper_id.clone(),
        expires_at: at(T0 + 86_400_000),
    })
    .await
    .ctx(CASE)?;
    let outbox = s.pending(500).await.ctx(CASE)?.len();
    check_eq(
        CASE,
        "complete after a reset",
        &s.complete(
            r.id,
            &local_proof(&r, a.credential_epoch),
            TTL,
            at(T0 + 5_000),
        )
        .await
        .err(),
        &Some(StoreError::Conflict),
    )?;
    check_eq(
        CASE,
        "still waiting",
        &s.get(r.id).await.ctx(CASE)?.ctx(CASE)?.state,
        &ChallengeState::Waiting,
    )?;
    check_eq(
        CASE,
        "no ledger row",
        &s.pending(500).await.ctx(CASE)?.len(),
        &outbox,
    )?;

    // Between complete and spend: a disable, then a re-enable at the same epoch is still a
    // disable that happened, but the epoch is what the row guards; a disable that stays voids it.
    let b = active_local(s, 3, CASE).await?;
    let r = local_row(3, b.principal_id, b.credential_epoch, &by, CASE)?;
    s.create(&r, 3).await.ctx(CASE)?;
    s.complete(
        r.id,
        &local_proof(&r, b.credential_epoch),
        TTL,
        at(T0 + 5_000),
    )
    .await
    .ctx(CASE)?;
    s.set_disabled(&b.principal_id, true, at(T0 + 6_000), draft(CASE)?)
        .await
        .ctx(CASE)?;
    let apply = ApplyId::from_ulid(ulid(91));
    check_eq(
        CASE,
        "spend while disabled",
        &s.consume(r.id, &key(&r), apply, at(T0 + 7_000)).await.err(),
        &Some(StoreError::Constraint("local_epoch")),
    )?;
    check_eq(
        CASE,
        "left unspent",
        &s.get(r.id).await.ctx(CASE)?.ctx(CASE)?.consumed_at,
        &None,
    )?;

    // Between complete and spend: a password reset moves the epoch.
    let c = active_local(s, 4, CASE).await?;
    let r = local_row(4, c.principal_id, c.credential_epoch, &by, CASE)?;
    s.create(&r, 3).await.ctx(CASE)?;
    s.complete(
        r.id,
        &local_proof(&r, c.credential_epoch),
        TTL,
        at(T0 + 5_000),
    )
    .await
    .ctx(CASE)?;
    s.reset_temporary(&LocalTemporaryReset {
        guard: guard(&c),
        phc_hash: PhcHash("reset-verifier".into()),
        pepper_id: c.pepper_id.clone(),
        expires_at: at(T0 + 86_400_000),
    })
    .await
    .ctx(CASE)?;
    check_eq(
        CASE,
        "spend after a reset",
        &s.consume(r.id, &key(&r), apply, at(T0 + 7_000)).await.err(),
        &Some(StoreError::Constraint("local_epoch")),
    )?;
    Ok(())
}

/// A proof completes only a row of its own method and, for a local one, its own epoch: an OIDC
/// proof cannot complete a local row, a local proof cannot complete an OIDC row, and a local
/// proof at another epoch cannot complete a local row.
async fn proof_method_and_epoch_must_match_the_row<S: ApplyLocalStore>(s: &S) -> Outcome {
    const CASE: &str = "auth_019_local_proof_cannot_complete_an_oidc_row_and_back";
    let by = challenger(s, CASE).await?;
    let a = active_local(s, 5, CASE).await?;
    let local = local_row(5, a.principal_id, a.credential_epoch, &by, CASE)?;
    s.create(&local, 3).await.ctx(CASE)?;
    let mismatch = Some(StoreError::Constraint("binding_mismatch"));
    check_eq(
        CASE,
        "an OIDC proof on a local row",
        &s.complete(local.id, &bad_proof(&local)?, TTL, at(T0 + 5_000))
            .await
            .err(),
        &mismatch,
    )?;
    let other = CredentialEpoch::new(a.credential_epoch.get() + 1).ctx(CASE)?;
    check_eq(
        CASE,
        "a local proof at another epoch",
        &s.complete(local.id, &local_proof(&local, other), TTL, at(T0 + 5_000))
            .await
            .err(),
        &mismatch,
    )?;
    // The OIDC human (a different principal kind) has an OIDC row: a local proof cannot finish it.
    let h = principal(s, 9, CASE).await?;
    let oidc = row(6, h, ApplyPurpose::Preapprove, &by, T0 + 600_000, CASE)?;
    s.create(&oidc, 3).await.ctx(CASE)?;
    check_eq(
        CASE,
        "a local proof on an OIDC row",
        &s.complete(
            oidc.id,
            &local_proof(&oidc, a.credential_epoch),
            TTL,
            at(T0 + 5_000),
        )
        .await
        .err(),
        &mismatch,
    )?;
    // Neither row moved.
    for id in [local.id, oidc.id] {
        check_eq(
            CASE,
            "still waiting",
            &s.get(id).await.ctx(CASE)?.ctx(CASE)?.state,
            &ChallengeState::Waiting,
        )?;
    }
    Ok(())
}

/// A row whose method and epoch disagree is refused, and so is a local row for an account that is
/// not active at its epoch, or an OIDC row that names a local user.
async fn mismatched_method_and_epoch_are_refused_at_create<S: ApplyLocalStore>(s: &S) -> Outcome {
    const CASE: &str = "auth_019_local_apply_row_method_and_epoch_agree";
    let by = challenger(s, CASE).await?;
    let a = active_local(s, 6, CASE).await?;
    let h = principal(s, 8, CASE).await?;
    let want = Some(StoreError::Constraint("local_apply_epoch"));

    let mut no_epoch = local_row(7, a.principal_id, a.credential_epoch, &by, CASE)?;
    no_epoch.local_credential_epoch = None;
    check_eq(
        CASE,
        "local with no epoch",
        &s.create(&no_epoch, 3).await.err(),
        &want,
    )?;

    let mut stray = row(8, h, ApplyPurpose::Preapprove, &by, T0 + 600_000, CASE)?;
    stray.local_credential_epoch = Some(a.credential_epoch);
    check_eq(
        CASE,
        "OIDC with an epoch",
        &s.create(&stray, 3).await.err(),
        &want,
    )?;

    let old = CredentialEpoch::new(1).ctx(CASE)?;
    let stale = local_row(9, a.principal_id, old, &by, CASE)?;
    check_eq(
        CASE,
        "an epoch the account is not at",
        &s.create(&stale, 3).await.err(),
        &Some(StoreError::Conflict),
    )?;

    // An OIDC row never names a local user: a local person approves only with their password.
    let names_local = row(
        10,
        a.principal_id,
        ApplyPurpose::Preapprove,
        &by,
        T0 + 600_000,
        CASE,
    )?;
    check_eq(
        CASE,
        "an OIDC row naming a local user",
        &s.create(&names_local, 3).await.err(),
        &Some(StoreError::Constraint("local_method_required")),
    )?;
    check_eq(
        CASE,
        "nothing was created",
        &s.get(ChallengeId::from_ulid(ulid(7))).await.ctx(CASE)?,
        &None,
    )
}

/// Two people pre-approve the same change; the newer approver is then reset (or disabled). The
/// lookup passes over the newer row to the older one that is still good, and finds nothing once
/// both are revoked.
async fn revoked_newer_row_does_not_shadow_an_older_one<S: ApplyLocalStore>(s: &S) -> Outcome {
    const CASE: &str = "auth_019_revoked_newer_local_row_does_not_shadow_an_older_one";
    let by = challenger(s, CASE).await?;
    let (old, new) = (
        active_local(s, 8, CASE).await?,
        active_local(s, 9, CASE).await?,
    );
    let first = local_row(11, old.principal_id, old.credential_epoch, &by, CASE)?;
    let second = local_row(12, new.principal_id, new.credential_epoch, &by, CASE)?;
    for (r, who, at_ms) in [(&first, &old, 5_000), (&second, &new, 6_000)] {
        s.create(r, 3).await.ctx(CASE)?;
        s.complete(
            r.id,
            &local_proof(r, who.credential_epoch),
            TTL,
            at(T0 + at_ms),
        )
        .await
        .ctx(CASE)?;
    }
    let k = key(&first);
    check_eq(
        CASE,
        "the newer is found first",
        &s.find_valid(&k, at(T0 + 7_000))
            .await
            .ctx(CASE)?
            .map(|f| f.id),
        &Some(second.id),
    )?;
    s.set_disabled(&new.principal_id, true, at(T0 + 8_000), draft(CASE)?)
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "the older still good",
        &s.find_valid(&k, at(T0 + 9_000))
            .await
            .ctx(CASE)?
            .map(|f| f.id),
        &Some(first.id),
    )?;
    s.reset_temporary(&LocalTemporaryReset {
        guard: guard(&old),
        phc_hash: PhcHash("reset-verifier".into()),
        pepper_id: old.pepper_id.clone(),
        expires_at: at(T0 + 86_400_000),
    })
    .await
    .ctx(CASE)?;
    check_eq(
        CASE,
        "both revoked",
        &s.find_valid(&k, at(T0 + 10_000))
            .await
            .ctx(CASE)?
            .map(|f| f.id),
        &None,
    )
}
