//! `ApplyStepUpRepo` (AUTH-019, design/03 §3.18): the cap, completion with its evidence and its
//! one outbox row, the binding checks, single use, and the ends of a challenge. The cases that
//! change a stored row in place (tamper, reopen) need the backend and live in the SQLite and
//! fake tests, not here.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::cognitive_complexity,
    reason = "conformance cases read as a script: one setup, one assertion per line"
)]

use std::time::Duration;

use fort_core::approval::{ChallengeState, StepUpMethod};
use fort_core::identity::{IssuerName, IssuerUrl};
use fort_core::ledger::LedgerDraft;
use fort_core::stepup::{ApplyPurpose, StepUpEvidence, StepUpProof};
use fort_core::{ActorRef, BundleHash, ChallengeId, OrgId, PrincipalId};
use sha2::{Digest, Sha256};

use super::fixtures::{T0, at, draft, ulid};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{ApplyStepUpRepo, IdentityRepo, LedgerOutboxRepo};
use crate::types::{ApplyKey, ApplyStepUp, NewUser};

/// What the suite needs.
pub trait ApplyStepUpStore: ApplyStepUpRepo + IdentityRepo + LedgerOutboxRepo {}
impl<T: ApplyStepUpRepo + IdentityRepo + LedgerOutboxRepo> ApplyStepUpStore for T {}

/// The proof lifetime the cases use.
pub const TTL: Duration = Duration::from_mins(5);

/// Runs every case, each on a fresh store.
pub async fn run<S: ApplyStepUpStore>(fresh: impl AsyncFn() -> S) -> Outcome {
    cap_and_open_count(&fresh().await).await?;
    completion_keeps_evidence(&fresh().await).await?;
    completion_refusals_write_nothing(&fresh().await).await?;
    swap_matrix(&fresh().await).await?;
    single_use(&fresh().await).await?;
    ends_and_purge(&fresh().await).await?;
    verify_binding_catches_changes(&fresh().await).await
}

/// A principal `n`.
pub async fn principal<S: ApplyStepUpStore>(
    s: &S,
    n: u128,
    case: &'static str,
) -> Result<PrincipalId, Failure> {
    let id = PrincipalId::from_ulid(ulid(900 + n));
    let user = NewUser {
        id,
        org_id: OrgId::default(),
        iss: IssuerUrl::new("https://idp.example.com").ctx(case)?,
        sub: format!("user{n}"),
        display: format!("User {n}"),
        placeholder: false,
        created_by: ActorRef::system(),
        now: at(T0),
    };
    s.create_user(&user, draft(case)?).await.ctx(case)?;
    Ok(id)
}

fn summary() -> String {
    r#"{"base_ir_hash":"11","new_ir_hash":"22","requirements":["policy:apply@global"],"widenings":[{"d_code":"D101","detail":"adds an allow","scope":"proj","subject":"proj/worker"}]}"#.to_owned()
}

/// A waiting challenge `n` of `who`, begun by `challenger`, bound to bundle 1 on base 2 and the
/// digest of `summary()`.
pub fn row(
    n: u128,
    who: PrincipalId,
    purpose: ApplyPurpose,
    challenger: &ActorRef,
    expires: i64,
    case: &'static str,
) -> Result<ApplyStepUp, Failure> {
    let summary_json = summary();
    let widening_digest: [u8; 32] = Sha256::digest(summary_json.as_bytes()).into();
    let id = ChallengeId::from_ulid(ulid(n));
    let mut r = ApplyStepUp {
        id,
        purpose,
        challenger: challenger.clone(),
        principal_id: who,
        bundle_hash: BundleHash::from_bytes([1; 32]),
        base_hash: Some(BundleHash::from_bytes([2; 32])),
        widening_digest,
        summary_json,
        binding_digest: fort_core::approval::BindingDigest::from_bytes([0; 32]),
        nonce: "n".repeat(43),
        method: StepUpMethod::OidcDevice {
            issuer: IssuerName::new("corp").ctx(case)?,
        },
        local_credential_epoch: None,
        state: ChallengeState::Waiting,
        failure: None,
        evidence: None,
        created_at: at(T0),
        expires_at: at(expires),
        completed_at: None,
        valid_until: None,
        consumed_at: None,
        consumed_by_apply: None,
    };
    r.binding_digest = r.binding().challenge_binding(id);
    Ok(r)
}

/// The proof of the IdP for `r`, as `OidcStepUp::await_proof` would return it.
pub fn proof(r: &ApplyStepUp, case: &'static str) -> Result<StepUpProof, Failure> {
    Ok(StepUpProof {
        challenge: Some(r.id),
        method: r.method.clone(),
        principal: r.principal_id,
        binding_digest: r.binding_digest,
        verified_at: at(T0 + 1_000),
        auth_time: Some(at(T0 + 500)),
        groups: Vec::new(),
        evidence: StepUpEvidence::Oidc {
            issuer: IssuerUrl::new("https://idp.example.com").ctx(case)?,
            subject: "user0".to_owned(),
            id_token_sha256: [7; 32],
            nonce_echoed: true,
            acr: None,
        },
    })
}

/// The lookup key of `r`'s own bound values.
pub fn key(r: &ApplyStepUp) -> ApplyKey {
    ApplyKey {
        purpose: r.purpose,
        bundle_hash: r.bundle_hash,
        base_hash: r.base_hash,
        widening_digest: r.widening_digest,
        principal: (r.purpose == ApplyPurpose::Apply).then_some(r.principal_id),
    }
}

async fn outbox_len<S: ApplyStepUpStore>(s: &S, case: &'static str) -> Result<usize, Failure> {
    Ok(s.pending(500).await.ctx(case)?.len())
}

async fn outbox_drafts<S: ApplyStepUpStore>(
    s: &S,
    case: &'static str,
) -> Result<Vec<LedgerDraft>, Failure> {
    Ok(s.pending(500)
        .await
        .ctx(case)?
        .into_iter()
        .map(|i| i.draft)
        .collect())
}

/// The cap counts the challenger, ignores expired rows and other challengers.
async fn cap_and_open_count<S: ApplyStepUpStore>(s: &S) -> Outcome {
    const CASE: &str = "apply_step_up_cap_and_open_count";
    let (p, q) = (principal(s, 0, CASE).await?, principal(s, 1, CASE).await?);
    let (a, b) = (ActorRef::principal(p), ActorRef::principal(q));
    for n in 1..=3 {
        s.create(&row(n, p, ApplyPurpose::Apply, &a, T0 + 60_000, CASE)?, 3)
            .await
            .ctx(CASE)?;
    }
    check_eq(CASE, "open", &s.open_count(&a, at(T0)).await.ctx(CASE)?, &3)?;
    let fourth = row(4, p, ApplyPurpose::Apply, &a, T0 + 60_000, CASE)?;
    check_eq(
        CASE,
        "fourth",
        &s.create(&fourth, 3).await.err(),
        &Some(StoreError::Constraint("step_up_open")),
    )?;
    // Another challenger has its own slots, and the same id cannot be created twice.
    let other = row(5, q, ApplyPurpose::Apply, &b, T0 + 60_000, CASE)?;
    s.create(&other, 3).await.ctx(CASE)?;
    check_eq(
        CASE,
        "duplicate id",
        &s.create(&other, 3).await.err(),
        &Some(StoreError::Constraint("apply_step_ups_pkey")),
    )?;
    // Rows past their expiry do not count, whether or not a sweep has marked them.
    check_eq(
        CASE,
        "open later",
        &s.open_count(&a, at(T0 + 61_000)).await.ctx(CASE)?,
        &0,
    )?;
    let late = ApplyStepUp {
        created_at: at(T0 + 61_000),
        expires_at: at(T0 + 120_000),
        ..row(6, p, ApplyPurpose::Apply, &a, T0 + 120_000, CASE)?
    };
    s.create(&late, 3).await.ctx(CASE)?;
    // A row for a principal that does not exist is refused.
    let ghost = ApplyStepUp {
        principal_id: PrincipalId::from_ulid(ulid(999)),
        ..row(7, p, ApplyPurpose::Apply, &b, T0 + 60_000, CASE)?
    };
    let ghost = ApplyStepUp {
        binding_digest: ghost.binding().challenge_binding(ghost.id),
        ..ghost
    };
    check_eq(
        CASE,
        "no such principal",
        &s.create(&ghost, 3).await.err(),
        &Some(StoreError::Constraint("apply_step_ups_principal")),
    )
}

/// A completed row keeps the verified evidence; a pre-approval also writes one ledger row, an
/// apply proof none.
async fn completion_keeps_evidence<S: ApplyStepUpStore>(s: &S) -> Outcome {
    const CASE: &str = "auth_019_completed_row_keeps_the_verified_evidence";
    let p = principal(s, 0, CASE).await?;
    let who = ActorRef::principal(p);
    let apply = row(1, p, ApplyPurpose::Apply, &who, T0 + 60_000, CASE)?;
    let pre = row(2, p, ApplyPurpose::Preapprove, &who, T0 + 60_000, CASE)?;
    s.create(&apply, 3).await.ctx(CASE)?;
    s.create(&pre, 3).await.ctx(CASE)?;
    let before = outbox_len(s, CASE).await?;
    let now = at(T0 + 5_000);
    let done = s
        .complete(apply.id, &proof(&apply, CASE)?, TTL, now)
        .await
        .ctx(CASE)?;
    check_eq(CASE, "state", &done.state, &ChallengeState::Completed)?;
    check_eq(
        CASE,
        "valid_until",
        &done.valid_until,
        &Some(at(T0 + 305_000)),
    )?;
    check_eq(CASE, "completed_at", &done.completed_at, &Some(now))?;
    check_eq(
        CASE,
        "apply: no ledger row",
        &outbox_len(s, CASE).await?,
        &before,
    )?;
    let read = s.get(apply.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(CASE, "read back", &read, &done)?;
    let ev = read.evidence.ctx(CASE)?;
    check_eq(
        CASE,
        "issuer",
        &ev.idp_iss.as_deref(),
        &Some("https://idp.example.com"),
    )?;
    check_eq(CASE, "token hash", &ev.id_token_sha256, &Some([7; 32]))?;
    check_eq(CASE, "auth_time", &ev.auth_time, &Some(at(T0 + 500)))?;
    s.complete(pre.id, &proof(&pre, CASE)?, TTL, now)
        .await
        .ctx(CASE)?;
    let drafts = outbox_drafts(s, CASE).await?;
    check_eq(
        CASE,
        "preapproval: one ledger row",
        &drafts.len(),
        &(before + 1),
    )?;
    let last = drafts.last().ctx(CASE)?;
    check_eq(CASE, "kind", &last.kind().as_str(), &"bundle_preapproved")
}

/// A refused completion changes nothing and writes no ledger row.
async fn completion_refusals_write_nothing<S: ApplyStepUpStore>(s: &S) -> Outcome {
    const CASE: &str = "apply_step_up_completion_refusals";
    let p = principal(s, 0, CASE).await?;
    let q = principal(s, 1, CASE).await?;
    let who = ActorRef::principal(p);
    let r = row(1, p, ApplyPurpose::Preapprove, &who, T0 + 60_000, CASE)?;
    s.create(&r, 3).await.ctx(CASE)?;
    let before = outbox_len(s, CASE).await?;
    let now = at(T0 + 5_000);
    let good = proof(&r, CASE)?;
    let bad_digest = StepUpProof {
        binding_digest: fort_core::approval::BindingDigest::from_bytes([9; 32]),
        ..good.clone()
    };
    let bad_who = StepUpProof {
        principal: q,
        ..good.clone()
    };
    let bad_challenge = StepUpProof {
        challenge: Some(ChallengeId::from_ulid(ulid(77))),
        ..good.clone()
    };
    let mismatch = Some(StoreError::Constraint("binding_mismatch"));
    for (what, p) in [
        ("digest", &bad_digest),
        ("principal", &bad_who),
        ("challenge", &bad_challenge),
    ] {
        check_eq(
            CASE,
            what,
            &s.complete(r.id, p, TTL, now).await.err(),
            &mismatch,
        )?;
    }
    check_eq(
        CASE,
        "past its expiry",
        &s.complete(r.id, &good, TTL, at(T0 + 60_000)).await.err(),
        &Some(StoreError::Conflict),
    )?;
    check_eq(
        CASE,
        "unknown",
        &s.complete(ChallengeId::from_ulid(ulid(88)), &good, TTL, now)
            .await
            .err(),
        &Some(StoreError::NotFound),
    )?;
    let after = s.get(r.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(
        CASE,
        "still waiting",
        &after.state,
        &ChallengeState::Waiting,
    )?;
    check_eq(CASE, "no evidence", &after.evidence, &None)?;
    check_eq(CASE, "no ledger row", &outbox_len(s, CASE).await?, &before)?;
    // Not waiting any more: Conflict.
    s.cancel(r.id, now).await.ctx(CASE)?;
    check_eq(
        CASE,
        "cancelled",
        &s.complete(r.id, &good, TTL, now).await.err(),
        &Some(StoreError::Conflict),
    )
}

pub mod local;
mod proofs;
use proofs::{ends_and_purge, verify_binding_catches_changes};
pub use proofs::{single_use, swap_matrix};
