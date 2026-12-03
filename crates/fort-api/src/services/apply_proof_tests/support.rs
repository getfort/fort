//! How a test gets a real apply step-up proof (API-013). `with_proof` is what `World::call_as`
//! and `spawn_call` run on every `ApplyBundle` request: it compiles and diffs the bundle with
//! the service's own functions and, for a widening apply, creates and completes an `APPLY` row of
//! the calling test principal through the fake repository, so the service then checks, spends
//! and records it exactly as it would a real one. A request that does not widen, a dry run and
//! one that already names a proof pass unchanged.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use fort_core::approval::{BindingDigest, StepUpMethod};
use fort_core::identity::{CallerPrincipal, IssuerName, IssuerUrl};
use fort_core::policy_ir::ProjectName;
use fort_core::stepup::{ApplyBinding, ApplyPurpose, StepUpEvidence, StepUpProof};
use fort_core::{ActorRef, ChallengeId};
use fort_proto::v1::ApplyBundleRequest;
use fort_store::types::{ApplyKey, ApplyStepUp, NewUser};
use fort_warden_policy::{BundleSource, canonical_bundle, diff};

use crate::authz::test_support::caller;
use crate::services::apply::project_ids;
use crate::services::apply_changes::empty_ir;
use crate::services::apply_rbac::requirements;
use crate::services::apply_stepup_snapshot::{Snapshot, for_apply};
use crate::services::policy::{active, compile_tar};
use crate::services::state::Services;
use crate::services::test_world::system_draft;

/// How long a test proof lives.
const TTL: Duration = Duration::from_mins(5);

/// What a proof for `r` binds, from the service's own functions; `None` when `r` needs no proof
/// (it does not compile, does not widen, changes nothing, or is a dry run).
pub(crate) async fn binding(s: &Services, r: &ApplyBundleRequest) -> Option<(Snapshot, ApplyKey)> {
    if r.dry_run {
        return None;
    }
    let tar = r.bundle.as_ref()?.archive.clone();
    let current = active(s).await.ok()?;
    let active_ir = current.as_ref().map(|(_, _, ir)| ir);
    let compiled = compile_tar(s, active_ir, tar).await.ok()?.ok()?;
    let candidate = &compiled.ir;
    let empty = empty_ir(candidate);
    let from = active_ir.unwrap_or(&empty);
    let report = diff(from, candidate);
    let base = current.as_ref().map(|(a, _, _)| a.bundle_hash);
    if report.widenings == 0 || base == Some(candidate.bundle_hash) {
        return None;
    }
    let files = |tar: Option<Vec<u8>>| {
        tar.map(|t| canonical_bundle(&BundleSource::Tar(t)).unwrap().files)
            .unwrap_or_default()
    };
    let old = files(current.as_ref().map(|(_, b, _)| b.source_tar.clone()));
    let new = files(Some(compiled.tar.clone()));
    let names = from.projects.keys().chain(candidate.projects.keys());
    let ids = project_ids(s, names).await.ok()?;
    let reqs = requirements(&old, &new, from, candidate, &|n: &ProjectName| {
        ids.get(n).copied()
    });
    let snapshot = for_apply(&report, &reqs, active_ir, candidate).ok()?;
    let key = ApplyKey {
        purpose: ApplyPurpose::Apply,
        bundle_hash: candidate.bundle_hash,
        base_hash: base,
        widening_digest: snapshot.digest,
        principal: None,
    };
    Some((snapshot, key))
}

/// A completed challenge of `purpose` for principal `who`, bound to `snapshot` and `key`,
/// confirmed through the fake repository; the row's id.
pub(crate) async fn complete(
    s: &Services,
    who: fort_core::PrincipalId,
    purpose: ApplyPurpose,
    snapshot: &Snapshot,
    key: &ApplyKey,
) -> ChallengeId {
    complete_for(s, who, purpose, snapshot, key, TTL).await
}

/// [`complete`], with a proof that lives `ttl`.
pub(crate) async fn complete_for(
    s: &Services,
    who: fort_core::PrincipalId,
    purpose: ApplyPurpose,
    snapshot: &Snapshot,
    key: &ApplyKey,
    ttl: Duration,
) -> ChallengeId {
    let repo = s.apply_step_ups.as_ref().expect("a world holds proofs");
    let now = s.clock.now();
    seed_user(s, who, now).await;
    let id = ChallengeId::from_ulid(ulid::Ulid::generate());
    let binding = ApplyBinding {
        purpose,
        bundle_hash: key.bundle_hash,
        base_hash: key.base_hash,
        widening_digest: key.widening_digest,
        principal: who,
    };
    let issuer = IssuerName::new("corp").unwrap();
    let row = ApplyStep(id, who, purpose, &binding, snapshot, key, &issuer, now);
    let row = row.build();
    repo.create(&row, 3).await.unwrap();
    let proof = StepUpProof {
        challenge: Some(id),
        method: row.method.clone(),
        principal: who,
        binding_digest: row.binding_digest,
        verified_at: now,
        auth_time: Some(now),
        groups: Vec::new(),
        evidence: StepUpEvidence::Oidc {
            issuer: IssuerUrl::new("https://idp.example.com").unwrap(),
            subject: "test-user".to_owned(),
            id_token_sha256: [7; 32],
            nonce_echoed: true,
            acr: None,
        },
    };
    repo.complete(id, &proof, ttl, now).await.unwrap();
    id
}

/// The human `who` as a stored principal (the row's `principal_id` refers to it), once. Its
/// creation writes one `global_policy_cleared` setup row to the outbox, which
/// `apply_tests::outbox` leaves out of its count.
async fn seed_user(s: &Services, who: fort_core::PrincipalId, now: fort_core::TimestampMs) {
    if s.deps.identity.get_principal(&who).await.unwrap().is_some() {
        return;
    }
    let user = NewUser {
        id: who,
        org_id: fort_core::OrgId::default(),
        iss: IssuerUrl::new("https://idp.example.com").unwrap(),
        sub: format!("user-{who}"),
        display: "Test user".to_owned(),
        placeholder: false,
        created_by: ActorRef::system(),
        now,
    };
    s.deps
        .identity
        .create_user(&user, system_draft(now))
        .await
        .unwrap();
}

/// The fields of a test row, kept together so `build` stays short.
struct ApplyStep<'a>(
    ChallengeId,
    fort_core::PrincipalId,
    ApplyPurpose,
    &'a ApplyBinding,
    &'a Snapshot,
    &'a ApplyKey,
    &'a IssuerName,
    fort_core::TimestampMs,
);

impl ApplyStep<'_> {
    fn build(&self) -> ApplyStepUp {
        let Self(id, who, purpose, binding, snapshot, key, issuer, now) = *self;
        ApplyStepUp {
            id,
            purpose,
            challenger: ActorRef::principal(who),
            principal_id: who,
            bundle_hash: key.bundle_hash,
            base_hash: key.base_hash,
            widening_digest: key.widening_digest,
            summary_json: snapshot.json.clone(),
            binding_digest: BindingDigest::from_bytes(*binding.challenge_binding(id).as_bytes()),
            nonce: "n".repeat(43),
            method: StepUpMethod::OidcDevice {
                issuer: issuer.clone(),
            },
            local_credential_epoch: None,
            state: fort_core::approval::ChallengeState::Waiting,
            failure: None,
            evidence: None,
            created_at: now,
            expires_at: now.saturating_add(Duration::from_mins(10)),
            completed_at: None,
            valid_until: None,
            consumed_at: None,
            consumed_by_apply: None,
        }
    }
}

/// `r` with a real `APPLY` proof of test caller `n` when it needs one and names none.
pub(crate) async fn with_proof(
    s: &Services,
    n: u8,
    mut r: ApplyBundleRequest,
) -> ApplyBundleRequest {
    if !r.step_up_challenge_id.is_empty() {
        return r;
    }
    let CallerPrincipal::Principal { id, .. } = caller(n).principal else {
        return r;
    };
    let b = binding(s, &r).await;
    if let Some((snapshot, key)) = b {
        let challenge = complete(s, id, ApplyPurpose::Apply, &snapshot, &key).await;
        r.step_up_challenge_id = challenge.to_string();
    }
    r
}
