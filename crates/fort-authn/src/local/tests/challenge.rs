//! The local confirmation password check (M25c, design/18 §4; AUTH-014, AUTH-016, AUTH-018,
//! APR-001): proofs, the five-attempt rule, what counts, what refunds, and the bounded table.

use std::time::Duration;

use fort_core::approval::{
    BindingDigest, ChallengeState, Decision, GrantScope, StepUpChallenge, StepUpMethod,
};
use fort_core::local_auth::{CredentialEpoch, LocalPasswordStepUp};
use fort_core::mcp::GrantHash;
use fort_core::stepup::{StepUpError, StepUpEvidence};
use fort_core::{ApprovalId, ChallengeId};

use super::*;
use crate::local::challenge::{LocalChallengeProvider, LocalVerifyError};

fn challenge(
    n: u128,
    who: PrincipalId,
    epoch: CredentialEpoch,
    now: TimestampMs,
) -> StepUpChallenge {
    StepUpChallenge {
        local_credential_epoch: Some(epoch),
        id: ChallengeId::from_ulid(ulid::Ulid::from(n)),
        approval_id: ApprovalId::from_ulid(ulid::Ulid::from(7)),
        principal_id: who,
        decision: Decision::Approve,
        scope: GrantScope::Once,
        grant_hash: GrantHash::from_bytes([1; 32]),
        nonce: "n".to_owned(),
        method: StepUpMethod::LocalPassword,
        binding_digest: BindingDigest::from_bytes([2; 32]),
        state: ChallengeState::Waiting,
        failure: None,
        created_at: now,
        expires_at: now.saturating_add(Duration::from_mins(2)),
        consumed_at: None,
    }
}

struct Fx {
    h: H,
    provider: LocalChallengeProvider,
    who: PrincipalId,
    name: fort_core::local_auth::LocalUsername,
    login: LocalLogin,
}

async fn fx() -> Fx {
    let h = harness();
    let (who, name) = h.active(1).await;
    let login = h.session(&name, 1).await;
    let provider = LocalChallengeProvider::new(h.auth.clone(), h.clock.clone());
    // Sign-in spent part of the account's minute: start each test with a fresh one.
    h.clock.advance(Duration::from_mins(2));
    Fx {
        h,
        provider,
        who,
        name,
        login,
    }
}

impl Fx {
    fn c(&self, n: u128) -> StepUpChallenge {
        challenge(
            n,
            self.who,
            self.login.status.credential_epoch,
            self.h.now(),
        )
    }

    async fn try_pw(&self, c: &StepUpChallenge, p: &str, from: u8) -> Result<(), LocalVerifyError> {
        self.provider
            .verify_from(c, &self.login.handle, &pw(p), ip(from))
            .await
            .map(|_| ())
    }
}

// contract: SEC-002
#[test]
fn sec_002_confirmation_types_never_print_a_call_or_a_comment() {
    use crate::local::{ConfirmationView, RecordedVote};
    let view = ConfirmationView {
        approval_id: ApprovalId::from_ulid(ulid::Ulid::from(1)),
        agent: "SECRET-AGENT".to_owned(),
        project: "SECRET-PROJECT".to_owned(),
        server: "SECRET-SERVER".to_owned(),
        tool: "SECRET-TOOL".to_owned(),
        notice: "notice",
        arguments: "SECRET-ARGUMENTS".to_owned(),
        grant_hash_prefix: "SECRET-HASH".to_owned(),
        truncated: false,
        decision: Decision::Approve,
        scope: GrantScope::Once,
        expires_at: TimestampMs::from_millis(1),
        comment: Some("SECRET-COMMENT".to_owned()),
        quorum: None,
    };
    let vote = RecordedVote {
        approver: "SECRET-APPROVER".to_owned(),
        at: TimestampMs::from_millis(1),
        counts: true,
    };
    let text = format!("{view:?} {vote:?}");
    assert!(!text.contains("SECRET"), "{text}");
}

// contract: AUTH-014, APR-011
#[tokio::test]
async fn auth_014_local_proof_is_bound_to_the_challenge() {
    let f = fx().await;
    let c = f.c(1);
    let proof = f
        .provider
        .verify_from(&c, &f.login.handle, &pw(GOOD), ip(1))
        .await
        .unwrap();
    assert_eq!(proof.challenge, Some(c.id));
    assert_eq!(proof.method, StepUpMethod::LocalPassword);
    assert_eq!(proof.principal, f.who);
    assert_eq!(proof.binding_digest, c.binding_digest);
    assert!(proof.groups.is_empty() && proof.auth_time.is_none());
    assert_eq!(
        proof.evidence,
        StepUpEvidence::LocalPassword {
            credential_epoch: f.login.status.credential_epoch
        }
    );
    assert!(proof.is_consistent());
}

// contract: APR-001
#[tokio::test]
async fn apr_001_local_core_verify_is_unavailable() {
    let f = fx().await;
    let c = f.c(1);
    let got = LocalPasswordStepUp::verify(&f.provider, &c, &f.login.handle, &pw(GOOD)).await;
    assert!(matches!(got, Err(StepUpError::MethodUnavailable)));
}

// contract: AUTH-018
#[tokio::test]
async fn auth_018_only_completed_mismatches_count_and_the_fifth_ends() {
    let f = fx().await;
    let c = f.c(1);
    for left in [4, 3, 2, 1] {
        let got = f.try_pw(&c, NEXT, 1).await;
        assert_eq!(got, Err(LocalVerifyError::Wrong { remaining: left }));
    }
    assert_eq!(
        f.try_pw(&c, NEXT, 1).await,
        Err(LocalVerifyError::Exhausted)
    );
    // Spent: even the right password is refused, without hashing it.
    assert_eq!(
        f.try_pw(&c, GOOD, 1).await,
        Err(LocalVerifyError::Exhausted)
    );
    // Another challenge of the same person starts its own count (once the budget reopens).
    f.h.clock.advance(Duration::from_secs(70));
    let other = challenge(2, f.who, f.login.status.credential_epoch, f.h.now());
    assert_eq!(
        f.try_pw(&other, NEXT, 2).await,
        Err(LocalVerifyError::Wrong { remaining: 4 })
    );
}

// contract: AUTH-018
#[tokio::test]
async fn auth_018_rate_limit_moves_no_counter() {
    let f = fx().await;
    let c = f.c(1);
    // The account budget (5 a minute) is spent by wrong passwords at the sign-in page.
    for _ in 0..5 {
        let _ = f.h.auth.login(f.name.as_str(), &pw(NEXT), ip(3)).await;
    }
    assert_eq!(
        f.try_pw(&c, NEXT, 4).await,
        Err(LocalVerifyError::RateLimited)
    );
    // A budget refusal is neither a guess nor a spent attempt.
    f.h.clock.advance(Duration::from_secs(70));
    assert_eq!(
        f.try_pw(&c, NEXT, 4).await,
        Err(LocalVerifyError::Wrong { remaining: 4 })
    );
}

// contract: AUTH-016, AUTH-014
#[tokio::test]
async fn auth_016_signout_during_the_final_lookup_issues_no_proof() {
    use super::park::Parking;
    use fort_core::local_auth::LocalSessionHandle;
    let store = Arc::new(fort_testkit::FakeStore::new());
    let parking = Arc::new(Parking::new(store.clone()));
    let h = harness_over(store, Some(parking.clone()));
    let (who, name) = h.active(1).await;
    let login = h.session(&name, 1).await;
    h.clock.advance(Duration::from_mins(2));
    let provider = Arc::new(LocalChallengeProvider::new(h.auth.clone(), h.clock.clone()));
    let c = challenge(1, who, login.status.credential_epoch, h.now());
    let secret = *login.handle.as_bytes();
    // `verify_from` reads the account three times: its own check, `verify_fresh`'s, and the
    // final one after the hash. Park the third.
    let (reached, release) = parking.park_after(2);
    let task = {
        let provider = provider.clone();
        tokio::spawn(async move {
            let handle = LocalSessionHandle::from_bytes(secret);
            provider
                .verify_from(&c, &handle, &pw(GOOD), ip(1))
                .await
                .map(|_| ())
        })
    };
    reached.acquire().await.unwrap().forget();
    // The person signs out while the final lookup is held: the session is gone from the registry.
    h.auth.release(&LocalSessionHandle::from_bytes(secret));
    release.add_permits(1);
    assert_eq!(task.await.unwrap(), Err(LocalVerifyError::Stale));
}

// contract: AUTH-018
#[tokio::test]
async fn auth_018_an_ended_challenge_cannot_restart_its_count() {
    use super::park::Parking;
    use fort_core::local_auth::LocalSessionHandle;
    let store = Arc::new(fort_testkit::FakeStore::new());
    let parking = Arc::new(Parking::new(store.clone()));
    let h = harness_over(store, Some(parking.clone()));
    let (who, name) = h.active(1).await;
    let login = h.session(&name, 1).await;
    h.clock.advance(Duration::from_mins(2));
    let provider = Arc::new(LocalChallengeProvider::new(h.auth.clone(), h.clock.clone()));
    let c = challenge(1, who, login.status.credential_epoch, h.now());
    let secret = *login.handle.as_bytes();
    // A request reads the waiting challenge and is held in its first session lookup, before it
    // reserves an attempt.
    let (reached, release) = parking.park_after(0);
    let late = {
        let (provider, c) = (provider.clone(), c.clone());
        tokio::spawn(async move {
            let handle = LocalSessionHandle::from_bytes(secret);
            provider
                .verify_from(&c, &handle, &pw(NEXT), ip(9))
                .await
                .map(|_| ())
        })
    };
    reached.acquire().await.unwrap().forget();
    // Meanwhile five wrong passwords spend the challenge, and the service ends and releases it.
    for _ in 0..4 {
        assert!(matches!(
            provider
                .verify_from(&c, &login.handle, &pw(NEXT), ip(1))
                .await,
            Err(LocalVerifyError::Wrong { .. })
        ));
    }
    assert!(matches!(
        provider
            .verify_from(&c, &login.handle, &pw(NEXT), ip(1))
            .await,
        Err(LocalVerifyError::Exhausted)
    ));
    provider.release(c.id);
    assert!(
        provider.tracked(who).is_empty(),
        "the ended challenge holds no slot"
    );
    // The held request resumes: it finds the challenge spent, and checks no password.
    release.add_permits(1);
    assert_eq!(late.await.unwrap(), Err(LocalVerifyError::Exhausted));
}

// contract: AUTH-018
#[tokio::test]
async fn auth_018_a_request_resumed_after_expiry_checks_no_password() {
    use super::park::Parking;
    use fort_core::local_auth::LocalSessionHandle;
    let store = Arc::new(fort_testkit::FakeStore::new());
    let parking = Arc::new(Parking::new(store.clone()));
    let h = harness_over(store, Some(parking.clone()));
    let (who, name) = h.active(1).await;
    let login = h.session(&name, 1).await;
    h.clock.advance(Duration::from_mins(2));
    let provider = Arc::new(LocalChallengeProvider::new(h.auth.clone(), h.clock.clone()));
    let c = challenge(1, who, login.status.credential_epoch, h.now());
    let secret = *login.handle.as_bytes();
    let (reached, release) = parking.park_after(0);
    let late = {
        let (provider, c) = (provider.clone(), c.clone());
        tokio::spawn(async move {
            let handle = LocalSessionHandle::from_bytes(secret);
            provider
                .verify_from(&c, &handle, &pw(NEXT), ip(9))
                .await
                .map(|_| ())
        })
    };
    reached.acquire().await.unwrap().forget();
    // Five wrong passwords spend the challenge and it is released; then it expires and another
    // challenge's admission prunes its tombstone.
    for _ in 0..5 {
        let _ = provider
            .verify_from(&c, &login.handle, &pw(NEXT), ip(1))
            .await;
    }
    provider.release(c.id);
    h.clock.advance(Duration::from_mins(3));
    let other = challenge(2, who, login.status.credential_epoch, h.now());
    provider.reserve(&other, h.now()).unwrap().count();
    assert!(provider.tracked(who).len() <= 1);
    // The held request resumes after expiry: it finds the challenge over, checks no password and
    // creates no entry.
    release.add_permits(1);
    assert_eq!(late.await.unwrap(), Err(LocalVerifyError::Stale));
    assert_eq!(provider.tracked(who), vec![other.id]);
}

// contract: AUTH-016, AUTH-012
#[tokio::test]
async fn auth_016_stale_session_challenge_or_principal_is_not_a_guess() {
    let f = fx().await;
    // A challenge of someone else, one at another epoch, an expired one and a spent one.
    let mut other = f.c(1);
    other.principal_id = PrincipalId::from_ulid(ulid::Ulid::from(999));
    let at_other = challenge(
        2,
        f.who,
        f.login.status.credential_epoch.next().unwrap(),
        f.h.now(),
    );
    let mut done = f.c(3);
    done.state = ChallengeState::Completed;
    for c in [&other, &at_other, &done] {
        assert_eq!(f.try_pw(c, NEXT, 1).await, Err(LocalVerifyError::Stale));
    }
    // A disabled person's session ends: stale, and still no counter moved.
    let c = f.c(4);
    f.h.disable(f.who, true).await;
    assert_eq!(f.try_pw(&c, NEXT, 1).await, Err(LocalVerifyError::Stale));
    f.h.disable(f.who, false).await;
    let expired = f.c(5);
    f.h.clock.advance(Duration::from_secs(121));
    assert_eq!(
        f.try_pw(&expired, GOOD, 1).await,
        Err(LocalVerifyError::Stale)
    );
}

// contract: AUTH-018
#[tokio::test]
async fn auth_018_reservations_never_exceed_five_and_refund_on_drop() {
    let f = fx().await;
    let c = f.c(1);
    let now = f.h.now();
    // Four completed mismatches, then one attempt in flight.
    for _ in 0..4 {
        f.provider.reserve(&c, now).unwrap().count();
    }
    let fifth = f.provider.reserve(&c, now).unwrap();
    // The remaining attempt is in flight: another is `Busy`, and nothing is abandoned.
    assert!(matches!(
        f.provider.reserve(&c, now),
        Err(LocalVerifyError::Busy)
    ));
    // The request went away mid-hash: the reservation is refunded.
    drop(fifth);
    let again = f.provider.reserve(&c, now).unwrap();
    assert_eq!(again.count(), 5);
    assert!(matches!(
        f.provider.reserve(&c, now),
        Err(LocalVerifyError::Exhausted)
    ));
}

// contract: AUTH-018
#[tokio::test]
async fn auth_018_table_is_bounded_and_never_evicts() {
    let f = fx().await;
    let now = f.h.now();
    let held: Vec<_> = (1..=3)
        .map(|n| f.provider.reserve(&f.c(n), now).unwrap())
        .collect();
    // A fourth open challenge of the same person is refused; the three keep their counts.
    assert!(matches!(
        f.provider.reserve(&f.c(4), now),
        Err(LocalVerifyError::Busy)
    ));
    for r in held {
        assert_eq!(r.count(), 1);
    }
    assert!(matches!(
        f.provider.reserve(&f.c(5), now),
        Err(LocalVerifyError::Busy)
    ));
    // Entries go at their own expiry, so a later challenge is admitted.
    let later = now.saturating_add(Duration::from_secs(200));
    let fresh = challenge(5, f.who, f.login.status.credential_epoch, later);
    assert!(f.provider.reserve(&fresh, later).is_ok());
}
