//! The local confirmation served end to end over a real approval book (M25c; APR-001, APR-006,
//! APR-019, APR-020, AUTH-016, AUTH-017): the console's own routes and gRPC-web path, the real
//! `ApprovalApi`, `LocalConfirmService`, `ApprovalBook` and stores. A grant exists only after a
//! right password for the right session, person, epoch and challenge; every change to the
//! approval or the person in between refuses the decision and writes no grant.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_core::approval::{ApprovalState, StopSwitch as _, StopTarget, StopVia};
use fort_core::identity::{Permission, PrincipalId};
use fort_core::policy_ir::{AskOptions, StepUpRequirement};
use fort_core::{ActorRef, AgentId, ApprovalId, ChallengeId, Generation};
use fort_proto::v1 as pb;
use fort_store::repos::{ApprovalRepo, GrantRepo, LocalAccountRepo};
use fort_store::types::{LocalTemporaryReset, OrgId, PhcHash};
use fort_warden_approvals::{CurrentAsk, CurrentAskResult};
use tonic::codegen::http::{Method, StatusCode};

use super::approval_world::{Real, RealPrep};
use super::flow::{ORIGIN, Signed};
use super::harness::{Opts, World, world_with};
use super::local_world::GOOD;
use super::web::{Answer, request, send};
use crate::auth_routes::SESSION_COOKIE;

const SVC: &str = "/fort.v1.ApprovalService/";

struct Fx {
    w: World,
    real: Arc<Real>,
}

async fn fx() -> Fx {
    let slot = Arc::new(Mutex::new(None));
    let prep = RealPrep(slot.clone());
    let o = Opts {
        local: true,
        oidc: false,
        ..Opts::default()
    };
    let w = world_with(o, None, Some(&prep)).await;
    let real = slot
        .lock()
        .unwrap()
        .clone()
        .expect("the approval side was built");
    Fx { w, real }
}

/// The one data message of a gRPC-web answer.
fn message<M: prost::Message + Default>(a: &Answer) -> M {
    assert_eq!(
        a.grpc_status().map(|s| s.0),
        Some("0".to_owned()),
        "{}",
        a.text()
    );
    let len = u32::from_be_bytes([a.body[1], a.body[2], a.body[3], a.body[4]]) as usize;
    M::decode(&a.body[5..5 + len]).unwrap()
}

impl Fx {
    /// Person `n`, signed in, holding `approvals:decide` and `approvals:read` everywhere.
    async fn person(&self, n: u128) -> (PrincipalId, Signed) {
        let (id, _, s) = self.w.local_active(n).await;
        let mut held = self.w.grants.held.lock().unwrap();
        held.push((id, Permission::ApprovalsDecide));
        held.push((id, Permission::ApprovalsRead));
        (id, s)
    }

    async fn begin(&self, s: &Signed, a: ApprovalId) -> ChallengeId {
        let req = pb::BeginDecisionRequest {
            approval_id: a.to_string(),
            decision: pb::Decision::Approve.into(),
            grant_scope: pb::GrantScope::Once.into(),
            comment: String::new(),
        };
        let ans = self.w.call(s, &format!("{SVC}BeginDecision"), &req).await;
        let resp: pb::BeginDecisionResponse = message(&ans);
        assert_eq!(
            resp.local_confirmation_uri,
            format!("/auth/local/confirm/{}", resp.challenge_id)
        );
        resp.challenge_id.parse().unwrap()
    }

    async fn page(&self, s: Option<&Signed>, id: ChallengeId) -> Answer {
        let jar = s.map(|s| format!("{SESSION_COOKIE}={}", s.cookie));
        let headers: Vec<(&str, &str)> = jar.iter().map(|c| ("cookie", c.as_str())).collect();
        let path = format!("/auth/local/confirm/{id}");
        send(
            &self.w.console,
            request(Method::GET, &path, &headers, vec![]),
        )
        .await
    }

    async fn post(&self, s: &Signed, id: ChallengeId, password: &str) -> Answer {
        let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
        let headers = [
            ("origin", ORIGIN),
            ("cookie", cookie.as_str()),
            ("x-fort-csrf", s.csrf.as_str()),
        ];
        let path = format!("/auth/local/confirm/{id}");
        self.w
            .local_post(&path, &headers, &format!("password={password}"))
            .await
    }

    async fn cancel(&self, s: &Signed, id: ChallengeId) -> pb::CancelChallengeResponse {
        let req = pb::CancelChallengeRequest {
            challenge_id: id.to_string(),
        };
        let ans = self.w.call(s, &format!("{SVC}CancelChallenge"), &req).await;
        message(&ans)
    }

    async fn state(&self, a: ApprovalId) -> ApprovalState {
        ApprovalRepo::get(&*self.real.store, a)
            .await
            .unwrap()
            .unwrap()
            .0
            .state
    }

    async fn granted(&self, a: ApprovalId) -> bool {
        self.real.store.for_approval(a).await.unwrap().is_some()
    }

    /// No decision, no grant: the approval is not approved.
    async fn undecided(&self, a: ApprovalId) {
        assert_ne!(self.state(a).await, ApprovalState::Approved);
        assert!(!self.granted(a).await, "a grant exists");
        let (_, rows) = ApprovalRepo::get(&*self.real.store, a)
            .await
            .unwrap()
            .unwrap();
        assert!(rows.is_empty(), "a decision was recorded: {rows:?}");
    }

    fn now(&self) -> fort_core::TimestampMs {
        fort_core::Clock::now(&*self.real.clock)
    }
}

// contract: APR-001, APR-006, AUTH-017
#[tokio::test]
async fn apr_001_served_grant_needs_session_person_and_fresh_password() {
    let f = fx().await;
    let (_, ann) = f.person(1).await;
    let (_, ben) = f.person(2).await;
    let a = f.real.open(0, StepUpRequirement::Any).await;
    let id = f.begin(&ann, a).await;

    // Another signed-in person, and no session at all, are shown nothing of it.
    let other = f.page(Some(&ben), id).await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
    assert!(!other.text().contains("restart"));
    let nobody = f.page(None, id).await;
    assert_eq!(nobody.status, StatusCode::UNAUTHORIZED);
    assert!(!nobody.text().contains("restart"));
    // The challenger sees the stored call.
    let seen = f.page(Some(&ann), id).await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.text());
    assert!(seen.text().contains("restart"));

    // Another person's POST, and a wrong password, decide nothing.
    assert_eq!(f.post(&ben, id, GOOD).await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        f.post(&ann, id, "not-it").await.status,
        StatusCode::UNAUTHORIZED
    );
    f.undecided(a).await;

    // The right password from the challenger approves, and writes exactly one grant.
    let done = f.post(&ann, id, GOOD).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert_eq!(f.state(a).await, ApprovalState::Approved);
    assert!(f.granted(a).await);
    // Replay: the same page now says it has ended, and a second POST changes nothing.
    assert_eq!(f.page(Some(&ann), id).await.status, StatusCode::GONE);
    let again = f.post(&ann, id, GOOD).await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.text());
}

// contract: APR-024
#[tokio::test]
async fn apr_024_served_deny_needs_the_fresh_password_too() {
    let f = fx().await;
    let (_, s) = f.person(1).await;
    let a = f.real.open(0, StepUpRequirement::Any).await;
    let req = pb::BeginDecisionRequest {
        approval_id: a.to_string(),
        decision: pb::Decision::Deny.into(),
        grant_scope: pb::GrantScope::Once.into(),
        comment: String::new(),
    };
    let ans = f.w.call(&s, &format!("{SVC}BeginDecision"), &req).await;
    let resp: pb::BeginDecisionResponse = message(&ans);
    let id: ChallengeId = resp.challenge_id.parse().unwrap();
    assert_eq!(
        f.post(&s, id, "not-it").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(f.state(a).await, ApprovalState::Pending);
    let done = f.post(&s, id, GOOD).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert!(done.text().contains("Denied"));
    assert_eq!(f.state(a).await, ApprovalState::Denied);
    assert!(!f.granted(a).await);
}

// contract: AUTH-016, AUTH-017
#[tokio::test]
async fn auth_016_served_reset_between_begin_and_post_refuses() {
    let f = fx().await;
    let (ann, s) = f.person(1).await;
    let a = f.real.open(0, StepUpRequirement::Any).await;
    let id = f.begin(&s, a).await;
    // An administrator resets the credential: the epoch moves on and the sessions end.
    let account = f
        .real
        .store
        .get_local(&OrgId::default(), &ann)
        .await
        .unwrap()
        .unwrap();
    f.real
        .store
        .reset_temporary(&LocalTemporaryReset {
            guard: fort_store::types::LocalEpochGuard {
                org_id: account.org_id.clone(),
                principal_id: ann,
                expected_epoch: account.credential_epoch,
                by: ActorRef::principal(ann),
                now: f.now(),
            },
            phc_hash: PhcHash("reset-temporary".into()),
            pepper_id: account.pepper_id.clone(),
            expires_at: f.now().saturating_add(Duration::from_hours(24)),
        })
        .await
        .unwrap();
    f.real.local.revoke_principal(&ann);
    let got = f.post(&s, id, GOOD).await;
    assert!(
        matches!(got.status, StatusCode::UNAUTHORIZED | StatusCode::NOT_FOUND),
        "{}: {}",
        got.status,
        got.text()
    );
    f.undecided(a).await;
}

// contract: APR-019
#[tokio::test]
async fn apr_019_served_cancel_and_correct_password_race_either_way() {
    let f = fx().await;
    let (_, s) = f.person(1).await;
    // Cancel first: the password is then refused and nothing is written.
    let a = f.real.open(0, StepUpRequirement::Any).await;
    let id = f.begin(&s, a).await;
    assert_eq!(
        f.cancel(&s, id).await.state(),
        pb::ChallengeState::Cancelled
    );
    let late = f.post(&s, id, GOOD).await;
    assert_eq!(late.status, StatusCode::CONFLICT, "{}", late.text());
    f.undecided(a).await;
    // Decision first: the cancel then reports the decision, and it stands.
    let b = f.real.open(0, StepUpRequirement::Any).await;
    let id = f.begin(&s, b).await;
    assert_eq!(f.post(&s, id, GOOD).await.status, StatusCode::OK);
    assert_eq!(
        f.cancel(&s, id).await.state(),
        pb::ChallengeState::Completed
    );
    assert_eq!(f.state(b).await, ApprovalState::Approved);
    assert!(f.granted(b).await);
}

// contract: APR-016, APR-001
#[tokio::test]
async fn apr_016_served_stopped_and_superseded_agents_refuse() {
    let f = fx().await;
    let (_, s) = f.person(1).await;
    // A stopped agent.
    let a = f.real.open(0, StepUpRequirement::Any).await;
    let id = f.begin(&s, a).await;
    let by = ActorRef::principal(f.person(3).await.0);
    let agent: AgentId = f.real.agents[0].id;
    f.real
        .stops
        .stop(StopTarget::Agent(agent), &by, StopVia::Api, None)
        .await
        .unwrap();
    let stopped = f.post(&s, id, GOOD).await;
    assert_eq!(stopped.status, StatusCode::CONFLICT, "{}", stopped.text());
    f.undecided(a).await;
    // A superseded generation (the other agent's approval, a new generation of its agent).
    let b = f.real.open(1, StepUpRequirement::Any).await;
    let id = f.begin(&s, b).await;
    let next = Generation::FIRST.next().unwrap();
    f.real
        .book
        .supersede(f.real.agents[1].id, next, f.now())
        .await
        .unwrap();
    let superseded = f.post(&s, id, GOOD).await;
    assert_eq!(
        superseded.status,
        StatusCode::CONFLICT,
        "{}",
        superseded.text()
    );
    f.undecided(b).await;
}

struct Tightened;

impl CurrentAsk for Tightened {
    fn ask_options(
        &self,
        _: AgentId,
        _: Generation,
        _: &fort_core::mcp::CanonicalCall,
    ) -> CurrentAskResult {
        CurrentAskResult::Ask(AskOptions {
            expiry: Duration::from_mins(15),
            allow_run_grant: false,
            summary: None,
            step_up: StepUpRequirement::Oidc,
            required_approvals: 1,
        })
    }
}

// contract: APR-020, AUTH-014
#[tokio::test]
async fn apr_020_served_policy_tightened_to_oidc_refuses_and_oidc_rule_never_begins() {
    let f = fx().await;
    let (_, s) = f.person(1).await;
    // A rule tightened to OIDC after the challenge began.
    let a = f.real.open(0, StepUpRequirement::Any).await;
    let id = f.begin(&s, a).await;
    f.real.book.rebase(&Tightened, f.now()).await.unwrap();
    let got = f.post(&s, id, GOOD).await;
    assert_eq!(got.status, StatusCode::CONFLICT, "{}", got.text());
    f.undecided(a).await;
    // A rule that already needs OIDC never starts a local challenge.
    let b = f.real.open(0, StepUpRequirement::Oidc).await;
    let req = pb::BeginDecisionRequest {
        approval_id: b.to_string(),
        decision: pb::Decision::Approve.into(),
        grant_scope: pb::GrantScope::Once.into(),
        comment: String::new(),
    };
    let ans = f.w.call(&s, &format!("{SVC}BeginDecision"), &req).await;
    let status = ans.grpc_status().expect("a gRPC status");
    assert_ne!(status.0, "0", "{}", ans.text());
    f.undecided(b).await;
}
