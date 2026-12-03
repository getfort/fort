//! The apply step-up RPCs through `router()` (AUTH-019, RBAC-005): the authz layer, then the
//! handlers over `FakeStore`, a real `ApprovalBook`, and a scripted device flow. Real
//! `ApplyBundle` calls make the active bundle the diffs are taken against.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod apply;
mod begin;
mod binding;
pub(super) mod enforce;
mod enforce_approver;
mod enforce_atomic;
mod enforce_reasons;
mod poller;
mod poller_ends;
mod rbac;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fort_authn::{Authenticator, AuthnError, RequestCredentials};
use fort_config::DaemonConfig;
use fort_core::identity::{Caller, CallerPrincipal, IssuerUrl, PrincipalKind};
use fort_core::{ActorRef, ChallengeId, OrgId, SystemClock};
use fort_proto::v1 as pb;
use fort_store::repos::{ApplyStepUpRepo, IdentityRepo};
use fort_store::types::{ApplyStepUp, NewUser};
use fort_testkit::ledger::FakeLedger;
use fort_testkit::repos::FakeStore;
use fort_warden_approvals::{ApprovalBook, BookDeps};
use prost::Message;
use tokio::sync::broadcast;
use tonic::{Code, Status};
use tower::ServiceExt as _;

use super::apply_tests::{apply, bundle, grant_all};
use super::approval::{ApprovalApi, ApprovalParts};
use super::approval_stepup::Nonce;
use super::approval_tests::fakes::{Quiet, Script};
use super::approval_tests::support::{ISSUER, auth};
use super::test_world::{Files, World, messages, system_draft, world_build_with};
use crate::authz::layer_tests::grpc;
use crate::authz::test_support::{FakeAuthn, caller};
use crate::router;

pub(super) const BEGIN: &str = "/fort.v1.PolicyService/BeginApplyStepUp";
pub(super) const GET: &str = "/fort.v1.PolicyService/GetApplyStepUp";
pub(super) const CANCEL: &str = "/fort.v1.PolicyService/CancelApplyStepUp";

/// Who calls: caller `n` (1 to 4 are OIDC users, 5 a service account, 6 a local user), or
/// break-glass on the admin socket.
#[derive(Clone, Copy, Debug)]
pub(super) enum Who {
    User(u8),
    BreakGlass,
}

/// `FakeAuthn`'s callers, with kinds: 5 is a service account and 6 a local user.
struct KindAuthn(FakeAuthn);

#[async_trait]
impl Authenticator for KindAuthn {
    async fn authenticate(&self, req: &RequestCredentials<'_>) -> Result<Caller, AuthnError> {
        let mut c = self.0.authenticate(req).await?;
        if let CallerPrincipal::Principal { id, .. } = c.principal {
            let kind = match id.to_string().chars().last() {
                Some('5') => PrincipalKind::ServiceAccount,
                Some('6') => PrincipalKind::LocalUser,
                _ => PrincipalKind::User,
            };
            c.principal = CallerPrincipal::Principal { id, kind };
        }
        Ok(c)
    }
}

/// The step-up world.
pub(super) struct Sw {
    pub w: World,
    pub idp: Arc<Script>,
    pub store: Arc<FakeStore>,
    pub approvals: ApprovalApi,
}

/// A world with the approval service, the apply step-up repo and users 1 to 6.
pub(super) async fn sw() -> Sw {
    sw_with_clock(None).await
}

/// [`sw`] on a manual clock (for the tests that move time).
pub(super) async fn sw_with_clock(clock: Option<Arc<dyn fort_core::Clock>>) -> Sw {
    sw_with(clock, |_| {}).await
}

/// [`sw_with_clock`], with `tweak` applied to the services (an engine that does something while
/// an apply is prepared, say).
#[allow(clippy::too_many_lines, reason = "one world, wired in order")]
pub(super) async fn sw_with(
    clock: Option<Arc<dyn fort_core::Clock>>,
    tweak: impl FnOnce(&mut crate::services::state::ServiceDeps),
) -> Sw {
    sw_checked(clock, None, tweak).await
}

/// [`sw_with`], with `check` deciding permissions for the layer and the services (the local
/// approver tests use one that also lets break-glass through, as the real authoriser does).
#[allow(clippy::too_many_lines, reason = "one world, wired in order")]
pub(super) async fn sw_checked(
    clock: Option<Arc<dyn fort_core::Clock>>,
    check: Option<Arc<dyn fort_core::identity::PermissionCheck>>,
    tweak: impl FnOnce(&mut crate::services::state::ServiceDeps),
) -> Sw {
    let store = Arc::new(FakeStore::new());
    let now = fort_core::Clock::now(&SystemClock);
    for n in 1..=6u8 {
        let CallerPrincipal::Principal { id, .. } = caller(n).principal else {
            unreachable!()
        };
        let user = NewUser {
            id,
            org_id: OrgId::default(),
            iss: IssuerUrl::new(ISSUER).unwrap(),
            sub: format!("user-{n}"),
            display: format!("User {n}"),
            placeholder: false,
            created_by: ActorRef::system(),
            now,
        };
        store.create_user(&user, system_draft(now)).await.unwrap();
    }
    let config = DaemonConfig {
        auth: auth(ISSUER, &serde_json::json!({})),
        ..DaemonConfig::default()
    };
    let idp = Arc::new(Script::new(Arc::new(SystemClock)));
    let (s, i) = (store.clone(), idp.clone());
    let w = world_build_with(store.clone(), config, check, tweak, move |deps| {
        if let Some(clock) = clock {
            deps.clock = clock;
        }
        deps.authn = Arc::new(KindAuthn(FakeAuthn::default()));
        let book = Arc::new(ApprovalBook::new(BookDeps {
            permissions: deps.authz.clone(),
            notifier: Arc::new(Quiet),
            clock: deps.clock.clone(),
            approval_repo: s.clone(),
            grant_repo: s.clone(),
            step_up_repo: s.clone(),
            agent_repo: s.clone(),
            bundle_repo: s.clone(),
            identity_repo: s.clone(),
            local_accounts: Some(s.clone() as _),
            ledger: Arc::new(FakeLedger::new()),
            config: fort_config::approvals::ApprovalsConfig::default(),
            group_max_age: Duration::from_hours(168),
        }));
        let parts = ApprovalParts {
            org: OrgId::default(),
            book,
            approvals: s.clone(),
            step_ups: s.clone(),
            agents: s.clone(),
            identity: s.clone(),
            oidc: i,
            notifier: Arc::new(Quiet),
            tasks: tokio_util::task::TaskTracker::new(),
            shutdown: tokio_util::sync::CancellationToken::new(),
        };
        let nonce = Nonce::from_fn(|buf| {
            buf.fill(7);
            Ok(())
        });
        let events = broadcast::channel(16).1;
        deps.approvals = Some(ApprovalApi::with_events(parts, deps, events, nonce));
        deps.apply_step_ups = Some(s.clone());
        deps.local_accounts = Some(s.clone());
    });
    let approvals = w.deps.approvals.clone().unwrap();
    Sw {
        w,
        idp,
        store,
        approvals,
    }
}

/// The active bundle is `bundle(&["a"])`, applied by caller 1, who holds everything.
pub(super) async fn based() -> Sw {
    let s = sw().await;
    grant_all(&s.w, 1);
    apply(&s.w, &bundle(&["a"]), "").await.unwrap();
    s
}

/// A widening of the active bundle: agent `b` added.
pub(super) fn widened() -> Files {
    bundle(&["a", "b"])
}

pub(super) fn begin_req(
    files: &Files,
    expected: &str,
    purpose: pb::ApplyStepUpPurpose,
) -> pb::BeginApplyStepUpRequest {
    pb::BeginApplyStepUpRequest {
        bundle: super::test_world::source(files),
        expected_active_bundle_hash: expected.to_owned(),
        purpose: purpose.into(),
        approver: String::new(),
    }
}

/// The HTTP request of one call as `who`.
pub(super) fn request(
    who: Who,
    path: &str,
    req: &impl Message,
) -> tonic::codegen::http::Request<tonic::body::Body> {
    let Who::User(n) = who else {
        let mut http = grpc(path, req, None);
        http.extensions_mut()
            .remove::<tonic::transport::server::TcpConnectInfo>();
        http.extensions_mut()
            .insert(fort_authn::peercred::AdmittedPeer {
                cred: fort_authn::peercred::PeerCred {
                    uid: 0,
                    gid: 0,
                    pid: 1,
                },
                groups: Vec::new(),
            });
        return http;
    };
    grpc(path, req, Some(&format!("Bearer {n}")))
}

impl Sw {
    pub(super) async fn call<M: Message + Default>(
        &self,
        who: Who,
        path: &str,
        req: &impl Message,
    ) -> Result<M, Status> {
        let resp = router(&self.w.deps)
            .oneshot(request(who, path, req))
            .await
            .unwrap();
        Ok(messages::<M>(resp).await?.remove(0))
    }

    /// The active bundle's hash.
    pub(super) async fn active(&self) -> String {
        super::apply_tests::active_hash(&self.w).await
    }

    /// `BeginApplyStepUp` of `files` over the active bundle.
    pub(super) async fn begin(
        &self,
        who: Who,
        files: &Files,
        purpose: pb::ApplyStepUpPurpose,
    ) -> Result<pb::BeginApplyStepUpResponse, Status> {
        let req = begin_req(files, &self.active().await, purpose);
        self.call(who, BEGIN, &req).await
    }

    pub(super) async fn get(
        &self,
        who: Who,
        id: &str,
        wait: Option<Duration>,
    ) -> Result<pb::GetApplyStepUpResponse, Status> {
        let req = pb::GetApplyStepUpRequest {
            challenge_id: id.to_owned(),
            wait: wait.and_then(|w| prost_types::Duration::try_from(w).ok()),
        };
        self.call(who, GET, &req).await
    }

    pub(super) async fn cancel(
        &self,
        who: Who,
        id: &str,
    ) -> Result<pb::CancelApplyStepUpResponse, Status> {
        self.call(
            who,
            CANCEL,
            &pb::CancelApplyStepUpRequest {
                challenge_id: id.to_owned(),
            },
        )
        .await
    }

    /// The stored row.
    pub(super) async fn row(&self, id: &str) -> ApplyStepUp {
        let id: ChallengeId = id.parse().unwrap();
        self.store.get(id).await.unwrap().unwrap()
    }

    /// Long-polls until the challenge is no longer waiting.
    pub(super) async fn settled(&self, who: Who, id: &str) -> pb::GetApplyStepUpResponse {
        for _ in 0..40 {
            let r = self
                .get(who, id, Some(Duration::from_secs(2)))
                .await
                .unwrap();
            if r.state() != pb::ChallengeState::Waiting {
                return r;
            }
        }
        panic!("the challenge never left WAITING");
    }

    /// How many challenges are waiting, over every challenger.
    pub(super) async fn waiting(&self) -> u32 {
        let mut n = 0;
        for who in 1..=6u8 {
            let CallerPrincipal::Principal { id, .. } = caller(who).principal else {
                unreachable!()
            };
            let now = fort_core::Clock::now(&SystemClock);
            n += self
                .store
                .open_count(&ActorRef::principal(id), now)
                .await
                .unwrap();
        }
        n
    }

    /// The reason of a refusal.
    pub(super) fn reason(st: &Status) -> String {
        crate::error::tests::detail_of(st).reason
    }
}

pub(super) fn code_of<T: std::fmt::Debug>(r: &Result<T, Status>) -> Code {
    r.as_ref().map_or_else(Status::code, |_| Code::Ok)
}
