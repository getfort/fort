//! The step-up test harness: a fake IdP, a fake store, an authenticator whose key cache the
//! device flow shares, and the device flow itself. Everything runs on a `TestClock`; the poller
//! waits through a `StepPause`, which moves Fort's clock and the IdP's together, so no test
//! sleeps (engineering-standards §7).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests: a failed setup or a wrong variant should panic"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;

use fort_config::approvals::StepUpConfig;
use fort_config::auth::AuthConfig;
use fort_core::actor::ActorRef;
use fort_core::approval::{
    ChallengeId, ChallengeState, Decision, GrantScope, StepUpChallenge, StepUpMethod,
};
use fort_core::clock::Clock;
use fort_core::identity::{Caller, CallerPrincipal, IssuerUrl, PrincipalId};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::ledger_payload::{EntryBody, IdentityChanged, PrincipalRef};
use fort_core::mcp::GrantHash;
use fort_core::stepup::{PrincipalOidc, StepUpBinding};
use fort_core::time::{MonotonicInstant, TimestampMs};
use fort_store::repos::{IdentityRepo, LedgerOutboxRepo};
use fort_store::types::OrgId;
use fort_testkit::idp::FakeIdp;
use fort_testkit::{FakeStore, TestClock};
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use super::oidc::Pause;
use super::*;
use crate::config::OidcSettings;
use crate::oidc::OidcAuthenticator;
use crate::principal::{Authenticator, RequestCredentials};

#[path = "check_tests.rs"]
mod check;
#[path = "flow_tests.rs"]
mod flow;
#[path = "secret_tests.rs"]
mod secret;
#[path = "secrets_tests.rs"]
mod secrets;
#[path = "slack_tests.rs"]
mod slack;

/// One fake IdP, store and clock behind an authenticator and a device flow, with `alice`
/// signed in once (a just-in-time principal).
pub(crate) struct H {
    pub(crate) idp: Arc<FakeIdp>,
    pub(crate) store: Arc<FakeStore>,
    /// The clock every part reads: `test_clock` behind a disarmed `jump`.
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) test_clock: Arc<TestClock>,
    pub(crate) jump: Arc<JumpClock>,
    pub(crate) auth: AuthConfig,
    pub(crate) step_up: StepUpConfig,
    pub(crate) authn: OidcAuthenticator,
    pub(crate) flow: OidcDeviceFlow,
    pub(crate) alice: PrincipalOidc,
    pub(crate) alice_caller: Caller,
}

/// The poller's waits: each moves Fort's clock and the fake IdP's clock by the requested time,
/// then yields. A gated pause first takes a permit, so the test decides when each wait ends.
pub(crate) struct StepPause {
    clock: Arc<TestClock>,
    idp: Arc<FakeIdp>,
    gate: Option<Arc<Semaphore>>,
}

impl StepPause {
    fn new(clock: &Arc<TestClock>, idp: &Arc<FakeIdp>, gate: Option<Arc<Semaphore>>) -> Arc<Self> {
        let (clock, idp) = (clock.clone(), idp.clone());
        Arc::new(Self { clock, idp, gate })
    }
}

#[async_trait]
impl Pause for StepPause {
    async fn wait(&self, d: Duration) {
        if let Some(gate) = &self.gate {
            // The gate is never closed, so `acquire` cannot fail.
            if let Ok(permit) = gate.acquire().await {
                permit.forget();
            }
        }
        self.clock.advance(d);
        self.idp.advance(d);
        tokio::task::yield_now().await;
    }
}

/// A `TestClock` that, once armed, moves 10 s forward on its first read after the fake IdP
/// serves another JWKS fetch: a key refresh that takes 10 s.
pub(crate) struct JumpClock {
    inner: Arc<TestClock>,
    idp: Arc<FakeIdp>,
    armed: AtomicBool,
    fetches: AtomicU32,
}

impl JumpClock {
    /// From now on, the next JWKS fetch costs 10 s.
    pub(crate) fn arm(&self) {
        self.fetches
            .store(self.idp.jwks_fetches(), Ordering::SeqCst);
        self.armed.store(true, Ordering::SeqCst);
    }

    fn maybe_jump(&self) {
        if self.armed.load(Ordering::SeqCst)
            && self.idp.jwks_fetches() > self.fetches.load(Ordering::SeqCst)
            && self.armed.swap(false, Ordering::SeqCst)
        {
            self.inner.advance(Duration::from_secs(10));
        }
    }
}

impl Clock for JumpClock {
    fn now(&self) -> TimestampMs {
        self.maybe_jump();
        self.inner.now()
    }

    fn monotonic(&self) -> MonotonicInstant {
        self.maybe_jump();
        self.inner.monotonic()
    }
}

pub(crate) fn real_now() -> TimestampMs {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    TimestampMs::from_millis(i64::try_from(ms).unwrap())
}

fn merge(v: &mut Value, patch: &Value) {
    for (k, x) in patch.as_object().unwrap() {
        v[k] = x.clone();
    }
}

/// `[auth]` with the one loopback issuer `corp` (client `fort`), patched by `issuer`.
pub(crate) fn auth_config(issuer_url: &str, issuer: &Value) -> AuthConfig {
    let mut one = json!({
        "name": "corp", "issuer": issuer_url, "client_id": "fort", "default": true,
        "allow_insecure_http": true, "http_timeout": "5s",
    });
    merge(&mut one, issuer);
    serde_json::from_value(json!({ "oidc": { "issuers": [one] } })).unwrap()
}

/// `[step_up]` with `[step_up.oidc]` patched by `oidc`.
pub(crate) fn step_up_config(oidc: &Value) -> StepUpConfig {
    let mut o = json!({});
    merge(&mut o, oidc);
    serde_json::from_value(json!({ "oidc": o })).unwrap()
}

/// Default settings.
pub(crate) async fn h() -> H {
    h_with(json!({}), json!({})).await
}

/// A harness with the issuer entry and `[step_up.oidc]` patched.
pub(crate) async fn h_with(issuer: Value, step_up: Value) -> H {
    build(issuer, step_up, None).await
}

/// Default settings, with every poller wait held until the test adds a permit to the gate.
pub(crate) async fn h_gated() -> (H, Arc<Semaphore>) {
    let gate = Arc::new(Semaphore::new(0));
    (build(json!({}), json!({}), Some(gate.clone())).await, gate)
}

async fn build(issuer: Value, step_up: Value, gate: Option<Arc<Semaphore>>) -> H {
    let idp = Arc::new(FakeIdp::start().await.unwrap());
    let store = Arc::new(FakeStore::new());
    // The fake IdP signs on its own clock, which starts at the real time.
    let test_clock = Arc::new(TestClock::new(real_now()));
    let jump = Arc::new(JumpClock {
        inner: test_clock.clone(),
        idp: idp.clone(),
        armed: AtomicBool::new(false),
        fetches: AtomicU32::new(0),
    });
    let clock: Arc<dyn Clock> = jump.clone();
    let pause = StepPause::new(&test_clock, &idp, gate);
    let auth = auth_config(&idp.issuer(), &issuer);
    let step_up = step_up_config(&step_up);
    let settings = OidcSettings::from_config(&auth).unwrap();
    let authn =
        OidcAuthenticator::new(settings, store.clone(), clock.clone(), OrgId::default()).unwrap();
    assert_eq!(authn.refresh_all().await, 1);
    let flow = OidcDeviceFlow::new(&authn, &auth, &step_up)
        .unwrap()
        .with_pause(pause);
    let alice_caller = login(&authn, &idp, clock.as_ref(), "alice").await;
    let alice = PrincipalOidc {
        principal: principal_id(&alice_caller),
        issuer: IssuerUrl::new(idp.issuer()).unwrap(),
        subject: "alice".into(),
    };
    H {
        idp,
        store,
        clock,
        test_clock,
        jump,
        auth,
        step_up,
        authn,
        flow,
        alice,
        alice_caller,
    }
}

/// Signs `sub` in once with a token the IdP minted now: the caller, whose principal exists
/// from then on.
pub(crate) async fn login(
    authn: &OidcAuthenticator,
    idp: &FakeIdp,
    clock: &dyn Clock,
    sub: &str,
) -> Caller {
    let token = idp
        .mint(&idp.valid_claims(sub, clock.now().as_millis() / 1000))
        .unwrap();
    let header = format!("Bearer {token}");
    authn
        .authenticate(&RequestCredentials::Bearer {
            header: &header,
            peer: "10.0.0.7:4000".parse().unwrap(),
        })
        .await
        .unwrap()
}

pub(crate) fn principal_id(c: &Caller) -> PrincipalId {
    match c.principal {
        CallerPrincipal::Principal { id, .. } => id,
        CallerPrincipal::BreakGlass => panic!("not a principal"),
    }
}

impl H {
    pub(crate) fn now(&self) -> TimestampMs {
        self.clock.now()
    }

    /// A waiting challenge for alice, created now, expiring in 600 s.
    pub(crate) fn challenge(&self, decision: Decision, scope: GrantScope) -> StepUpChallenge {
        challenge_for(self.alice.principal, decision, scope, self.now())
    }

    /// `sub` signs in once; its `PrincipalOidc` at this IdP.
    pub(crate) async fn other(&self, sub: &str) -> PrincipalOidc {
        let caller = login(&self.authn, &self.idp, self.clock.as_ref(), sub).await;
        PrincipalOidc {
            principal: principal_id(&caller),
            issuer: self.alice.issuer.clone(),
            subject: sub.into(),
        }
    }

    /// A device flow over the same settings, as a restarted fortd would build it.
    pub(crate) fn restarted(&self) -> OidcDeviceFlow {
        let pause = StepPause::new(&self.test_clock, &self.idp, None);
        OidcDeviceFlow::new(&self.authn, &self.auth, &self.step_up)
            .unwrap()
            .with_pause(pause)
    }

    /// Disables `id` through the store, as `DisablePrincipal` would.
    pub(crate) async fn disable(&self, id: PrincipalId) {
        let body = EntryBody::IdentityChanged(IdentityChanged::PrincipalDisabled(PrincipalRef {
            by: ActorRef::system(),
            principal_id: id,
        }));
        let rec = LedgerDraft::new(
            StreamId::new("system").unwrap(),
            self.now(),
            Actor::System {},
            None,
            body,
        )
        .unwrap();
        self.store
            .set_disabled(&id, true, self.now(), rec)
            .await
            .unwrap();
    }

    pub(crate) async fn outbox(&self) -> Vec<LedgerDraft> {
        let items = self.store.pending(1000).await.unwrap();
        items.into_iter().map(|i| i.draft).collect()
    }
}

/// A waiting challenge for `who` with a fresh id and nonce, bound to approval
/// `01JBB3X7K2M9Q4R8S6T0V1W2Y3` and grant hash `02×32`.
pub(crate) fn challenge_for(
    who: PrincipalId,
    decision: Decision,
    scope: GrantScope,
    now: TimestampMs,
) -> StepUpChallenge {
    let approval_id = "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap();
    let grant_hash = GrantHash::from_bytes([2; 32]);
    let binding = StepUpBinding {
        approval_id,
        grant_hash,
        decision,
        grant_scope: scope,
        principal: who,
    };
    StepUpChallenge {
        local_credential_epoch: None,

        id: ChallengeId::from_ulid(ulid::Ulid::generate()),
        approval_id,
        principal_id: who,
        decision,
        scope,
        grant_hash,
        nonce: format!("n-{}", ulid::Ulid::generate()),
        method: StepUpMethod::OidcDevice {
            issuer: "corp".parse().unwrap(),
        },
        binding_digest: binding.digest(),
        state: ChallengeState::Waiting,
        failure: None,
        created_at: now,
        expires_at: now.saturating_add(Duration::from_mins(10)),
        consumed_at: None,
    }
}
