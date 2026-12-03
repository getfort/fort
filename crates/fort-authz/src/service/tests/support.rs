//! The service over `FakeStore`, the crate's `SetEngine` and a real `LocalTokens`, with a
//! recording cache and an outbox that yields before every backlog read (so a missing write lock
//! lets two changes interleave between their guard and their write).

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_authn::tokens::Pepper;
use fort_authn::{LocalTokens, SlackLinks};
use fort_config::auth::{AuthConfig, OidcIssuer};
use fort_core::identity::{
    AuthVia, BindingId, Caller, CallerPrincipal, GroupKey, IssuerUrl, RoleName, Scope, TokenId,
};
use fort_core::{ActorRef, Clock, OrgId, PrincipalId};
use fort_store::StoreError;
use fort_store::repos::{IdentityRepo, LedgerOutboxRepo};
use fort_store::types::{
    AuthzSnapshot, Binding, BindingSubject, OutboxBacklog, OutboxId, OutboxItem, Page, Principal,
    PrincipalFilter, TokenInfo,
};
use fort_testkit::fixtures::{CORP, FIXTURE_TIME};
use fort_testkit::{FakeStore, RbacFixture, TestClock, rbac_matrix};
use serde_json::Value;

use crate::authorizer::Authorizer;
use crate::records::Change;
use crate::service::{AuthnCaches, IdentityDeps, IdentityService, SubjectInput};
use crate::tests::engine::SetEngine;

/// One eviction a cache was asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Evicted {
    Token(TokenId),
    Principal(PrincipalId),
}

/// Records every eviction.
#[derive(Default)]
pub(super) struct Recorder(pub(super) Mutex<Vec<Evicted>>);

impl Recorder {
    pub(super) fn seen(&self) -> Vec<Evicted> {
        self.0.lock().unwrap().clone()
    }
}

impl AuthnCaches for Recorder {
    fn evict_token(&self, id: &TokenId) {
        self.0.lock().unwrap().push(Evicted::Token(*id));
    }

    fn evict_principal(&self, id: &PrincipalId) {
        self.0.lock().unwrap().push(Evicted::Principal(*id));
    }
}

/// The fake's outbox, yielding once before each backlog read.
pub(super) struct YieldingOutbox(pub(super) Arc<FakeStore>);

#[async_trait]
impl LedgerOutboxRepo for YieldingOutbox {
    async fn pending(&self, limit: u32) -> Result<Vec<OutboxItem>, StoreError> {
        self.0.pending(limit).await
    }

    async fn delete(&self, ids: &[OutboxId]) -> Result<(), StoreError> {
        self.0.delete(ids).await
    }

    async fn backlog(&self) -> Result<OutboxBacklog, StoreError> {
        tokio::task::yield_now().await;
        self.0.backlog().await
    }
}

pub(super) struct Harness {
    pub(super) f: RbacFixture,
    pub(super) store: Arc<FakeStore>,
    pub(super) engine: Arc<SetEngine>,
    pub(super) authz: Arc<Authorizer>,
    pub(super) tokens: Arc<LocalTokens>,
    pub(super) caches: Arc<Recorder>,
    pub(super) clock: TestClock,
    pub(super) svc: IdentityService,
}

/// The `corp` and `other` issuers of the fixture.
fn auth() -> AuthConfig {
    let issuer = |name: &str, url: &str| -> OidcIssuer {
        serde_json::from_value(serde_json::json!({
            "name": name, "issuer": url, "client_id": "fort",
        }))
        .unwrap()
    };
    let mut a = AuthConfig::default();
    a.oidc.issuers = vec![
        issuer("corp", CORP),
        issuer("other", fort_testkit::fixtures::OTHER),
    ];
    a
}

async fn pepper(store: &FakeStore) -> fort_authn::tokens::PepperState {
    let dir = std::env::temp_dir().join(format!("fort-authz-{}", ulid::Ulid::generate()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("token.pepper");
    let state = Pepper::load_or_create(&path, store, &OrgId::default())
        .await
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    state
}

/// The service over the design/05 §7.4 matrix (`f`), not started.
pub(super) async fn build(f: RbacFixture) -> Harness {
    build_on(f, Arc::new(FakeStore::new()), vec![]).await
}

/// [`build`] over `store` (seeded with `f` here), with `extra` evicted after the local tokens
/// and the recorder.
pub(super) async fn build_on(
    f: RbacFixture,
    store: Arc<FakeStore>,
    extra: Vec<Arc<dyn AuthnCaches>>,
) -> Harness {
    store.seed(&f).unwrap();
    let engine = SetEngine::shared();
    let authz = Arc::new(Authorizer::new(engine.clone()));
    let clock = TestClock::new(FIXTURE_TIME);
    let repo: Arc<dyn IdentityRepo> = store.clone();
    let tokens = Arc::new(LocalTokens::new(
        repo.clone(),
        Arc::new(clock.clone()),
        pepper(&store).await,
    ));
    let caches = Arc::new(Recorder::default());
    let svc = IdentityService::new(IdentityDeps {
        org: OrgId::default(),
        repo: repo.clone(),
        outbox: Arc::new(YieldingOutbox(store.clone())),
        authz: authz.clone(),
        tokens: tokens.clone(),
        slack: Arc::new(SlackLinks::new(repo, Arc::new(clock.clone()))),
        caches: [
            vec![tokens.clone() as Arc<dyn AuthnCaches>, caches.clone()],
            extra,
        ]
        .concat(),
        clock: Arc::new(clock.clone()),
        auth: auth(),
        local: Some(store.clone()),
    });
    Harness {
        f,
        store,
        engine,
        authz,
        tokens,
        caches,
        clock,
        svc,
    }
}

/// The service over `f`, started.
pub(super) async fn harness_with(f: RbacFixture) -> Harness {
    let h = build(f).await;
    h.svc.start().await.unwrap();
    h
}

/// The service over the matrix, started.
pub(super) async fn harness() -> Harness {
    harness_with(rbac_matrix().unwrap()).await
}

impl Harness {
    pub(super) fn caller(&self, name: &str) -> Caller {
        self.f.get(name).unwrap().caller.clone()
    }

    pub(super) fn id(&self, name: &str) -> PrincipalId {
        self.f.get(name).unwrap().principal.as_ref().unwrap().id
    }

    pub(super) fn sre(&self) -> Scope {
        Scope::Project(self.f.sre().unwrap())
    }

    /// `boot`, the fixture's global admin (a service account).
    pub(super) fn admin(&self) -> Caller {
        self.caller("boot")
    }

    /// Every pending outbox row: `(change, payload)`.
    pub(super) async fn outbox(&self) -> Vec<(String, Value)> {
        let rows = self.store.pending(100_000).await.unwrap();
        rows.iter()
            .map(|r| {
                let body = serde_json::to_value(r.draft.body()).unwrap();
                let payload = body["payload"].clone();
                (payload["change"].as_str().unwrap().to_owned(), payload)
            })
            .collect()
    }

    /// The changes of the rows after the first `from`.
    pub(super) async fn changes_since(&self, from: usize) -> Vec<String> {
        let all = self.outbox().await;
        all.into_iter().skip(from).map(|(c, _)| c).collect()
    }

    /// Everything identity holds, to compare before and after a refusal.
    pub(super) async fn state(&self) -> State {
        let org = OrgId::default();
        let f = PrincipalFilter {
            org: org.clone(),
            kind: None,
            include_disabled: true,
        };
        let principals = self.store.list_principals(&f, Page::first(500));
        let tokens = self.store.list_tokens(&org, None, Page::first(500));
        State {
            snapshot: self.store.authz_snapshot(&org).await.unwrap(),
            principals: principals.await.unwrap().items,
            tokens: tokens.await.unwrap().items,
            outbox: self.outbox().await.len(),
        }
    }

    /// Binds `role` at `scope` to user `who`, as the global admin.
    pub(super) async fn bind_user(&self, who: PrincipalId, role: &str, scope: Scope) -> Binding {
        let s = SubjectInput::User(who);
        self.svc.bind(&self.admin(), &s, role, scope).await.unwrap()
    }

    /// The fixture binding of `who`.
    pub(super) fn binding_of(&self, who: &str) -> Binding {
        self.f.get(who).unwrap().bindings[0].clone()
    }

    /// A stored write with its record, as setup (not a change under test): one outbox row
    /// dated now, and erin left enabled.
    pub(super) async fn outbox_row(&self) {
        let (erin, at) = (self.id("erin"), self.clock.now());
        let change = Change { caller: None, at };
        let rec = change.principal_enabled(erin, vec![]).unwrap();
        self.store
            .set_disabled(&erin, false, at, rec)
            .await
            .unwrap();
    }

    /// Drains the outbox, as the ledger writer would.
    pub(super) async fn drain(&self) {
        let ids: Vec<_> = self.store.pending(100_000).await.unwrap();
        let ids: Vec<_> = ids.iter().map(|i| i.id).collect();
        self.store.delete(&ids).await.unwrap();
    }
}

/// Identity, as the store holds it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct State {
    pub(super) snapshot: AuthzSnapshot,
    pub(super) principals: Vec<Principal>,
    pub(super) tokens: Vec<TokenInfo>,
    pub(super) outbox: usize,
}

/// A break-glass caller on the admin socket with peer uid `uid`.
pub(super) fn break_glass(uid: u32) -> Caller {
    Caller {
        principal: CallerPrincipal::BreakGlass,
        via: AuthVia::BreakGlass { uid, pid: 4242 },
        groups: vec![],
        credential_expires_at: None,
    }
}

/// The matrix plus 10,000 `viewer` bindings at global, to groups `g0` … `g9999` of `corp`: the
/// store is at its binding limit.
pub(super) fn at_capacity() -> RbacFixture {
    let mut f = rbac_matrix().unwrap();
    let viewer = RoleName::new("viewer").unwrap();
    let extra = (0..10_000u128).map(|n| Binding {
        id: BindingId::from_ulid(ulid::Ulid::from_parts(7, n + 1)),
        org_id: OrgId::default(),
        role: viewer.clone(),
        scope: Scope::Global,
        subject: BindingSubject::Group(
            GroupKey::new(IssuerUrl::new(CORP).unwrap(), format!("g{n}")).unwrap(),
        ),
        created_at: FIXTURE_TIME,
        created_by: ActorRef::system(),
    });
    f.principals[0].bindings.extend(extra);
    f
}

/// The id of capacity binding `g<n>`.
pub(super) fn capacity_binding(n: u128) -> BindingId {
    BindingId::from_ulid(ulid::Ulid::from_parts(7, n + 1))
}
