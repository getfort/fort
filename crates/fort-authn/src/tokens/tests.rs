//! The token test harness: `fort-testkit`'s `FakeStore` as the `IdentityRepo`, a `TestClock`, a
//! pepper in a temp dir, the service account `ci` and the user `alice`.

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use fort_core::identity::{IssuerUrl, PrincipalId, ServiceAccountName};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef, SystemRecord};
use fort_core::ledger_payload::{
    EntryBody, IdentityChanged, PrincipalRef, TokenIssued, TokenRevoked,
};
use fort_core::time::TimestampMs;
use fort_core::{ActorRef, Clock};
use fort_store::StoreError;
use fort_store::repos::IdentityRepo;
use fort_store::types::{
    NewServiceAccount, NewToken, NewUser, OrgId, Principal, StoredToken, TokenInfo,
};
use fort_testkit::{FakeStore, TestClock};

use super::*;
use crate::principal::RequestCredentials;
use crate::ratelimit::{Authenticators, FailureLimiter};

#[path = "format_tests.rs"]
mod format_t;
#[path = "issue_tests.rs"]
mod issue_t;
#[path = "verify_tests.rs"]
mod verify_t;

pub(crate) fn tmp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fort-authn-{tag}-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

pub(crate) fn bearer(header: &str, n: u8) -> RequestCredentials<'_> {
    let peer = SocketAddr::from(([192, 0, 2, n], 40_000));
    RequestCredentials::Bearer { header, peer }
}

pub(crate) fn wrong_secret(token: &str) -> String {
    format!("{}{}", &token[..19], format::mint().unwrap().secret())
}

pub(crate) fn sys_rec(now: TimestampMs, body: EntryBody) -> SystemRecord {
    let stream = StreamRef::System.id();
    LedgerDraft::new(stream, now, Actor::System {}, None, body).unwrap()
}

/// The record of a setup write (a principal or a binding). The fake store only keeps it in its
/// outbox, which these tests do not read.
pub(crate) fn setup_rec(now: TimestampMs, id: PrincipalId) -> SystemRecord {
    let by = ActorRef::system();
    let change = IdentityChanged::PrincipalDisabled(PrincipalRef {
        by,
        principal_id: id,
    });
    sys_rec(now, EntryBody::IdentityChanged(change))
}

/// The `token_issued` record of one issue attempt.
#[allow(
    clippy::unnecessary_wraps,
    reason = "the shape `LocalTokens::issue` takes for its record builder"
)]
pub(crate) fn issued_rec(t: &NewToken) -> Result<SystemRecord, IssueError> {
    let change = IdentityChanged::TokenIssued(TokenIssued {
        by: t.created_by.clone(),
        token_id: t.id,
        principal_id: t.principal_id,
        prefix: t.prefix.clone(),
        expires_at_ms: t.expires_at,
        description: t.description.clone(),
        target_roles: vec![],
    });
    Ok(sys_rec(t.now, EntryBody::IdentityChanged(change)))
}

pub(crate) async fn new_service_account(
    store: &FakeStore,
    now: TimestampMs,
    name: &ServiceAccountName,
) -> Result<Principal, StoreError> {
    let id = PrincipalId::from_ulid(ulid::Ulid::generate());
    let (org_id, display) = (OrgId::default(), name.to_string());
    let created_by = ActorRef::system();
    let name = name.clone();
    let a = NewServiceAccount {
        id,
        org_id,
        name,
        display,
        created_by,
        now,
    };
    store.create_service_account(&a, setup_rec(now, id)).await
}

pub(crate) struct H {
    pub(crate) store: Arc<FakeStore>,
    pub(crate) clock: Arc<TestClock>,
    pub(crate) pepper_path: PathBuf,
    pub(crate) tokens: Arc<LocalTokens>,
    pub(crate) ci: Principal,
    pub(crate) alice: Principal,
}

pub(crate) async fn h() -> H {
    let store = Arc::new(FakeStore::new());
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(1_800_000_000_000)));
    let pepper_path = tmp_dir("pepper").join("token.pepper");
    let org = OrgId::default();
    let state = Pepper::load_or_create(&pepper_path, store.as_ref(), &org)
        .await
        .unwrap();
    assert!(matches!(state, PepperState::Ready(_)), "created");
    let tokens = Arc::new(LocalTokens::new(store.clone(), clock.clone(), state));
    let now = clock.now();
    let ci_name = ServiceAccountName::new("ci").unwrap();
    let ci = new_service_account(&store, now, &ci_name).await.unwrap();
    let id = PrincipalId::from_ulid(ulid::Ulid::generate());
    let u = NewUser {
        id,
        org_id: org,
        iss: IssuerUrl::new("https://login.example.com").unwrap(),
        sub: "alice".into(),
        display: "alice".into(),
        placeholder: false,
        created_by: ActorRef::system(),
        now,
    };
    let alice = store.create_user(&u, setup_rec(now, id)).await.unwrap();
    H {
        store,
        clock,
        pepper_path,
        tokens,
        ci,
        alice,
    }
}

impl H {
    pub(crate) fn now(&self) -> TimestampMs {
        self.clock.now()
    }

    pub(crate) async fn stored(&self, p: &fort_core::identity::TokenPrefix) -> StoredToken {
        self.store.find_token_by_prefix(p).await.unwrap().unwrap()
    }

    pub(crate) async fn service_account(&self, name: &str) -> Principal {
        let name = ServiceAccountName::new(name).unwrap();
        new_service_account(&self.store, self.now(), &name)
            .await
            .unwrap()
    }

    /// Issues a token for `p` with `ttl` (`None`: the default).
    pub(crate) async fn try_issue(
        &self,
        p: &Principal,
        ttl: Option<Duration>,
    ) -> Result<IssuedToken, IssueError> {
        let (description, created_by) = ("test".into(), ActorRef::system());
        let req = IssueRequest {
            principal: p,
            ttl,
            description,
            created_by,
        };
        self.tokens.issue(req, &issued_rec).await
    }

    pub(crate) async fn issue(&self, p: &Principal) -> IssuedToken {
        self.try_issue(p, None).await.unwrap()
    }

    /// `RevokeToken` through `LocalTokens`.
    pub(crate) async fn revoke(&self, t: &TokenInfo) {
        let change = IdentityChanged::TokenRevoked(TokenRevoked {
            by: ActorRef::system(),
            token_id: t.id,
            principal_id: t.principal_id,
            prefix: t.prefix.clone(),
        });
        let rec = sys_rec(self.now(), EntryBody::IdentityChanged(change));
        self.tokens.revoke(&t.id, self.now(), rec).await.unwrap();
    }

    /// `DisablePrincipal`: the store, then the cache.
    pub(crate) async fn disable(&self, id: PrincipalId) {
        let rec = setup_rec(self.now(), id);
        self.store
            .set_disabled(&id, true, self.now(), rec)
            .await
            .unwrap();
        self.tokens.evict_principal(&id);
    }

    /// A router over these tokens with a failure limit of `limit`.
    pub(crate) fn router(&self, limit: u32) -> Authenticators {
        let limiter = FailureLimiter::new(limit, self.clock.clone());
        Authenticators::new(None, Some(self.tokens.clone()), None, limiter)
    }
}
