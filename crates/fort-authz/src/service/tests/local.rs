//! Local people under the identity service (design/18 §3): the same anti-escalation rules
//! (RBAC-008), and a disable that ends their sessions before it returns (AUTH-016).
#![allow(
    clippy::too_many_lines,
    reason = "test fixture: one person through setup"
)]

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::Arc;
use std::time::Duration;

use argon2::password_hash::try_generate_salt;
use argon2::{Algorithm, Argon2, Params, PasswordHasher as _, Version};
use fort_authn::HashWorkers;
use fort_authn::local::{
    LocalAuth, LocalLimits, LocalLogin, LocalSessionVerifier as _, LoginOutcome, load_local_pepper,
};
use fort_core::identity::{AuthVia, Caller, CallerPrincipal, PrincipalId, PrincipalKind, Scope};
use fort_core::local_auth::{LocalPassword, LocalUsername};
use fort_core::{ActorRef, Clock as _};
use fort_store::repos::LocalAccountRepo as _;
use fort_store::types::{LocalDelivery, LocalEpochGuard, NewLocalAccount, OrgId, PhcHash};
use fort_testkit::FakeStore;
use sha2::{Digest, Sha256};

use super::support::{Harness, build_on};
use crate::service::AuthnCaches;

const KEY: [u8; 32] = [8; 32];
const TEMP: &str = "temporary-password-for-the-service";
const GOOD: &str = "quiet orchard ladder 7 lantern";

fn pw(s: &str) -> LocalPassword {
    LocalPassword::new(s.to_owned()).unwrap()
}

fn local_auth(store: &Arc<FakeStore>, clock: &fort_testkit::TestClock) -> Arc<LocalAuth> {
    let dir = std::env::temp_dir().join(format!("fort-authz-local-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("local-password.pepper");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    f.write_all(&KEY).unwrap();
    let limits = LocalLimits {
        account_per_minute: 50,
        source_per_minute: 500,
        cooldown: Duration::from_mins(1),
        max_sessions: 10,
        max_sessions_per_principal: 5,
        session_max: Duration::from_hours(12),
    };
    Arc::new(LocalAuth::new(
        OrgId::default(),
        store.clone(),
        store.clone(),
        Arc::new(clock.clone()),
        load_local_pepper(&path).unwrap(),
        HashWorkers::new(2, Duration::from_secs(2)),
        limits,
    ))
}

/// A started service with `LocalAuth` among its caches.
async fn harness() -> (Harness, Arc<LocalAuth>) {
    let store = Arc::new(FakeStore::new());
    let clock = fort_testkit::TestClock::new(fort_testkit::fixtures::FIXTURE_TIME);
    let local = local_auth(&store, &clock);
    let extra: Vec<Arc<dyn AuthnCaches>> = vec![local.clone()];
    let h = build_on(fort_testkit::rbac_matrix().unwrap(), store, extra).await;
    h.svc.start().await.unwrap();
    (h, local)
}

/// Person `n`, through setup, with a live session.
async fn person(h: &Harness, local: &LocalAuth, n: u128) -> (PrincipalId, LocalLogin) {
    let id = PrincipalId::from_ulid(ulid::Ulid::from(n));
    let username = LocalUsername::new(format!("person-{n}")).unwrap();
    let now = h.clock.now();
    let params = Params::new(19_456, 2, 1, Some(32)).unwrap();
    let a2 = Argon2::new_with_secret(&KEY, Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let phc = a2
        .hash_password_with_salt(TEMP.as_bytes(), &try_generate_salt().unwrap())
        .unwrap();
    let pepper_id = Sha256::digest(KEY)
        .iter()
        .take(8)
        .fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        });
    let a = h
        .store
        .provision_local(&NewLocalAccount {
            id,
            org_id: OrgId::default(),
            username: username.clone(),
            person: Some(format!("{username}@example.com").parse().unwrap()),
            display: String::new(),
            phc_hash: PhcHash(phc.to_string()),
            pepper_id,
            expires_at: now.saturating_add(Duration::from_hours(24)),
            bindings: vec![],
            bootstrap_group_seen_after: None,
            created_by: ActorRef::break_glass(0),
            now,
        })
        .await
        .unwrap();
    let guard = LocalEpochGuard {
        org_id: a.org_id.clone(),
        principal_id: id,
        expected_epoch: a.credential_epoch,
        by: ActorRef::principal(id),
        now,
    };
    h.store
        .activate_delivery(&LocalDelivery { guard })
        .await
        .unwrap();
    let src = "192.0.2.9".parse().unwrap();
    let LoginOutcome::Setup(s) = local
        .login(username.as_str(), &pw(TEMP), src)
        .await
        .unwrap()
    else {
        panic!("setup only");
    };
    (
        id,
        local
            .setup(&s.handle, &pw(GOOD), &pw(GOOD), src)
            .await
            .unwrap(),
    )
}

fn as_local(id: PrincipalId, l: &LocalLogin) -> Caller {
    Caller {
        principal: CallerPrincipal::Principal {
            id,
            kind: PrincipalKind::LocalUser,
        },
        via: AuthVia::LocalSession {
            session: l.status.id,
            credential_epoch: l.status.credential_epoch,
        },
        groups: Vec::new(),
        credential_expires_at: Some(l.status.expires_at),
    }
}

#[tokio::test]
async fn auth_016_disable_purges_local_sessions() {
    // contract: AUTH-016
    let (h, local) = harness().await;
    let (id, s) = person(&h, &local, 900_007).await;
    assert!(local.verify(&s.handle).await.is_ok());
    h.svc.disable(&h.admin(), &id).await.unwrap();
    assert!(
        s.ended.is_cancelled(),
        "ended before DisablePrincipal returned"
    );
    assert!(local.verify(&s.handle).await.is_err());
    h.svc.enable(&h.admin(), &id).await.unwrap();
    assert!(
        local.verify(&s.handle).await.is_err(),
        "re-enable never revives a session"
    );
}

#[tokio::test]
async fn rbac_008_local_binding_cannot_escalate() {
    // contract: RBAC-008
    let (h, local) = harness().await;
    let (op, s) = person(&h, &local, 900_001).await;
    h.bind_user(op, "operator", h.sre()).await;
    let caller = as_local(op, &s);
    // Binding admin needs every admin permission: a local operator has them nowhere.
    let admin_role = h
        .svc
        .bind(
            &caller,
            &crate::service::SubjectInput::User(op),
            "admin",
            Scope::Global,
        )
        .await;
    assert!(admin_role.is_err(), "{admin_role:?}");
    // Enabling a local admin needs every permission that admin holds.
    let (boss, _) = person(&h, &local, 900_002).await;
    h.bind_user(boss, "admin", Scope::Global).await;
    h.svc.disable(&h.admin(), &boss).await.unwrap();
    assert!(h.svc.enable(&caller, &boss).await.is_err());
    // A local person never holds a token, and an admin cannot issue one for them.
    let token = h
        .svc
        .issue_token(&h.admin(), &op, None, String::new())
        .await;
    assert!(token.is_err(), "no token for a local human");
}

#[tokio::test]
async fn auth_014_local_username_in_principal_views() {
    // contract: AUTH-014
    let (h, local) = harness().await;
    let (id, _) = person(&h, &local, 900_003).await;
    let p = h.svc.principal(&id).await.unwrap();
    assert_eq!(p.kind, PrincipalKind::LocalUser);
    let name = h.svc.local_username(&p).await.unwrap().unwrap();
    assert_eq!(name.as_str(), "person-900003");
    let admin = h.svc.principal(&h.id("boot")).await.unwrap();
    assert_eq!(
        h.svc.local_username(&admin).await.unwrap(),
        None,
        "only local people"
    );
}
