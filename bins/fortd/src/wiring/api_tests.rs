//! fortd's identity step (design/06 §3.2 step 7) with the OIDC outage cache on (design/05 §4,
//! SPA-322): a recently verified user keeps working while state.db is down, and a user
//! disabled through the identity service just before an outage does not.

use std::sync::Arc;
use std::time::Duration;

use fort_authn::{Authenticator as _, AuthnError, RequestCredentials};
use fort_config::DaemonConfig;
use fort_config::auth::OidcIssuer;
use fort_core::identity::{Caller, CallerPrincipal, PrincipalId};
use fort_store::StoreError;
use fort_testkit::idp::FakeIdp;
use fort_testkit::{FakeLedger, FakeStore, rbac_matrix};

use super::{IdentityParts, IdentityStore, identity_over};

const FAULTS: [StoreError; 3] = [StoreError::Busy, StoreError::Io, StoreError::Full];

fn now_s() -> i64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(d.as_secs()).unwrap()
}

/// One issuer at `idp`, as `startup/tests/oidc.rs` configures it, and a private keys directory.
fn config(idp: &FakeIdp, keys: &std::path::Path) -> DaemonConfig {
    let issuer: OidcIssuer = toml::from_str(&format!(
        "name = \"test\"\nissuer = \"{}\"\nclient_id = \"fort\"\n\
         allow_insecure_http = true\ndefault = true\n",
        idp.issuer()
    ))
    .unwrap();
    let mut c = DaemonConfig::default();
    c.auth.oidc.issuers = vec![issuer];
    c.daemon.keys_dir = keys.to_path_buf();
    c
}

struct World {
    parts: IdentityParts,
    store: Arc<FakeStore>,
    idp: FakeIdp,
    /// The fixture's global admin.
    admin: Caller,
}

impl World {
    async fn call(&self, token: &str) -> Result<Caller, AuthnError> {
        let header = format!("Bearer {token}");
        let peer = "10.0.0.7:4000".parse().unwrap();
        let req = RequestCredentials::Bearer {
            header: &header,
            peer,
        };
        self.parts.authn.authenticate(&req).await
    }

    /// Signs `sub` in (created just in time), once the issuer's keys are fetched.
    async fn sign_in(&self, sub: &str) -> (String, PrincipalId) {
        let token = self.idp.mint(&self.idp.valid_claims(sub, now_s())).unwrap();
        for _ in 0..50 {
            if let Ok(c) = self.call(&token).await {
                let CallerPrincipal::Principal { id, .. } = c.principal else {
                    panic!("not a principal");
                };
                return (token, id);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("{sub}'s token was never accepted");
    }
}

/// fortd's own step 7 over a `FakeStore` seeded with the RBAC fixture.
async fn world(keys: &std::path::Path) -> World {
    let idp = FakeIdp::start().await.unwrap();
    let f = rbac_matrix().unwrap();
    let store = Arc::new(FakeStore::new());
    store.seed(&f).unwrap();
    let parts = identity_over(
        &config(&idp, keys),
        IdentityStore {
            repo: store.clone(),
            outbox: store.clone(),
            local: store.clone(),
        },
        Arc::new(fort_warden_cedar::CedarEngine),
        Arc::new(FakeLedger::new()),
        Arc::new(fort_core::clock::SystemClock),
    )
    .await
    .unwrap();
    parts.service.start().await.unwrap();
    let admin = f.get("boot").unwrap().caller.clone();
    World {
        parts,
        store,
        idp,
        admin,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fortd_identity_evicts_a_disabled_principal_before_an_outage() {
    // contract: AUTH-012 (a user disabled just before a state.db outage is refused)
    // contract: AUTH-007 (the eviction is done before the disable returns)
    let keys = std::env::temp_dir().join(format!("fortd-identity-{}", std::process::id()));
    std::fs::create_dir_all(&keys).unwrap();
    let w = world(&keys).await;

    // Control: the daemon's authenticator has the outage cache on.
    let (ben_token, ben) = w.sign_in("ben").await;
    for e in FAULTS {
        let what = format!("{e:?}");
        w.store.fail_next(e);
        let CallerPrincipal::Principal { id, .. } = w.call(&ben_token).await.unwrap().principal
        else {
            panic!("not a principal");
        };
        assert_eq!(id, ben, "served from the outage cache ({what})");
    }

    // Disabled through the daemon's identity service, then the store fails at once: refused
    // under each fault, and as disabled once the store is back.
    let (token, ann) = w.sign_in("ann").await;
    w.parts.service.disable(&w.admin, &ann).await.unwrap();
    for e in FAULTS {
        let what = format!("{e:?}");
        w.store.fail_next(e);
        assert_eq!(w.call(&token).await, Err(AuthnError::Unavailable), "{what}");
    }
    assert_eq!(w.call(&token).await, Err(AuthnError::Disabled));

    for h in &w.parts.refresh {
        h.abort();
    }
    let _ = std::fs::remove_dir_all(&keys);
}
