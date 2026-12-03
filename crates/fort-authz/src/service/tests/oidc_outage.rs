//! A disable through the service reaches the OIDC outage cache (design/05 §4, SPA-322): with
//! the cache on, a recently verified user keeps working while state.db is down, and a user
//! disabled just before the outage does not.

use std::sync::Arc;
use std::time::Duration;

use fort_authn::{
    Authenticator, AuthnError, IssuerSettings, OidcAuthenticator, OidcSettings, RequestCredentials,
};
use fort_core::identity::{Caller, CallerPrincipal, IssuerName, IssuerUrl};
use fort_core::{OrgId, PrincipalId};
use fort_store::StoreError;
use fort_testkit::fixtures::FIXTURE_TIME;
use fort_testkit::idp::FakeIdp;
use fort_testkit::{FakeStore, TestClock, rbac_matrix};

use super::support::{Harness, build_on};
use crate::service::AuthnCaches;

const FAULTS: [StoreError; 3] = [StoreError::Busy, StoreError::Io, StoreError::Full];

/// One issuer `corp` at the fake IdP, the fields fort-authn's own tests use.
fn settings(issuer: &str) -> OidcSettings {
    OidcSettings {
        clock_skew: Duration::from_mins(1),
        max_token_lifetime: Duration::from_hours(24),
        issuers: vec![IssuerSettings {
            name: IssuerName::new("corp").unwrap(),
            issuer: IssuerUrl::new(issuer).unwrap(),
            client_id: "fort".into(),
            audience: "fort".into(),
            console_client_id: None,
            groups_claim: "groups".into(),
            display_claim: "email".into(),
            required_groups: vec![],
            jwks_refresh: Duration::from_mins(15),
            jwks_max_stale: Duration::from_hours(24),
            http_timeout: Duration::from_secs(5),
            allow_insecure_http: true,
        }],
    }
}

/// The service and an OIDC authenticator with the outage cache on, over one store, with the
/// authenticator in `IdentityDeps.caches` as fortd wires it.
struct World {
    h: Harness,
    store: Arc<FakeStore>,
    idp: FakeIdp,
    auth: Arc<OidcAuthenticator>,
}

async fn world() -> World {
    let idp = FakeIdp::start().await.unwrap();
    let store = Arc::new(FakeStore::new());
    let clock = Arc::new(TestClock::new(FIXTURE_TIME));
    let auth = OidcAuthenticator::new(
        settings(&idp.issuer()),
        store.clone(),
        clock,
        OrgId::default(),
    );
    let auth = Arc::new(auth.unwrap().with_outage_cache());
    assert_eq!(auth.refresh_all().await, 1);
    let extra: Vec<Arc<dyn AuthnCaches>> = vec![auth.clone()];
    let h = build_on(rbac_matrix().unwrap(), store.clone(), extra).await;
    h.svc.start().await.unwrap();
    World {
        h,
        store,
        idp,
        auth,
    }
}

impl World {
    /// A token for `sub`, valid now.
    fn token(&self, sub: &str) -> String {
        let now_s = FIXTURE_TIME.as_millis() / 1000;
        self.idp.mint(&self.idp.valid_claims(sub, now_s)).unwrap()
    }

    async fn call(&self, token: &str) -> Result<Caller, AuthnError> {
        let header = format!("Bearer {token}");
        let peer = "10.0.0.7:4000".parse().unwrap();
        let req = RequestCredentials::Bearer {
            header: &header,
            peer,
        };
        self.auth.authenticate(&req).await
    }

    /// Signs `sub` in (created just in time) and returns its token and principal.
    async fn sign_in(&self, sub: &str) -> (String, PrincipalId) {
        let token = self.token(sub);
        let CallerPrincipal::Principal { id, .. } = self.call(&token).await.unwrap().principal
        else {
            panic!("not a principal");
        };
        (token, id)
    }
}

#[tokio::test]
async fn auth_012_disable_via_service_then_outage_refused() {
    // contract: AUTH-012 (a user disabled just before a state.db outage is refused)
    // contract: AUTH-007 (the eviction is done before the disable returns)
    let w = world().await;

    // Control: the cache is on, so an enabled user keeps working through each fault.
    let (bob_token, bob) = w.sign_in("bob").await;
    for e in FAULTS {
        let what = format!("{e:?}");
        w.store.fail_next(e);
        let CallerPrincipal::Principal { id, .. } = w.call(&bob_token).await.unwrap().principal
        else {
            panic!("not a principal");
        };
        assert_eq!(
            id, bob,
            "served from the outage cache while the store is down ({what})"
        );
    }

    // A user disabled through the service, then the store fails at once: refused under each
    // fault, and as disabled once the store is back.
    let (token, alice) = w.sign_in("alice").await;
    w.h.svc.disable(&w.h.admin(), &alice).await.unwrap();
    for e in FAULTS {
        let what = format!("{e:?}");
        w.store.fail_next(e);
        assert_eq!(w.call(&token).await, Err(AuthnError::Unavailable), "{what}");
    }
    assert_eq!(w.call(&token).await, Err(AuthnError::Disabled));
}
