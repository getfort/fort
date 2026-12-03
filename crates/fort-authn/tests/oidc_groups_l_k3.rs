//! Group claims as the M0 spike recorded them per IdP (L-K1, L-K3; design/05 §3.1 step 6).
//! Keycloak sends every group with no overage marker; Google sends no groups claim. Entra and
//! Okta stay `[live]` and have no case here.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::sync::{Arc, Mutex};

use fort_authn::AuthnError;
use fort_core::identity::{GroupKey, IssuerUrl};
use fort_store::repos::IdentityRepo;
use fort_store::types::{OrgId, Principal};
use serde_json::Value;
use support::{H, h, h_with};

/// `tests/fixtures/idp-groups/<name>.json`, without its `_evidence` note.
fn fixture(name: &str) -> Value {
    let path = format!(
        "{}/tests/fixtures/idp-groups/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v.as_object_mut().unwrap().remove("_evidence").unwrap();
    v
}

/// Valid claims for `sub` with the harness's default `groups` removed and `fixture` merged in,
/// so the token's groups, or their absence, are exactly the recording's.
fn minted(h: &H, sub: &str, fixture: &Value) -> Value {
    let mut c = h.claims(sub);
    let m = c.as_object_mut().unwrap();
    m.remove("groups");
    for (k, v) in fixture.as_object().unwrap() {
        m.insert(k.clone(), v.clone());
    }
    c
}

fn keys(h: &H, names: &[&str]) -> Vec<GroupKey> {
    let iss = IssuerUrl::new(h.idp.issuer()).unwrap();
    let mut k: Vec<_> = names
        .iter()
        .map(|n| GroupKey::new(iss.clone(), *n).unwrap())
        .collect();
    k.sort();
    k
}

async fn stored(h: &H, sub: &str) -> Principal {
    let iss = IssuerUrl::new(h.idp.issuer()).unwrap();
    h.store
        .find_user_by_oidc(&OrgId::default(), &iss, sub)
        .await
        .unwrap()
        .unwrap()
}

/// Captured `tracing` output.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn auth_001_l_k3_group_claims_per_idp() {
    // contract: AUTH-001
    let h = h().await;

    // Keycloak, 3 groups: all of them, sorted.
    let three = minted(&h, "alice", &fixture("keycloak-3"));
    let caller = h.login(&three).await.unwrap();
    let want = keys(&h, &["kc-group-001", "kc-group-002", "kc-group-003"]);
    assert_eq!(caller.groups, want);

    // Keycloak, 250 groups (over the 200 cap): none, the stored groups cleared, one warning
    // with the count and the cap, and no group name logged.
    h.login(&h.claims("bob")).await.unwrap();
    assert_eq!(stored(&h, "bob").await.groups, keys(&h, &["sre"]));
    let many = fixture("keycloak-250");
    assert_eq!(many["groups"].as_array().unwrap().len(), 250);
    let logs = Capture::default();
    let sink = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let caller = h.login(&minted(&h, "bob", &many)).await.unwrap();
    drop(guard);
    assert!(caller.groups.is_empty());
    assert!(stored(&h, "bob").await.groups.is_empty(), "fail closed");
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let warns: Vec<&str> = text.lines().filter(|l| l.contains(" WARN ")).collect();
    assert_eq!(warns.len(), 1, "{text}");
    let w = warns[0];
    assert!(
        w.contains("groups claim over the cap; the token's group bindings are ignored"),
        "{w}"
    );
    assert!(w.contains("count=250") && w.contains("cap=200"), "{w}");
    assert!(!text.contains("kc-group-"), "no group name is logged");

    // Google: no groups claim at all. The caller has none and the stored groups stay.
    let google = fixture("google-no-groups");
    let claims = minted(&h, "carol", &google);
    assert!(claims.get("groups").is_none(), "no groups member is signed");
    assert_eq!(claims["hd"], "example.com");
    h.login(&h.claims("carol")).await.unwrap();
    let caller = h.login(&claims).await.unwrap();
    assert!(caller.groups.is_empty());
    assert_eq!(
        stored(&h, "carol").await.groups,
        keys(&h, &["sre"]),
        "Absent: left as is"
    );

    // With required groups, a Google user is refused: per-user bindings can't satisfy them.
    let req = h_with(|s| s.required_groups = vec!["fort-users".into()]).await;
    let claims = minted(&req, "dave", &google);
    assert_eq!(req.login(&claims).await, Err(AuthnError::GroupRequired));
}
