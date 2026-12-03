//! SPA-344: reissue never grants admin, the child shell is always reaped, and the bootstrap token
//! stays in wiped buffers.

use fort_core::identity::{PrincipalKind, Scope};
use fort_store::repos::IdentityRepo;
use fort_store::types::{BindingFilter, BindingSubject, OrgId};

use super::*;

/// Compiles only for a wiped buffer.
fn wiped(_: &Zeroizing<String>) {}

/// The bootstrap account's id.
async fn bootstrap_id(a: &FakeApi) -> PrincipalId {
    let name = ServiceAccountName::new(ACCOUNT).unwrap();
    a.find_service_account(&name).await.unwrap().unwrap()
}

#[tokio::test]
async fn reissue_refuses_without_admin_binding() {
    let (a, u) = (api().await, user());
    bootstrap(&a, &u, &ctx(), Mode::Install).await.unwrap();
    let old = delivered(&u);
    let id = bootstrap_id(&a).await;
    // The operator removes bootstrap-admin's admin binding.
    let all = BindingFilter {
        org: OrgId::default(),
        subject: None,
        role: None,
        scope: None,
    };
    for b in a.h.store.list_bindings(&all).await.unwrap() {
        if matches!(b.subject, BindingSubject::Principal { id: p, .. } if p == id) {
            let rec = setup_rec(a.h.now(), a.h.alice.id);
            a.h.store.delete_binding(&b.id, rec).await.unwrap();
        }
    }
    let err = bootstrap(&a, &u, &ctx(), Mode::Reissue).await.unwrap_err();
    assert!(matches!(err, BootstrapError::NotAdmin), "{err:?}");
    assert!(err.to_string().contains("admin socket"));
    assert!(a.h.tokens.verify(&old).await.is_ok(), "nothing was revoked");
    assert_eq!(a.tokens(None).await.items.len(), 1, "nothing was issued");
    assert_eq!(delivered(&u), old, "no file was written");
    let holders = a.global_admin_bindings().await.unwrap();
    assert!(
        !holders
            .iter()
            .any(|b| matches!(b, AdminBinding::Principal { id: p, .. } if *p == id))
    );
    // With the binding back, reissue works and never binds: a bind would fail here.
    let subject = BindingSubject::Principal {
        id,
        kind: PrincipalKind::ServiceAccount,
    };
    bind(&a.h, subject, Scope::Global).await;
    a.fail_bind.store(true, Ordering::SeqCst);
    let out = bootstrap(&a, &u, &ctx(), Mode::Reissue).await.unwrap();
    assert!(matches!(out, Outcome::Issued { .. }));
    assert!(
        a.fail_bind.load(Ordering::SeqCst),
        "bind_admin_global was not called"
    );
    assert!(
        a.h.tokens.verify(&old).await.is_err(),
        "the old token was revoked"
    );
}

#[tokio::test]
async fn reissue_refuses_when_another_principal_holds_admin() {
    // Gate 2: alice holds admin @ global, bootstrap-admin no longer does, and its token is live.
    let (a, u) = (api().await, user());
    bootstrap(&a, &u, &ctx(), Mode::Install).await.unwrap();
    let old = delivered(&u);
    let file = u.config_dir.join("credentials").join("local.json");
    let before = std::fs::read(&file).unwrap();
    let id = bootstrap_id(&a).await;
    let all = BindingFilter {
        org: OrgId::default(),
        subject: None,
        role: None,
        scope: None,
    };
    for b in a.h.store.list_bindings(&all).await.unwrap() {
        if matches!(b.subject, BindingSubject::Principal { id: p, .. } if p == id) {
            let rec = setup_rec(a.h.now(), a.h.alice.id);
            a.h.store.delete_binding(&b.id, rec).await.unwrap();
        }
    }
    let alice = BindingSubject::Principal {
        id: a.h.alice.id,
        kind: PrincipalKind::User,
    };
    bind(&a.h, alice, Scope::Global).await;
    let err = bootstrap(&a, &u, &ctx(), Mode::Reissue).await.unwrap_err();
    assert!(matches!(err, BootstrapError::NotAdmin), "{err:?}");
    assert!(a.h.tokens.verify(&old).await.is_ok(), "nothing was revoked");
    assert_eq!(a.tokens(None).await.items.len(), 1, "nothing was issued");
    assert_eq!(
        std::fs::read(&file).unwrap(),
        before,
        "the credential is unchanged"
    );
}

#[test]
fn as_user_reaps_child_when_stdin_write_fails() {
    let u = user();
    std::fs::create_dir_all(&u.config_dir).unwrap();
    let big = vec![b'x'; 1 << 20];
    let target: &Path = &u.config_dir;
    for (script, why) in [
        ("exit 3", "is a symlink or not the user's own"),
        ("exit 0", "could not be written as the invoking user"),
    ] {
        match as_user(&u, script, &[target], &big) {
            Err(BootstrapError::Unsafe { why: got, .. }) => assert_eq!(got, why, "{script}"),
            other => panic!("{script}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn bootstrap_token_zeroizing_end_to_end() {
    // contract: AUTH-009
    let (a, u) = (api().await, user());
    bootstrap(&a, &u, &ctx(), Mode::Install).await.unwrap();
    let cred = CredentialStore::new(&u.config_dir).load(CONTEXT).unwrap();
    let Credential::Token { token } = &cred else {
        panic!("a token credential");
    };
    wiped(token);
    let file = u.config_dir.join("credentials").join("local.json");
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    assert_eq!(json["kind"], "token");
    assert_eq!(
        json["token"].as_str(),
        Some(token.as_str()),
        "the JSON is unchanged"
    );
}
