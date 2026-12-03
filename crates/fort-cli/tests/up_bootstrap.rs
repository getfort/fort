//! S21 through `fort up` (M15b2): OPS-013 (a token only when no admin exists) and AUTH-009 (the
//! token only in the invoking user's private credential file, never in any output).

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

use std::fs;
use std::os::unix::fs::MetadataExt as _;

use fake_sys::{FakeSys, Root, TOKEN, run};
use fort_authn::bootstrap::AdminBinding;
use fort_authn::client::{Credential, CredentialStore};
use fort_cli::ops::up::UpOptions;
use fort_core::ids::PrincipalId;

// contract: OPS-013
#[test]
fn ops_013_bootstrap_once() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &fake_sys::bootstrap_options()).0.unwrap();
    fake.tick();
    let (r, out) = run(&fake, &root, &fake_sys::bootstrap_options());
    r.unwrap();
    assert_eq!(fake.1.admin.state.lock().unwrap().issued, 1);
    assert!(out.contains("S21 skip admin exists"), "{out}");
    assert!(out.contains("--reissue-bootstrap-token"), "{out}");

    // A bootstrap that fails after binding names the command that issues a token.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    fake.1.admin.state.lock().unwrap().fail_issue = true;
    let e = run(&fake, &root, &fake_sys::bootstrap_options())
        .0
        .unwrap_err();
    assert!(e.to_string().contains("--reissue-bootstrap-token"), "{e}");

    // An admin bound before the first run: no token at all.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let id = PrincipalId::parse_upper("01HAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    fake.1
        .admin
        .state
        .lock()
        .unwrap()
        .bindings
        .push(AdminBinding::Principal { id, enabled: true });
    run(&fake, &root, &fake_sys::bootstrap_options()).0.unwrap();
    assert_eq!(fake.1.admin.state.lock().unwrap().issued, 0);

    // --reissue-bootstrap-token revokes and issues exactly once more (D13).
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &fake_sys::bootstrap_options()).0.unwrap();
    fake.tick();
    let reissue = UpOptions {
        reissue_bootstrap_token: true,
        ..fake_sys::bootstrap_options()
    };
    run(&fake, &root, &reissue).0.unwrap();
    let s = fake.1.admin.state.lock().unwrap();
    assert_eq!((s.issued, s.revoked), (2, 1));
}

// contract: AUTH-009
#[test]
fn auth_009_up_never_prints_token() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (r, out) = run(&fake, &root, &fake_sys::bootstrap_options());
    r.unwrap();
    assert!(!out.contains(TOKEN), "{out}");
    let dir = fake.1.home.join(".config").join("fort");
    let file = dir.join("credentials").join("local.json");
    let meta = fs::metadata(&file).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(meta.uid(), fs::metadata(&fake.1.home).unwrap().uid());
    match CredentialStore::new(&dir).load("local").unwrap() {
        Credential::Token { token } => assert_eq!(token.as_str(), TOKEN),
        other @ Credential::Oidc { .. } => panic!("{other:?}"),
    }
}
