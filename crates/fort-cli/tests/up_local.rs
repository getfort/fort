//! `fort up --local-auth` on the scripted host (M25d): S21 stages the first administrator and
//! delivers its one-time password to a private file as the invoking user, never to a terminal;
//! a failure after staging leaves a pending account and names the command that recovers it;
//! and the token path stays closed while local accounts are on.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/console_host.rs"]
mod console_host;
#[path = "common/fake_sys.rs"]
mod fake_sys;
#[path = "common/local_host.rs"]
mod local_host;

use std::fs;
use std::os::unix::fs::MetadataExt as _;

use console_host::{installed, record};
use fake_sys::{FakeSys, Root, run, with_ctx};
use fort_cli::ops::up::local_cmd;
use fort_cli::ops::up::{ConsoleFlags, LocalFlags, UpOptions, admin_bootstrap};
use local_host::{dir, fresh, local_install, local_opts, password};

// contract: OPS-019
#[test]
fn ops_019_up_local_delivers_a_private_password_file() {
    let (_root, fake, out) = local_install();
    let file = dir(&fake).join("admin.json");
    let pw = password(&fake, "admin");
    let meta = fs::metadata(&file).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(dir(&fake)).unwrap().mode() & 0o777, 0o700);
    assert_eq!(meta.uid(), fs::metadata(&fake.1.home).unwrap().uid());
    let json: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(json["username"], "admin");
    assert_eq!(json["temporary_password"], pw.as_str());
    assert_eq!(
        json["console_url"],
        "https://app.example.test/auth/local/login"
    );
    assert!(json["expires_at"].as_str().unwrap().ends_with('Z'));
    assert!(out.contains("S21"), "{out}");
    assert!(out.contains(&file.display().to_string()), "{out}");
    assert!(
        out.contains("https://app.example.test/auth/local/login"),
        "{out}"
    );

    // No token and no `bootstrap-admin` account: S21 replaced the token bootstrap.
    let s = fake.1.admin.state.lock().unwrap();
    assert_eq!((s.issued, s.account), (0, None));
    assert_eq!(s.local.calls, ["stage:bootstrap", "finalize"]);
    assert!(s.local.accounts[0].active);
    assert!(
        !fake
            .1
            .home
            .join(".config/fort/credentials/local.json")
            .exists()
    );
}

// contract: SEC-002
#[test]
fn sec_002_local_password_never_in_output_or_record() {
    let (root, fake, out) = local_install();
    let pw = password(&fake, "admin");
    assert!(!out.contains(&pw), "{out}");
    // A second run (the account exists) prints and records no password either.
    let (r, again) = run(&fake, &root, &local_opts());
    r.unwrap();
    assert!(!again.contains(&pw), "{again}");
    for path in ["/var/lib/fort/install.json", "/etc/fort/fortd.toml"] {
        assert!(!root.read(path).contains(&pw), "{path}");
    }
    let rec = record(&root).inputs.unwrap();
    assert_eq!(rec.local_auth.unwrap().admin_username, "admin");
}

// contract: OPS-019
#[test]
fn ops_019_up_local_with_existing_admin_prints_create_hint() {
    let (root, fake) = fresh();
    fake.1.admin.state.lock().unwrap().local.foreign_admin = true;
    let (r, out) = run(&fake, &root, &local_opts());
    r.unwrap();
    assert!(out.contains("admin exists"), "{out}");
    assert!(out.contains("fort admin local create"), "{out}");
    assert!(!dir(&fake).exists(), "no file when an administrator exists");
    assert_eq!(fake.1.admin.state.lock().unwrap().local.finalizes, 0);
}

// contract: AUTH-015
#[test]
fn auth_015_failed_finalize_leaves_pending_and_reset_recovers() {
    let (root, fake) = fresh();
    fake.1.admin.state.lock().unwrap().local.fail_finalize = true;
    let e = run(&fake, &root, &local_opts()).0.unwrap_err();
    let text = e.to_string();
    let id = fake.1.admin.state.lock().unwrap().local.accounts[0].id;
    assert!(
        text.contains(&format!("sudo fort admin local reset {id}")),
        "{text}"
    );
    assert!(!text.contains(&password(&fake, "admin")), "{text}");
    assert!(!fake.1.admin.state.lock().unwrap().local.accounts[0].active);

    // The same `fort up` again: the server reports the earlier install, and the error names it.
    fake.1.admin.state.lock().unwrap().local.fail_finalize = false;
    fake.tick();
    let e = run(&fake, &root, &local_opts()).0.unwrap_err().to_string();
    assert!(
        e.contains(&format!("sudo fort admin local reset {id}")),
        "{e}"
    );

    // `reset` runs while `up.pending` is set, delivers a new password, and the file holds it.
    let old = password(&fake, "admin");
    let mut out = Vec::new();
    with_ctx(&fake, &root, |ctx| {
        local_cmd::reset(ctx, &id.to_string(), &mut out)
    })
    .unwrap();
    let new = password(&fake, "admin");
    assert_ne!(old, new);
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains(&new) && !text.contains(&old), "{text}");
    let file = fs::read_to_string(dir(&fake).join("admin.json")).unwrap();
    assert!(file.contains(&new) && !file.contains(&old), "{file}");
    assert!(fake.1.admin.state.lock().unwrap().local.accounts[0].active);

    // The next `fort up` changes nothing about the account and reaches S24.
    fake.tick();
    let (r, _) = run(&fake, &root, &local_opts());
    r.unwrap();
    assert_eq!(fake.1.admin.state.lock().unwrap().local.accounts.len(), 1);
}

// contract: AUTH-015
#[test]
fn auth_015_unwritable_delivery_dir_leaves_pending_account() {
    let (root, fake) = fresh();
    // A symlink where the private directory belongs: the writer refuses it.
    let elsewhere = fake.1.home.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::create_dir_all(fake.1.home.join(".config/fort")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir(&fake)).unwrap();
    let e = run(&fake, &root, &local_opts()).0.unwrap_err().to_string();
    assert!(e.contains("sudo fort admin local reset"), "{e}");
    assert!(!password_in(&elsewhere), "nothing went through the symlink");
    let s = fake.1.admin.state.lock().unwrap();
    assert!(!s.local.accounts[0].active);
    assert_eq!(s.local.finalizes, 0, "never finalised without the file");
}

fn password_in(dir: &std::path::Path) -> bool {
    fs::read_dir(dir).unwrap().next().is_some()
}

// contract: OPS-019
#[test]
fn ops_019_local_mode_closes_the_token_paths() {
    let (root, fake, _) = local_install();
    // `fort admin bootstrap` refuses and points to the local commands.
    let e = with_ctx(&fake, &root, |ctx| {
        let mut out = Vec::new();
        admin_bootstrap(ctx, &mut out)
    })
    .unwrap_err();
    assert_eq!(e.exit_code(), 2, "{e}");
    assert!(e.to_string().contains("fort admin local"), "{e}");
    // `--reissue-bootstrap-token` refuses before anything changes.
    let reissue = UpOptions {
        reissue_bootstrap_token: true,
        ..UpOptions::default()
    };
    let e = run(&fake, &root, &reissue).0.unwrap_err();
    assert_eq!(e.exit_code(), 2, "{e}");
    assert_eq!(fake.1.admin.state.lock().unwrap().issued, 0);
}

// contract: OPS-001
#[test]
fn ops_001_local_up_twice() {
    let (root, fake, _) = local_install();
    let before = root.tree();
    let (r, _) = run(&fake, &root, &UpOptions::default());
    r.unwrap();
    assert_eq!(
        root.tree(),
        before,
        "a plain re-run keeps local accounts and changes no file"
    );
    let s = fake.1.admin.state.lock().unwrap();
    assert_eq!(s.local.accounts.len(), 1);
    assert!(
        root.read("/etc/fort/fortd.toml")
            .contains("[auth.local]\nenabled = true")
    );
}

// contract: OPS-001
#[test]
fn ops_001_up_without_local_flag_is_unchanged() {
    let (root, fake) = installed();
    let off = UpOptions {
        console: ConsoleFlags {
            enable: Some(false),
            ..ConsoleFlags::default()
        },
        ..UpOptions::default()
    };
    run(&fake, &root, &off).0.unwrap();
    assert_eq!(fake.1.admin.state.lock().unwrap().local.stages, 0);
    assert!(record(&root).inputs.unwrap().local_auth.is_none());
}

// contract: OPS-019
#[test]
fn ops_019_fresh_no_sso_install_ends_with_a_protected_first_admin_in_one_run() {
    // A new host, no OIDC flag, no console flag: one `fort up --local-auth`.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let opts = UpOptions {
        local: LocalFlags {
            enable: Some(true),
            admin_username: None,
            ..LocalFlags::default()
        },
        ..UpOptions::default()
    };
    let (r, out) = run(&fake, &root, &opts);
    r.unwrap();
    let pw = password(&fake, "admin");
    assert!(!out.contains(&pw), "{out}");
    let file = dir(&fake).join("admin.json");
    let json: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(json["temporary_password"], pw.as_str());
    let toml = root.read("/etc/fort/fortd.toml");
    assert!(toml.contains("[auth.local]\nenabled = true"), "{toml}");
    assert!(
        toml.contains("issuers = []"),
        "no identity provider is configured: {toml}"
    );
    let s = fake.1.admin.state.lock().unwrap();
    assert_eq!((s.issued, s.account), (0, None), "no token administrator");
    assert!(s.local.accounts[0].active);
    assert_eq!(s.local.calls, ["stage:bootstrap", "finalize"]);
}

// contract: OPS-019
#[test]
fn ops_019_tls_flags_on_a_fresh_host_hint_keeps_local_auth_and_the_flow_works() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let tls = local_opts();
    // The files cannot be checked before the `fort` account exists; the hint keeps --local-auth.
    let e = run(&fake, &root, &tls).0.unwrap_err();
    assert_eq!(e.exit_code(), 3, "{e}");
    let text = e.to_string();
    assert!(text.contains("sudo fort up --local-auth"), "{text}");
    assert!(!text.contains("without the console flags"), "{text}");
    // Following it: the first run without the files creates the first administrator ...
    let first = UpOptions {
        local: local_opts().local,
        ..UpOptions::default()
    };
    run(&fake, &root, &first).0.unwrap();
    fake.tick();
    assert_eq!(fake.1.admin.state.lock().unwrap().local.accounts.len(), 1);
    // ... the files go in, and the second run with the flags makes no second account or token.
    console_host::files(&root);
    let (r, out) = run(&fake, &root, &local_opts());
    r.unwrap();
    let s = fake.1.admin.state.lock().unwrap();
    assert_eq!((s.local.accounts.len(), s.issued, s.account), (1, 0, None));
    assert!(out.contains("admin exists"), "{out}");
    assert!(root.read("/etc/fort/fortd.toml").contains("tls_cert"));
}

// contract: AUTH-009, OPS-013
#[test]
fn auth_009_oidc_service_bootstrap_unchanged() {
    // An install that does not turn local accounts on still issues the 24-hour bootstrap token
    // to the invoking user's private credential file, once, and never prints it.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (r, out) = run(&fake, &root, &fake_sys::bootstrap_options());
    r.unwrap();
    assert!(!out.contains(fake_sys::TOKEN), "{out}");
    let s = fake.1.admin.state.lock().unwrap();
    assert_eq!(s.issued, 1);
    assert!(s.account.is_some());
    assert_eq!(s.local.stages, 0, "no local-account call in OIDC mode");
    let file = fake.1.home.join(".config/fort/credentials/local.json");
    assert_eq!(fs::metadata(file).unwrap().mode() & 0o777, 0o600);
    assert!(!dir(&fake).exists());
}
