//! `fort up --local-auth --local-delivery handoff` and the deferred base install (M25e) on the
//! scripted host: S21 stages the first administrator and writes a root-only handoff file without
//! finalizing; an interrupted run resumes without restaging; and `--local-auth --no-console`
//! installs the base with no account, no password and no token.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/console_host.rs"]
mod console_host;
#[path = "common/fake_sys.rs"]
mod fake_sys;
#[path = "common/local_host.rs"]
mod local_host;

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use console_host::record;
use fake_sys::{FakeSys, Root, run};
use fort_cli::ops::doctor::Level;
use fort_cli::ops::up::{ConsoleFlags, LocalFlags, UpOptions};
use local_host::{dir, fresh, local_opts, password};

const HANDOFF: &str = "/var/lib/fort-onboarding/handoff";

fn handoff_opts() -> UpOptions {
    let mut o = local_opts();
    o.local.handoff = true;
    o.local.handoff_dir = Some(HANDOFF.into());
    o
}

fn file(root: &Root) -> std::path::PathBuf {
    root.0.path(&format!("{HANDOFF}/admin.json"))
}

fn json(root: &Root) -> serde_json::Value {
    serde_json::from_slice(&fs::read(file(root)).unwrap()).unwrap()
}

/// The directory is root's (the scripted host's root is this test's user) and 0700; the file
/// 0600, written whole, with the staged account's id and epoch.
fn assert_root_only_file(root: &Root, fake: &FakeSys, pw: &str) {
    let me = fs::metadata(&fake.1.home).unwrap().uid();
    let dir_meta = fs::metadata(root.0.path(HANDOFF)).unwrap();
    assert_eq!((dir_meta.uid(), dir_meta.mode() & 0o7777), (me, 0o700));
    let file_meta = fs::metadata(file(root)).unwrap();
    assert_eq!((file_meta.uid(), file_meta.mode() & 0o7777), (me, 0o600));
    let mut j = json(root);
    let expires = j.as_object_mut().unwrap().remove("expires_at").unwrap();
    assert!(expires.as_str().unwrap().ends_with('Z'));
    let s = fake.1.admin.state.lock().unwrap();
    let account = s.local.accounts.first().unwrap();
    let want = serde_json::json!({
        "username": "admin",
        "temporary_password": pw,
        "console_url": "https://app.example.test/auth/local/login",
        "principal_id": account.id.to_string(),
        "epoch": account.epoch,
    });
    assert_eq!(j, want);
}

// contract: SEC-001
#[test]
fn local_handoff_writes_root_only_file_and_does_not_finalize() {
    let (root, fake) = fresh();
    let (result, out) = run(&fake, &root, &handoff_opts());
    result.unwrap();
    let pw = password(&fake, "admin");
    assert_root_only_file(&root, &fake, &pw);
    // Staged only: never finalized, so the account cannot sign in yet.
    let s = fake.1.admin.state.lock().unwrap();
    assert_eq!(s.local.calls, ["stage:bootstrap"]);
    assert!(!s.local.accounts[0].active);
    assert_eq!((s.issued, s.account), (0, None), "no token");
    drop(s);
    // Only the path, the principal id and the epoch are printed; no file for the invoking user.
    assert!(out.contains(&format!("{HANDOFF}/admin.json")), "{out}");
    assert!(out.contains("--epoch 1"), "{out}");
    assert!(!out.contains(&pw), "{out}");
    assert!(!dir(&fake).exists());
    // The install finished: S24 wrote the record (local mode on) and cleared up.pending.
    assert!(record(&root).inputs.unwrap().local_auth.is_some());
    assert!(!root.0.path("/var/lib/fort/up.pending").exists());
    for path in ["/var/lib/fort/install.json", "/etc/fort/fortd.toml"] {
        assert!(!root.read(path).contains(&pw), "{path}");
    }
}

// contract: SEC-001
#[test]
fn local_handoff_requires_root_and_a_safe_directory() {
    // A directory another mode already holds is refused before anything is staged.
    let (root, fake) = fresh();
    fs::create_dir_all(root.0.path(HANDOFF)).unwrap();
    fs::set_permissions(root.0.path(HANDOFF), fs::Permissions::from_mode(0o755)).unwrap();
    let e = run(&fake, &root, &handoff_opts()).0.unwrap_err();
    assert!(e.to_string().contains("mode 0700"), "{e}");
    assert_eq!(fake.1.admin.state.lock().unwrap().local.stages, 0);

    // A symlink anywhere in the path is refused, before anything is staged.
    let (root, fake) = fresh();
    let elsewhere = root.0.path("/srv/elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, root.0.path("/var/lib/fort-onboarding")).unwrap();
    let e = run(&fake, &root, &handoff_opts()).0.unwrap_err();
    assert!(e.to_string().contains("symlink"), "{e}");
    assert_eq!(fake.1.admin.state.lock().unwrap().local.stages, 0);
    assert!(!elsewhere.join("handoff").exists());

    // Not root: refused, nothing staged.
    let (root, fake) = fresh();
    let fake = fake.not_root();
    assert!(run(&fake, &root, &handoff_opts()).0.is_err());
    assert_eq!(fake.1.admin.state.lock().unwrap().local.stages, 0);

    // A relative directory is a usage error.
    let (root, fake) = fresh();
    let mut rel = handoff_opts();
    rel.local.handoff_dir = Some("handoff".into());
    assert_eq!(run(&fake, &root, &rel).0.unwrap_err().exit_code(), 2);
}

// contract: AUTH-015
#[test]
fn local_handoff_failure_leaves_pending_and_names_reset() {
    let (root, fake) = fresh();
    // The file's place is taken by a directory: the rename after staging fails.
    fs::create_dir_all(file(&root)).unwrap();
    fs::set_permissions(root.0.path(HANDOFF), fs::Permissions::from_mode(0o700)).unwrap();
    let e = run(&fake, &root, &handoff_opts()).0.unwrap_err();
    let text = e.to_string();
    let s = fake.1.admin.state.lock().unwrap();
    let id = s.local.accounts[0].id;
    assert!(
        text.contains(&format!("sudo fort admin local reset {id}")),
        "{text}"
    );
    assert!(!text.contains(&s.local.accounts[0].password), "{text}");
    assert!(!s.local.accounts[0].active, "still pending");
    assert_eq!(s.local.finalizes, 0);
}

// contract: OPS-019
#[test]
fn local_handoff_resume_finishes_install_without_restage() {
    let (root, fake) = fresh();
    // S23 stops the first run after S21 wrote the file: S24 never ran.
    fake.1.doctor.set("D01", Level::Fail, "injected", "fix it");
    assert!(run(&fake, &root, &handoff_opts()).0.is_err());
    assert!(root.0.path("/var/lib/fort/up.pending").exists());
    let before = fs::read(file(&root)).unwrap();
    fake.1.doctor.clear();
    fake.tick();

    // The same command again finishes S22 to S24, with no second credential and no reset.
    let (r, out) = run(&fake, &root, &handoff_opts());
    r.unwrap();
    assert_eq!(fs::read(file(&root)).unwrap(), before, "byte-identical");
    assert!(out.contains("kept (epoch 1)"), "{out}");
    let s = fake.1.admin.state.lock().unwrap();
    assert_eq!(s.local.accounts.len(), 1);
    assert_eq!(s.local.calls, ["stage:bootstrap", "stage:bootstrap"]);
    assert!(!s.local.accounts[0].active);
    drop(s);
    assert!(!root.0.path("/var/lib/fort/up.pending").exists());
    assert!(record(&root).inputs.unwrap().local_auth.is_some());
}

// contract: OPS-019
#[test]
fn local_handoff_resume_refuses_an_expired_or_foreign_file() {
    let (root, fake) = fresh();
    fake.1.doctor.set("D01", Level::Fail, "injected", "fix it");
    assert!(run(&fake, &root, &handoff_opts()).0.is_err());
    fake.1.doctor.clear();
    let id = fake.1.admin.state.lock().unwrap().local.accounts[0].id;

    // Another principal's file: M25d's refusal, naming the reset; nothing rewritten.
    let mut j = json(&root);
    j["principal_id"] = "01H00000000000000000000099".into();
    fs::write(file(&root), serde_json::to_vec(&j).unwrap()).unwrap();
    let e = run(&fake, &root, &handoff_opts()).0.unwrap_err();
    assert!(
        e.to_string()
            .contains(&format!("fort admin local reset {id}")),
        "{e}"
    );

    // Past its expiry: refused the same way.
    j["principal_id"] = id.to_string().into();
    fs::write(file(&root), serde_json::to_vec(&j).unwrap()).unwrap();
    // The fake's temporary passwords expire about two days after its clock starts.
    fake.advance(3 * 24 * 3_600 * 1_000);
    let e = run(&fake, &root, &handoff_opts()).0.unwrap_err();
    assert!(e.to_string().contains("expired"), "{e}");
    let s = fake.1.admin.state.lock().unwrap();
    assert!(
        !s.local.calls.iter().any(|c| c == "stage:reissue"),
        "never a reset"
    );
    assert_eq!(s.local.finalizes, 0);
}

fn deferred_opts() -> UpOptions {
    UpOptions {
        console: ConsoleFlags {
            enable: Some(false),
            ..ConsoleFlags::default()
        },
        local: LocalFlags {
            enable: Some(true),
            ..LocalFlags::default()
        },
        ..UpOptions::default()
    }
}

// contract: OPS-019
#[test]
fn local_no_console_defers_the_administrator_step() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (r, out) = run(&fake, &root, &deferred_opts());
    r.unwrap();
    assert!(out.contains("local administrator deferred"), "{out}");
    // No account, no password, no token, no file of any kind.
    let s = fake.1.admin.state.lock().unwrap();
    assert_eq!((s.local.stages, s.local.finalizes), (0, 0));
    assert_eq!((s.issued, s.account), (0, None));
    drop(s);
    assert!(!dir(&fake).exists());
    assert!(!root.0.path(HANDOFF).exists());
    assert!(
        !fake
            .1
            .home
            .join(".config/fort/credentials/local.json")
            .exists()
    );
    // Local sign-in is not rendered on and local mode is not recorded.
    let toml = root.read("/etc/fort/fortd.toml");
    assert!(!toml.contains("[auth.local]\nenabled = true"), "{toml}");
    assert!(record(&root).inputs.and_then(|i| i.local_auth).is_none());
    // Only this run told S23 the administrator step is deferred.
    assert!(
        fake.1
            .doctor
            .flags
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .deferred_admin
    );
}

// contract: OPS-019
#[test]
fn local_deferred_install_passes_real_validation_and_doctor() {
    // A plain `fort up --no-console` never sets the deferral flag.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let plain = UpOptions {
        local: LocalFlags::default(),
        ..deferred_opts()
    };
    run(&fake, &root, &plain).0.unwrap();
    assert!(
        !fake
            .1
            .doctor
            .flags
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .deferred_admin
    );

    // Deferred, then the console run with handoff: the second renders local sign-in on and runs
    // S21 once.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &deferred_opts()).0.unwrap();
    fake.tick();
    console_host::files(&root);
    let (r, _) = run(&fake, &root, &handoff_opts());
    r.unwrap();
    let toml = root.read("/etc/fort/fortd.toml");
    assert!(toml.contains("[auth.local]\nenabled = true"), "{toml}");
    assert!(
        !fake
            .1
            .doctor
            .flags
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .deferred_admin
    );
    let s = fake.1.admin.state.lock().unwrap();
    assert_eq!(s.local.calls, ["stage:bootstrap"]);
    assert!(file(&root).exists());
}
