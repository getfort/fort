//! `fort admin local create|reset` and `fort admin ops-account create` on the scripted host
//! (M25d): root only, under the lifecycle lock, passwords and tokens only in private files.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/console_host.rs"]
mod console_host;
#[path = "common/fake_sys.rs"]
mod fake_sys;
#[path = "common/local_host.rs"]
mod local_host;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::time::Duration;

use fake_sys::{FakeSys, Root, with_ctx};
use fort_cli::ops::lifecycle::Lock;
use fort_cli::ops::up::local_cmd;
use fort_cli::ops::up::ops_account::{self, PROVISIONER, PROVISIONER_PERMISSIONS, Preset, Request};
use local_host::{dir, local_install, password};

fn create(fake: &FakeSys, root: &Root, name: &str, roles: &[&str]) -> (Result<(), String>, String) {
    let roles: Vec<String> = roles.iter().map(|r| (*r).to_owned()).collect();
    let mut out = Vec::new();
    let r = with_ctx(fake, root, |ctx| {
        local_cmd::create(ctx, name, &format!("{name}@example.com"), &roles, &mut out)
    });
    (
        r.map_err(|e| e.to_string()),
        String::from_utf8(out).unwrap(),
    )
}

// contract: OPS-019
#[test]
fn ops_019_admin_local_create_writes_a_private_file() {
    let (root, fake, _) = local_install();
    let (r, out) = create(&fake, &root, "bob", &["viewer", "operator@project:p1"]);
    r.unwrap();
    let file = dir(&fake).join("bob.json");
    assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
    let pw = password(&fake, "bob");
    assert!(fs::read_to_string(&file).unwrap().contains(&pw));
    assert!(!out.contains(&pw), "{out}");
    assert!(
        out.contains("https://app.example.test/auth/local/login"),
        "{out}"
    );
    let s = fake.1.admin.state.lock().unwrap();
    let bob = s
        .local
        .accounts
        .iter()
        .find(|a| a.username == "bob")
        .unwrap();
    assert!(bob.active);
    assert_eq!(
        bob.roles,
        [
            ("viewer".into(), "global".into()),
            ("operator".into(), "project:p1".into())
        ]
    );
}

// contract: OPS-019
#[test]
fn ops_019_admin_local_refuses_bad_input_and_non_root_before_any_call() {
    let (root, fake, _) = local_install();
    let stages = fake.1.admin.state.lock().unwrap().local.stages;
    for (name, roles) in [
        ("Bob", vec!["viewer"]),
        ("bob", vec![]),
        ("bob", vec!["viewer@nowhere"]),
        ("bob", vec!["@global"]),
    ] {
        let e = create(&fake, &root, name, &roles).0.unwrap_err();
        assert!(!e.is_empty());
    }
    let fake = fake.not_root();
    let e = create(&fake, &root, "bob", &["viewer"]).0.unwrap_err();
    assert!(e.contains("needs root"), "{e}");
    assert_eq!(fake.1.admin.state.lock().unwrap().local.stages, stages);
}

// contract: OPS-019
#[test]
fn ops_019_local_commands_hold_the_lifecycle_lock() {
    let (root, fake, _) = local_install();
    let stages = fake.1.admin.state.lock().unwrap().local.stages;
    let held = Lock::take(&root.0, true).unwrap();
    let e = create(&fake, &root, "bob", &["viewer"]).0.unwrap_err();
    assert!(e.contains("local-account command"), "{e}");
    let req = Request {
        name: "ci".into(),
        roles: vec!["viewer".into()],
        preset: None,
        ttl: "90d".into(),
        context: "local".into(),
    };
    let e = with_ctx(&fake, &root, |ctx| {
        ops_account::create(ctx, &req, &mut Vec::new())
    })
    .unwrap_err()
    .to_string();
    assert!(e.contains("local-account command"), "{e}");
    assert_eq!(fake.1.admin.state.lock().unwrap().local.stages, stages);
    drop(held);
    create(&fake, &root, "bob", &["viewer"]).0.unwrap();
}

// contract: AUTH-016
#[test]
fn auth_016_reset_of_a_disabled_account_revokes_before_it_delivers() {
    let (root, fake, _) = local_install();
    create(&fake, &root, "bob", &["viewer"]).0.unwrap();
    let id = {
        let mut s = fake.1.admin.state.lock().unwrap();
        let bob = s
            .local
            .accounts
            .iter_mut()
            .find(|a| a.username == "bob")
            .unwrap();
        bob.disabled = true;
        bob.id
    };
    let file = dir(&fake).join("bob.json");
    let before = fs::read_to_string(&file).unwrap();
    let mut out = Vec::new();
    with_ctx(&fake, &root, |ctx| {
        local_cmd::reset(ctx, &id.to_string(), &mut out)
    })
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("disabled") && text.contains(&format!("fort admin local reset {id}")),
        "{text}"
    );
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        before,
        "no new password for a disabled account"
    );
    assert_eq!(fake.1.admin.state.lock().unwrap().local.finalizes, 2);
}

fn ops(fake: &FakeSys, root: &Root, req: &Request) -> Result<String, String> {
    let mut out = Vec::new();
    with_ctx(fake, root, |ctx| ops_account::create(ctx, req, &mut out))
        .map_err(|e| e.to_string())?;
    Ok(String::from_utf8(out).unwrap())
}

fn preset_request(name: &str) -> Request {
    Request {
        name: name.into(),
        roles: vec![],
        preset: Some(Preset::Provisioner),
        ttl: "90d".into(),
        context: "ops".into(),
    }
}

fn preset_set() -> BTreeSet<String> {
    PROVISIONER_PERMISSIONS
        .iter()
        .chain(std::iter::once(&"ledger:read"))
        .map(|p| (*p).to_owned())
        .collect()
}

// contract: AUTH-008
#[test]
fn auth_008_local_install_operational_sa_credentials_private() {
    let (root, fake, _) = local_install();
    let out = ops(&fake, &root, &preset_request("ci-bot")).unwrap();
    let file = fake.1.home.join(".config/fort/credentials/ops.json");
    let meta = fs::metadata(&file).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(file.parent().unwrap()).unwrap().mode() & 0o777,
        0o700
    );
    assert!(!out.contains(fake_sys::TOKEN), "{out}");
    assert!(out.contains("90 days"), "{out}");
    let s = fake.1.admin.state.lock().unwrap();
    assert_eq!(s.last_ttl, Some(Duration::from_hours(90 * 24)));
    assert_eq!(s.local.roles.get(PROVISIONER), Some(&preset_set()));
    assert!(!s.local.roles[PROVISIONER].contains("approvals:decide"));
    let bound: Vec<_> = s
        .local
        .bound
        .iter()
        .map(|b| (b.1.as_str(), b.2.as_str()))
        .collect();
    assert_eq!(bound, [(PROVISIONER, "global")], "only the roles asked for");
}

// No listed contract: the operational account's own rules (M25d).
#[test]
fn auth_008_ops_account_refuses_existing_name_and_existing_file() {
    let (root, fake, _) = local_install();
    let id = fort_core::ids::PrincipalId::parse_upper("01HAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    fake.1.admin.state.lock().unwrap().account = Some(id);
    let e = ops(&fake, &root, &preset_request("bootstrap-admin")).unwrap_err();
    assert!(e.contains("already exists"), "{e}");
    assert_eq!(fake.1.admin.state.lock().unwrap().issued, 0);

    fake.1.admin.state.lock().unwrap().account = None;
    let creds = fake.1.home.join(".config/fort/credentials");
    fs::create_dir_all(&creds).unwrap();
    fs::write(creds.join("ops.json"), b"mine").unwrap();
    let e = ops(&fake, &root, &preset_request("ci-bot")).unwrap_err();
    assert!(e.contains("never overwritten"), "{e}");
    assert_eq!(fs::read(creds.join("ops.json")).unwrap(), b"mine");
    let s = fake.1.admin.state.lock().unwrap();
    assert_eq!((s.issued, s.local.bound.len()), (0, 0));
}

// No listed contract: the operational account's own rules (M25d). A deleted service account's
// name stays taken, so what a later step would reject is refused before anything exists.
#[test]
fn auth_008_ops_account_refuses_what_a_later_step_would_reject_before_creating_anything() {
    let (root, fake, _) = local_install();
    {
        // Project `p1` exists; `sysview` holds only a system permission, `weird` one this CLI
        // does not know.
        let mut s = fake.1.admin.state.lock().unwrap();
        s.local.projects.insert("p1".into());
        let role = |p: &str| BTreeSet::from([p.to_owned()]);
        s.local.roles.insert("sysview".into(), role("system:read"));
        s.local.roles.insert("weird".into(), role("foo:bar"));
    }
    let made = || {
        let s = fake.1.admin.state.lock().unwrap();
        (s.account.is_some(), s.issued, s.local.calls.len())
    };
    let ask = |name: &str, ttl: &str, roles: &[&str]| {
        let roles = roles.iter().map(|r| (*r).to_owned()).collect();
        let req = Request {
            ttl: ttl.into(),
            roles,
            ..preset_request(name)
        };
        ops(&fake, &root, &req)
    };
    // The install's own calls are already in the log.
    let start = made();
    // IssueToken allows 1 hour to 365 days; a role or a project that does not exist is refused
    // too, the preset's own role included, whatever project it is bound in; and so is a binding
    // that `bind` would reject: a role that grants nothing at a project scope, or one holding a
    // permission this CLI cannot parse (it fails closed).
    let bad = [
        ("30m", "", "between 1h and 365d"),
        ("366d", "", "between 1h and 365d"),
        ("90d", "ghost", "does not exist"),
        ("90d", "viewer@project:nope", "does not exist"),
        ("90d", "local-provisioner@project:nope", "does not exist"),
        (
            "90d",
            "sysview@project:p1",
            "grants nothing at a project scope",
        ),
        ("90d", "weird@project:p1", "does not know"),
    ];
    for (ttl, role, why) in bad {
        let roles: Vec<&str> = Some(role).filter(|r| !r.is_empty()).into_iter().collect();
        let e = ask("ci-bot", ttl, &roles).unwrap_err();
        assert!(e.contains(why), "{role}: {e}");
        assert_eq!(made(), start, "{ttl} {role}: something was made first");
    }
    // The name was never burned: a retry works at both ends of the range, with a real project,
    // and a system-only role is fine globally.
    ask("ci-bot", "365d", &["viewer@project:p1"]).unwrap();
    // The scripted host knows one account at a time: the first is forgotten for the second.
    fake.1.admin.state.lock().unwrap().account = None;
    let req = Request {
        ttl: "1h".into(),
        context: "ops2".into(),
        roles: vec!["sysview".into()],
        ..preset_request("ci-min")
    };
    ops(&fake, &root, &req).unwrap();
    assert_eq!(made().1, 2);
}

// No listed contract: the operational account's own rules (M25d).
#[test]
fn auth_008_ops_account_revokes_token_when_delivery_fails() {
    let (root, fake, _) = local_install();
    // A directory appears where the credential file belongs once the token exists.
    let file = fake.1.home.join(".config/fort/credentials/ops.json");
    fake.1.admin.state.lock().unwrap().break_after_issue = Some(file);
    let e = ops(&fake, &root, &preset_request("ci-bot")).unwrap_err();
    assert!(e.contains("revoked"), "{e}");
    assert!(!e.contains(fake_sys::TOKEN), "{e}");
    let s = fake.1.admin.state.lock().unwrap();
    assert_eq!((s.issued, s.revoked), (1, 1));
}

// No listed contract: the operational account's own rules (M25d).
#[test]
fn auth_008_provisioner_preset_requires_exact_role() {
    // An existing role with one permission more: refused, no account, no token.
    let (root, fake, _) = local_install();
    let mut wide = preset_set();
    wide.insert("approvals:decide".into());
    fake.1
        .admin
        .state
        .lock()
        .unwrap()
        .local
        .roles
        .insert(PROVISIONER.into(), wide.clone());
    let e = ops(&fake, &root, &preset_request("ci-bot")).unwrap_err();
    assert!(e.contains("other permissions"), "{e}");
    let s = fake.1.admin.state.lock().unwrap();
    assert_eq!((s.issued, s.account, s.local.bound.len()), (0, None, 0));
    assert_eq!(
        s.local.roles[PROVISIONER], wide,
        "the role is never overwritten"
    );
    drop(s);

    // A role widened between the check and the bind is caught: the account is deleted.
    let (root, fake, _) = local_install();
    fake.1.admin.state.lock().unwrap().local.widen_on_bind = Some("approvals:decide".into());
    let e = ops(&fake, &root, &preset_request("ci-bot")).unwrap_err();
    assert!(e.contains("other permissions"), "{e}");
    let s = fake.1.admin.state.lock().unwrap();
    assert_eq!((s.issued, s.local.deleted.len()), (0, 1));
}

// No listed contract: the operational account's own rules (M25d).
#[test]
fn auth_008_failed_revoke_after_failed_delivery_is_reported_never_claimed() {
    // The token cannot be revoked, so the account is deleted with its tokens.
    let (root, fake, _) = local_install();
    let file = fake.1.home.join(".config/fort/credentials/ops.json");
    {
        let mut s = fake.1.admin.state.lock().unwrap();
        s.break_after_issue = Some(file);
        s.fail_revoke = true;
    }
    let e = ops(&fake, &root, &preset_request("ci-bot")).unwrap_err();
    assert!(e.contains("could not be revoked"), "{e}");
    assert!(e.contains("was deleted with its tokens"), "{e}");
    assert!(!e.contains("was revoked"), "{e}");
    assert_eq!(fake.1.admin.state.lock().unwrap().local.deleted.len(), 1);

    // Neither works: the error says the token is still valid, and which command ends it.
    let (root, fake, _) = local_install();
    let file = fake.1.home.join(".config/fort/credentials/ops.json");
    {
        let mut s = fake.1.admin.state.lock().unwrap();
        s.break_after_issue = Some(file);
        s.fail_revoke = true;
        s.local.fail_delete = true;
    }
    let e = ops(&fake, &root, &preset_request("ci-bot")).unwrap_err();
    assert!(e.contains("stays valid until it expires"), "{e}");
    assert!(
        e.contains("sudo fort --socket identity sa delete 01H"),
        "{e}"
    );
    assert!(!e.contains("was revoked"), "{e}");
}
