//! `fort up` puts the previous `fortd.toml` back when fortd refuses the new one (SPA-488,
//! design/11 §3.14): the refused file is kept as `fortd.toml.rejected`, fortd is restarted once
//! on the previous file, and the run still fails, saying the new settings were not applied.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;

use fake_sys::{FakeSys, Root, run};
use fort_cli::ops::render_files::OidcInputs;
use fort_cli::ops::sys::bin;
use fort_cli::ops::up::{UpError, UpOptions};

const TOML: &str = "/etc/fort/fortd.toml";
const REJECTED: &str = "/etc/fort/fortd.toml.rejected";
const PENDING: &str = "/var/lib/fort/up.pending";
const JOURNAL: &str = "fortd.service: last lines";
/// The fake clock at the first run; each `tick` moves the next run's backup directory on 1 s.
const TS: i64 = 1_792_659_605_250;

/// What `--ledger-retention-days <days>` renders into `fortd.toml`.
fn line(days: u32) -> Vec<u8> {
    format!("max_age_days = {days}\n").into_bytes()
}

fn retention(days: u32) -> UpOptions {
    UpOptions {
        ledger_retention_days: Some(days),
        ..fake_sys::bootstrap_options()
    }
}

/// Fort installed and the clock moved on (the next run backs up under `TS + 1000`); fortd
/// refuses any `fortd.toml` holding `refused`.
fn installed(refused: Vec<u8>) -> (Root, FakeSys) {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &fake_sys::bootstrap_options()).0.unwrap();
    fake.tick();
    let path = root.0.path(TOML);
    fake.host(|h| h.dead_on = Some((path, refused)));
    (root, fake)
}

/// The backup copy of `abs` the run at `run` made.
fn backup_of(root: &Root, run: i64, abs: &str) -> PathBuf {
    root.0.path(&format!("/var/backups/fort/{run}{abs}"))
}

/// The `start` and `restart` jobs queued for fortd since command `from`.
fn fortd_starts(fake: &FakeSys, from: usize) -> usize {
    fake.cmds()
        .iter()
        .skip(from)
        .filter(|c| {
            c.program == bin::SYSTEMCTL
                && ["start", "restart"].contains(&c.first_arg())
                && c.args.iter().any(|a| a == "fortd.service")
        })
        .count()
}

/// Runs `o`, which must fail; returns the error, the output and the output with the error.
fn failing(fake: &FakeSys, root: &Root, o: &UpOptions) -> (UpError, String, String) {
    let (r, out) = run(fake, root, o);
    let e = r.unwrap_err();
    let all = format!("{out}\n{e}");
    (e, out, all)
}

fn pending(root: &Root) -> String {
    fs::read_to_string(root.0.path(PENDING)).unwrap_or_default()
}

fn owner_mode(path: &std::path::Path) -> (u32, u32, u32) {
    let m = fs::metadata(path).unwrap();
    (m.uid(), m.gid(), m.mode() & 0o7777)
}

// contract: OPS-001
#[test]
fn s18_failure_restores_previous_toml_and_restarts_once() {
    let (root, fake) = installed(line(45));
    let path = root.0.path(TOML);
    let (old, meta) = (fs::read(&path).unwrap(), owner_mode(&path));
    let n = fake.cmds().len();
    let (e, _, all) = failing(&fake, &root, &retention(45));
    assert_ne!(e.exit_code(), 0, "{e}");
    assert_eq!(fs::read(&path).unwrap(), old, "the previous file is back");
    assert_eq!(owner_mode(&path), meta);
    assert_eq!(fs::read(backup_of(&root, TS + 1000, TOML)).unwrap(), old);
    assert_eq!(fortd_starts(&fake, n), 2, "S18's restart and one more");
    assert!(all.contains("new settings were NOT applied"), "{all}");
    assert!(
        all.contains("fortd.toml was restored and fortd restarted on it"),
        "{all}"
    );
    assert!(all.contains(JOURNAL), "fortd's reason: {all}");
    assert!(all.contains("stay as they are"), "{all}");
    assert!(all.contains("fort upgrade"), "{all}");
    assert!(!all.contains("Fort is running."), "{all}");
}

// contract: OPS-018
#[test]
fn restore_also_fails_reports_both_and_stops() {
    let (root, fake) = installed(line(45));
    let old = fs::read(root.0.path(TOML)).unwrap();
    fake.host(|h| h.dead = true);
    let n = fake.cmds().len();
    let (e, out, all) = failing(&fake, &root, &retention(45));
    assert_ne!(e.exit_code(), 0);
    assert_eq!(fs::read(root.0.path(TOML)).unwrap(), old);
    assert_eq!(out.matches(JOURNAL).count(), 2, "both journals: {out}");
    assert!(pending(&root).contains("restart_fortd"), "still owed");
    assert!(all.contains("fails on it too"), "{all}");
    assert!(all.contains("fortd did not become ready"), "{all}");
    assert!(all.contains(REJECTED), "{all}");
    assert_eq!(fortd_starts(&fake, n), 2, "no third start");
}

// contract: OPS-018
#[test]
fn first_install_restores_nothing() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    fake.host(|h| h.dead_on = Some((root.0.path(TOML), line(45))));
    let (e, _, all) = failing(&fake, &root, &retention(45));
    assert_ne!(e.exit_code(), 0);
    let toml = fs::read(root.0.path(TOML)).unwrap();
    assert!(toml.windows(line(45).len()).any(|w| w == line(45)));
    assert!(!root.0.path(REJECTED).exists());
    assert_eq!(fortd_starts(&fake, 0), 1, "no second start");
    assert!(all.contains("Nothing was restored"), "{all}");
    assert!(pending(&root).contains("restart_fortd"));
}

// contract: OPS-001
#[test]
fn rejected_file_is_kept_next_to_the_live_one() {
    let (root, fake) = installed(line(45));
    let (_, _, all) = failing(&fake, &root, &retention(45));
    let kept = root.0.path(REJECTED);
    let first = fs::read(&kept).unwrap();
    assert!(first.windows(line(45).len()).any(|w| w == line(45)));
    let live = owner_mode(&root.0.path(TOML));
    assert_eq!(owner_mode(&kept), (live.0, live.1, 0o600));
    assert!(all.contains(REJECTED), "{all}");

    // A second refused run keeps its own file; the first run's is in the second's backup.
    fake.tick();
    fake.host(|h| h.dead_on = Some((root.0.path(TOML), line(46))));
    failing(&fake, &root, &retention(46));
    assert_eq!(
        fs::read(backup_of(&root, TS + 2000, REJECTED)).unwrap(),
        first
    );
    let second = fs::read(&kept).unwrap();
    assert!(second.windows(line(46).len()).any(|w| w == line(46)));
}

// contract: OPS-001
#[test]
fn restored_start_clears_owed_restart() {
    let (root, fake) = installed(line(45));
    failing(&fake, &root, &retention(45));
    assert!(
        !pending(&root).contains("restart_fortd"),
        "{}",
        pending(&root)
    );
}

// contract: OPS-001
#[test]
fn unchanged_toml_not_touched() {
    let (root, fake) = installed(line(45));
    fake.host(|h| h.dead = true);
    // A restart owed by an earlier run, not by a change to `fortd.toml`.
    let p = root.0.path(PENDING);
    fs::write(&p, "restart_fortd\n").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    let path = root.0.path(TOML);
    let (old, mtime) = (
        fs::read(&path).unwrap(),
        fs::metadata(&path).unwrap().mtime_nsec(),
    );
    let n = fake.cmds().len();
    let (_, _, all) = failing(&fake, &root, &fake_sys::bootstrap_options());
    assert_eq!(fs::read(&path).unwrap(), old);
    assert_eq!(
        fs::metadata(&path).unwrap().mtime_nsec(),
        mtime,
        "not rewritten"
    );
    assert!(!root.0.path(REJECTED).exists());
    assert_eq!(fortd_starts(&fake, n), 1);
    assert!(all.contains("Nothing was restored"), "{all}");
}

// contract: OPS-001
#[test]
fn restore_read_failure_stops() {
    let (root, fake) = installed(line(45));
    // The backup copy turns unreadable as fortd's journal is read, before recovery reads it.
    let copy = backup_of(&root, TS + 1000, TOML);
    fake.host(|h| h.break_on_journal = Some(copy));
    let n = fake.cmds().len();
    let (e, out, _) = failing(&fake, &root, &retention(45));
    let e = e.to_string();
    assert!(out.contains(JOURNAL), "fortd's reason first: {out}");
    assert!(e.contains(TOML), "{e}");
    assert!(e.contains("fortd was not restarted"), "{e}");
    assert_eq!(fortd_starts(&fake, n), 1, "no recovery restart");
    let toml = fs::read(root.0.path(TOML)).unwrap();
    assert!(toml.windows(line(45).len()).any(|w| w == line(45)));
    assert!(!root.0.path(REJECTED).exists());
}

// contract: SEC-002
#[test]
fn restore_prints_no_file_content() {
    let oidc = |client_id: &str| UpOptions {
        oidc: Some(OidcInputs {
            issuer: "https://idp.example.test".into(),
            client_id: client_id.into(),
            audience: None,
            groups_claim: None,
        }),
        ..UpOptions::default()
    };
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &oidc("old-marker-7f3a")).0.unwrap();
    fake.tick();
    let toml = root.0.path(TOML);
    fake.host(|h| h.dead_on = Some((toml, b"new-marker-9c2b".to_vec())));
    let (_, _, all) = failing(&fake, &root, &oidc("new-marker-9c2b"));
    assert!(all.contains("NOT applied"), "the restore ran: {all}");
    assert!(!all.contains("old-marker-7f3a"), "{all}");
    assert!(!all.contains("new-marker-9c2b"), "{all}");
}

#[test]
fn rerun_after_restore_is_clean() {
    let (root, fake) = installed(line(45));
    failing(&fake, &root, &retention(45));
    fake.tick();
    let (r, out) = run(&fake, &root, &retention(60));
    r.unwrap();
    assert!(out.contains("Fort is running."), "{out}");
    assert!(!root.0.path(PENDING).exists());
}

// contract: OPS-001
#[test]
fn keep_rejected_failure_stops_without_restart() {
    let (root, fake) = installed(line(45));
    let old = fs::read(root.0.path(TOML)).unwrap();
    // A non-empty directory where the refused file would be kept.
    let kept = root.0.path(REJECTED);
    fs::create_dir(&kept).unwrap();
    fs::write(kept.join("x"), b"x").unwrap();
    let n = fake.cmds().len();
    let (e, out, _) = failing(&fake, &root, &retention(45));
    let e = e.to_string();
    assert!(out.contains(JOURNAL), "fortd's reason first: {out}");
    assert!(e.contains(REJECTED), "{e}");
    assert_eq!(fortd_starts(&fake, n), 1, "no recovery restart");
    let toml = fs::read(root.0.path(TOML)).unwrap();
    assert!(
        toml.windows(line(45).len()).any(|w| w == line(45)),
        "nothing put back"
    );
    assert_eq!(fs::read(backup_of(&root, TS + 1000, TOML)).unwrap(), old);
    assert!(pending(&root).contains("restart_fortd"));
}
