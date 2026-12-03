//! `fort up` S23 (SPA-392): the doctor checks run against the record S24 is about to save. A
//! failing row stops `up` before S24, leaving S04's record and an unfinished marker; a warning
//! only prints. The doctor's record handling itself is tested in `doctor_record.rs`.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

use std::fs;

use fake_sys::{FakeSys, Root, run};
use fort_cli::ops::doctor::Level;
use fort_cli::ops::lifecycle::Lock;
use fort_cli::ops::render_files::OidcInputs;
use fort_cli::ops::up::{Step, UpOptions};
use fort_config::install_record::{INSTALL_RECORD, InstallRecord};

const FORTD_TOML: &str = "/etc/fort/fortd.toml";
const PENDING: &str = "/var/lib/fort/up.pending";

fn opts() -> UpOptions {
    fake_sys::bootstrap_options()
}

/// A rerun that changes the OIDC settings: `fortd.toml` is rewritten, so its hash changes.
fn changed() -> UpOptions {
    UpOptions {
        oidc: Some(OidcInputs {
            issuer: "https://idp.example.test".into(),
            client_id: "fort".into(),
            audience: None,
            groups_claim: None,
        }),
        ..opts()
    }
}

fn installed() -> (Root, FakeSys) {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    fake.tick();
    (root, fake)
}

fn record(root: &Root) -> InstallRecord {
    InstallRecord::parse(&root.read(INSTALL_RECORD)).unwrap()
}

fn marker(root: &Root) -> bool {
    fs::read_to_string(root.0.path(PENDING)).is_ok_and(|t| t.lines().any(|l| l == "record"))
}

// contract: OPS-007
#[test]
fn up_s23_runs_doctor_against_the_record_up_will_save() {
    let (root, fake) = installed();
    let before = record(&root);
    let calls = fake.1.doctor.calls();
    let (r, _) = run(&fake, &root, &changed());
    r.unwrap();
    assert_eq!(fake.1.doctor.calls(), calls + 1);
    let seen = fake.1.doctor.seen.lock().unwrap().last().unwrap().clone();
    // The record handed to the checks is the record S24 wrote, whose `fortd.toml` hash is new:
    // a check that read the stale file on disk would have failed D07.
    assert!(seen.same_except_time(&record(&root)));
    assert_ne!(seen.rendered[FORTD_TOML], before.rendered[FORTD_TOML]);
    assert_eq!(fake.1.doctor.d07.lock().unwrap().last(), Some(&Level::Ok));
}

// contract: OPS-011
#[test]
fn up_s23_a_failing_check_stops_before_s24() {
    let (root, fake) = installed();
    let before = record(&root);
    fake.1
        .doctor
        .set("D09", Level::Fail, "a key is wide open", "run: fort up");
    let e = run(&fake, &root, &changed()).0.unwrap_err();
    assert_eq!(e.exit_code(), 1, "{e}");
    let after = record(&root);
    // S24 never ran: the rendered hashes are the pre-run ones, S04's inputs are the new ones.
    assert_eq!(after.rendered, before.rendered);
    assert!(after.inputs.unwrap().oidc.is_some());
    assert!(
        root.read(FORTD_TOML).contains("idp.example.test"),
        "the files S05-S17 wrote stay"
    );
}

// contract: OPS-011
#[test]
fn up_s23_failure_message_says_fix_and_rerun() {
    let (root, fake) = installed();
    fake.1.doctor.set(
        "D09",
        Level::Fail,
        "a key is wide open",
        "chmod 0600 the key",
    );
    let msg = run(&fake, &root, &changed()).0.unwrap_err().to_string();
    for want in [
        "D09",
        "a key is wide open",
        "chmod 0600 the key",
        "sudo fort up",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
}

// contract: OPS-011
#[test]
fn up_s23_failure_keeps_the_up_pending_marker() {
    let (root, fake) = installed();
    assert!(!marker(&root), "no marker after a finished run");
    fake.1.doctor.set("D09", Level::Fail, "bad", "fix it");
    run(&fake, &root, &changed()).0.unwrap_err();
    assert!(marker(&root), "up.pending holds the record word");
    // `upgrade`, `restore` and `uninstall` take the lifecycle lock this way, and refuse.
    let e = Lock::take(&root.0, false).unwrap_err().to_string();
    assert!(e.contains("unfinished"), "{e}");
}

#[test]
fn up_s23_a_later_fort_up_resumes() {
    let (root, fake) = installed();
    let before = record(&root);
    fake.1.doctor.set("D09", Level::Fail, "bad", "fix it");
    run(&fake, &root, &changed()).0.unwrap_err();
    fake.1.doctor.clear();
    fake.tick();
    run(&fake, &root, &changed()).0.unwrap();
    assert!(!marker(&root), "the marker is gone");
    assert!(!root.0.path(PENDING).exists());
    assert_ne!(
        record(&root).rendered[FORTD_TOML],
        before.rendered[FORTD_TOML]
    );
}

#[test]
fn up_s23_passes_with_its_own_marker_present() {
    let (root, fake) = installed();
    run(&fake, &root, &opts()).0.unwrap();
    // The marker is set before the checks run, and nothing fails because of it.
    assert_eq!(fake.1.doctor.marker.lock().unwrap().last(), Some(&true));
    assert!(!marker(&root));
}

// contract: OPS-011
#[test]
fn up_s23_a_warning_does_not_stop_up() {
    let (root, fake) = installed();
    let before = record(&root);
    fake.1
        .doctor
        .set("D18", Level::Warn, "the clock is not synchronized", "wait");
    fake.1.doctor.set("D21", Level::Info, "held packages", "");
    let (r, out) = run(&fake, &root, &changed());
    r.unwrap();
    assert!(out.contains("the clock is not synchronized"), "{out}");
    // S24 saved the new record.
    assert_ne!(
        record(&root).rendered[FORTD_TOML],
        before.rendered[FORTD_TOML]
    );
    assert!(!marker(&root));
}

#[test]
fn up_s23_dry_run_runs_no_checks() {
    let (root, fake) = installed();
    let dry = UpOptions {
        dry_run: true,
        ..changed()
    };
    let reports = run(&fake, &root, &dry).0.unwrap();
    assert_eq!(fake.1.doctor.calls(), 1, "only the install's own run");
    let s23 = reports.iter().find(|r| r.step == Step::S23).unwrap();
    assert!(s23.items[0].path.contains("not in a dry run"), "{s23:?}");
}

#[test]
fn up_s23_skips_the_deep_check() {
    let (root, fake) = installed();
    let (r, out) = run(&fake, &root, &opts());
    r.unwrap();
    assert!(out.contains("D07"), "{out}");
    assert!(!out.contains("D19"), "{out}");
}
