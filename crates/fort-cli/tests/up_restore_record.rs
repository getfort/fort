//! When `fort up` puts the previous `fortd.toml` back (SPA-488), `install.json`'s settings for
//! that file go back too (SPA-525, design/11 §4), so a plain rerun renders the restored file
//! instead of the refused one. Every other field stays this run's.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use fake_sys::{FakeSys, Root, run};
use fort_cli::ops::render_files::{
    ConsoleInputs, InstallInputs, OidcInputs, SlackInputs, fortd_config, fortd_toml,
};
use fort_cli::ops::sys::bin;
use fort_cli::ops::up::{ConsoleFlags, Step, StepUpSecretFlag, UpError, UpOptions};
use fort_config::install_record::{INSTALL_RECORD, InstallRecord};
use sha2::{Digest as _, Sha256};

const TOML: &str = "/etc/fort/fortd.toml";
const SECRET: &str = "/etc/fort/secrets/step_up.client_secret";
const SECRET_KEY: &str = "client_secret_path = \"/etc/fort/secrets/step_up.client_secret\"";
/// The fake clock at the first run; the refused run backs up under `TS + 1000`.
const TS: i64 = 1_792_659_605_250;

fn line(days: u32) -> Vec<u8> {
    format!("max_age_days = {days}\n").into_bytes()
}

fn retention(days: u32) -> UpOptions {
    UpOptions {
        ledger_retention_days: Some(days),
        ..fake_sys::bootstrap_options()
    }
}

fn with_override(o: UpOptions) -> UpOptions {
    UpOptions {
        overrides: vec!["landlock".into()],
        ..o
    }
}

/// Fort installed with `first`, the clock moved on; fortd refuses any `fortd.toml` holding
/// `refused`.
fn installed_with(first: &UpOptions, refused: Vec<u8>) -> (Root, FakeSys) {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, first).0.unwrap();
    fake.tick();
    let path = root.0.path(TOML);
    fake.host(|h| h.dead_on = Some((path, refused)));
    (root, fake)
}

fn installed(refused: Vec<u8>) -> (Root, FakeSys) {
    installed_with(&fake_sys::bootstrap_options(), refused)
}

fn record(root: &Root) -> InstallRecord {
    InstallRecord::parse(&root.read(INSTALL_RECORD)).unwrap()
}

/// The refused run's backup copy of `abs`.
fn backup_of(root: &Root, abs: &str) -> PathBuf {
    root.0
        .path(&format!("/var/backups/fort/{}{abs}", TS + 1000))
}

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

/// Runs `o`, which must fail; returns the error and the output with the error.
fn failing(fake: &FakeSys, root: &Root, o: &UpOptions) -> (UpError, String) {
    let (r, out) = run(fake, root, o);
    let e = r.unwrap_err();
    let all = format!("{out}\n{e}");
    (e, all)
}

/// Every file under `dir` whose name starts with `install.json`.
fn record_copies(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .map(|e| e.unwrap().path())
        .map(|p| {
            if p.is_dir() {
                record_copies(&p)
            } else {
                usize::from(
                    p.file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with("install.json")),
                )
            }
        })
        .sum()
}

/// The `fortd.toml` S13 renders from `rec`'s settings, built as `fort up` builds it.
fn render_from(rec: &InstallRecord) -> Vec<u8> {
    let i = rec.inputs.clone().unwrap_or_default();
    let step_up = i.step_up.clone().unwrap_or_default();
    let mut cfg = fortd_config(&InstallInputs {
        api_addr: rec.api_addr.parse().unwrap(),
        docker0_ip: rec.docker0_ip.parse().unwrap(),
        oidc: i.oidc.map(|o| OidcInputs {
            issuer: o.issuer,
            client_id: o.client_id,
            audience: o.audience,
            groups_claim: o.groups_claim,
        }),
        slack: i.slack.map(|s| SlackInputs {
            app_id: s.app_id,
            team_id: s.team_id,
            default_channel: s.default_channel,
        }),
        step_up_client_id: step_up.client_id,
        step_up_secret: step_up.secret_installed,
        ledger_retention_days: i.ledger_retention_days,
        local: i.local_auth.is_some(),
        console: i.console.map(|c| ConsoleInputs {
            listen: c.listen,
            public_url: c.public_url,
            tls_cert: c.tls_cert,
            tls_key: c.tls_key,
            environment_name: c.environment_name,
            oidc_client_id: c.oidc_client_id,
            oidc_client_secret_file: c.oidc_client_secret_file,
        }),
    })
    .unwrap();
    cfg.toolhost.subnet.clone_from(&rec.tools_subnet);
    fortd_toml(&cfg).unwrap().into_bytes()
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::from("sha256:"), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

// contract: OPS-001
#[test]
fn restore_puts_back_recorded_settings() {
    let (root, fake) = installed(line(45));
    let (toml, rec) = (
        fs::read(root.0.path(TOML)).unwrap(),
        fs::read(root.0.path(INSTALL_RECORD)).unwrap(),
    );
    let before = record(&root).inputs.unwrap().ledger_retention_days;
    let (_, all) = failing(&fake, &root, &retention(45));
    assert!(all.contains("NOT applied"), "the restore ran: {all}");
    let after = record(&root);
    assert_eq!(after.inputs.unwrap().ledger_retention_days, before, "{all}");
    // This run's backup keeps the pre-run bytes, and there is no second copy.
    assert_eq!(fs::read(backup_of(&root, INSTALL_RECORD)).unwrap(), rec);
    let run_dir = root.0.path(&format!("/var/backups/fort/{}", TS + 1000));
    assert_eq!(record_copies(&run_dir), 1);
    assert!(all.contains("renders it again"), "{all}");

    // A plain rerun renders the restored file again, byte for byte.
    fake.tick();
    let (r, out) = run(&fake, &root, &fake_sys::bootstrap_options());
    let reports = r.unwrap();
    assert!(out.contains("Fort is running."), "{out}");
    let s13 = reports
        .iter()
        .filter(|r| r.step == Step::S13)
        .flat_map(|r| &r.items)
        .find(|i| i.path == TOML)
        .map(|i| i.change.word());
    assert_eq!(s13, Some("skip"), "{out}");
    assert_eq!(fs::read(root.0.path(TOML)).unwrap(), toml);
}

// contract: OPS-005
#[test]
fn restore_keeps_this_runs_overrides() {
    let (root, fake) = installed(line(45));
    let before = record(&root);
    failing(&fake, &root, &with_override(retention(45)));
    let after = record(&root);
    assert_eq!(after.overrides, ["landlock"]);
    assert_eq!(
        after.inputs.as_ref().unwrap().ledger_retention_days,
        before.inputs.as_ref().unwrap().ledger_retention_days,
        "the fix ran"
    );
    assert_eq!(after.fort_version, fake.1.manifest.fort_version);
    assert_eq!(after.openshell_version, fake.1.manifest.openshell.version);
}

// contract: OPS-007
#[test]
fn restored_record_hashes_match_toml() {
    // The same refused `--ledger-retention-days 45` run as test 1.
    let (root, fake) = installed(line(45));
    failing(&fake, &root, &retention(45));
    let rec = record(&root);
    let hash = rec.rendered.get(TOML).cloned().unwrap();
    assert_eq!(hash, sha256(&fs::read(root.0.path(TOML)).unwrap()));
    assert_eq!(
        sha256(&render_from(&rec)),
        hash,
        "the record renders the restored file"
    );
}

#[test]
fn stale_record_names_the_flag() {
    let (root, fake) = installed(line(45));
    // A record left stale by an earlier run: it lists the value fortd refuses.
    let mut stale = record(&root);
    stale.inputs.as_mut().unwrap().ledger_retention_days = Some(45);
    let path = root.0.path(INSTALL_RECORD);
    fs::write(&path, stale.to_json().unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    // The extra override makes S04 write, so the warning cannot hinge on S04 skipping.
    let (_, all) = failing(&fake, &root, &with_override(fake_sys::bootstrap_options()));
    assert!(all.contains("NOT applied"), "the restore ran: {all}");
    assert_eq!(record(&root).overrides, ["landlock"], "S04 wrote");
    let note = all
        .lines()
        .find(|l| l.contains("still records settings"))
        .unwrap_or_else(|| panic!("{all}"));
    assert!(note.contains("--ledger-retention-days"), "{note}");
    let flag = note.split("still records settings").nth(1).unwrap();
    assert!(!flag.contains("45"), "flag names only: {note}");
}

#[test]
fn refused_first_step_up_secret_removed_on_rerun() {
    let issuer = UpOptions {
        oidc: Some(OidcInputs {
            issuer: "https://accounts.example.test".into(),
            client_id: "fort-cli".into(),
            audience: None,
            groups_claim: None,
        }),
        ..UpOptions::default()
    };
    let (root, fake) = installed_with(&issuer, SECRET_KEY.as_bytes().to_vec());
    let toml = fs::read(root.0.path(TOML)).unwrap();
    let src = fake.1.home.join("secret");
    fs::write(&src, b"GOCSPX-STEP-UP-SECRET-0123\n").unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o600)).unwrap();
    let with_secret = UpOptions {
        step_up_secret: StepUpSecretFlag::Install(src),
        ..issuer
    };
    let (_, all) = failing(&fake, &root, &with_secret);
    assert!(all.contains("NOT applied"), "the restore ran: {all}");
    let installed = record(&root)
        .inputs
        .and_then(|i| i.step_up)
        .is_some_and(|s| s.secret_installed);
    assert!(!installed, "the record went back");
    assert!(root.0.path(SECRET).exists(), "the file is not put back");

    fake.tick();
    let (r, out) = run(&fake, &root, &UpOptions::default());
    r.unwrap();
    assert!(!root.0.path(SECRET).exists(), "{out}");
    assert!(out.contains("stops working"), "{out}");
    assert_eq!(fs::read(root.0.path(TOML)).unwrap(), toml);
}

// contract: OPS-001
#[test]
fn record_changed_during_run_left_alone() {
    let (root, fake) = installed(line(45));
    let path = root.0.path(INSTALL_RECORD);
    let pre = fs::read(&path).unwrap();
    let mut other = record(&root);
    other.updated_at = "2000-01-01T00:00:00Z".into();
    let swapped = other.to_json().unwrap().into_bytes();
    fake.host(|h| h.swap_on_journal = Some((path.clone(), swapped.clone())));
    let n = fake.cmds().len();
    let (_, all) = failing(&fake, &root, &retention(45));
    assert_eq!(fs::read(&path).unwrap(), swapped, "left alone");
    assert!(all.contains("changed during this run"), "{all}");
    assert_eq!(fortd_starts(&fake, n), 2, "the restore still restarts");
    assert_eq!(fs::read(backup_of(&root, INSTALL_RECORD)).unwrap(), pre);
}

#[test]
fn record_fix_failure_still_restarts() {
    let (root, fake) = installed(line(45));
    let toml = fs::read(root.0.path(TOML)).unwrap();
    // `install.json` turns into a directory as fortd's journal is read, so the fix cannot read it.
    fake.host(|h| h.break_on_journal = Some(root.0.path(INSTALL_RECORD)));
    let n = fake.cmds().len();
    let (e, all) = failing(&fake, &root, &retention(45));
    assert_ne!(e.exit_code(), 0);
    assert!(all.contains("could not be corrected"), "{all}");
    assert_eq!(fs::read(root.0.path(TOML)).unwrap(), toml);
    assert_eq!(fortd_starts(&fake, n), 2, "the restore still restarts");
}

fn with_oidc(o: UpOptions) -> UpOptions {
    UpOptions {
        oidc: Some(OidcInputs {
            issuer: "https://accounts.example.test".into(),
            client_id: "fort-cli".into(),
            audience: None,
            groups_claim: None,
        }),
        ..o
    }
}

fn console_flag(enable: bool, o: UpOptions) -> UpOptions {
    UpOptions {
        console: ConsoleFlags {
            enable: Some(enable),
            ..ConsoleFlags::default()
        },
        ..o
    }
}

// contract: OPS-001
#[test]
fn failed_no_console_restores_the_enabled_marker_with_its_settings() {
    // An enabled installation; then `--no-console` with a setting fortd refuses, so the run is restored.
    let (root, fake) = installed_with(&with_oidc(UpOptions::default()), line(45));
    assert_eq!(record(&root).inputs.unwrap().console_enabled, Some(true));
    fake.tick();
    let refused = console_flag(
        false,
        UpOptions {
            ledger_retention_days: Some(45),
            ..UpOptions::default()
        },
    );
    let (_, all) = failing(&fake, &root, &refused);
    assert!(all.contains("NOT applied"), "the restore ran: {all}");
    let i = record(&root).inputs.unwrap();
    assert_eq!(
        i.console_enabled,
        Some(true),
        "the marker is restored with the settings"
    );
    assert!(i.console.is_some());
    // The next plain `fort up` is neither refused as contradictory nor turned off.
    fake.tick();
    let (r, out) = run(&fake, &root, &UpOptions::default());
    r.unwrap_or_else(|e| panic!("{e}\n{out}"));
    let i = record(&root).inputs.unwrap();
    assert_eq!((i.console_enabled, i.console.is_some()), (Some(true), true));
}

// contract: OPS-001
#[test]
fn failed_console_enable_leaves_the_installation_off() {
    // A console-off installation; then `--console` with OIDC and a setting fortd refuses.
    let (root, fake) = installed_with(&fake_sys::bootstrap_options(), line(45));
    assert_eq!(record(&root).inputs.unwrap().console_enabled, Some(false));
    fake.tick();
    let refused = console_flag(
        true,
        with_oidc(UpOptions {
            ledger_retention_days: Some(45),
            ..UpOptions::default()
        }),
    );
    let (_, all) = failing(&fake, &root, &refused);
    assert!(all.contains("NOT applied"), "the restore ran: {all}");
    let i = record(&root).inputs.unwrap();
    assert_eq!(
        (i.console_enabled, i.console.is_some()),
        (Some(false), false)
    );
    // A plain rerun must not switch the console on (it has no OIDC to run it with).
    fake.tick();
    let (r, out) = run(&fake, &root, &UpOptions::default());
    r.unwrap_or_else(|e| panic!("{e}\n{out}"));
    let i = record(&root).inputs.unwrap();
    assert_eq!(
        (i.console_enabled, i.console.is_some()),
        (Some(false), false)
    );
}
