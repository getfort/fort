//! `fort up --dry-run` against the real run, for every field of `install.json` (SPA-374 item
//! 10b; impl-plan.md "Every `InstallRecord` field"). Each test builds one host state, runs the dry
//! run, then the real run on the same host, and checks the two give the same S04 and S24 words
//! for the install record.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

use std::fs;

use fake_sys::{FakeSys, Root, overrides, run};
use fort_cli::cmd::ops::{Firewall, RotateKey};
use fort_cli::ops::fsops::{PENDING, Planned};
use fort_cli::ops::render_files::OidcInputs;
use fort_cli::ops::sys::bin;
use fort_cli::ops::up::{Step, StepReport, UpOptions};
use fort_config::install_record::INSTALL_RECORD;
use fort_config::keys::TOKEN_PEPPER;

const FORTD_TOML: &str = "/etc/fort/fortd.toml";
const WAIT: &str = "systemd-time-wait-sync.service";

fn opts() -> UpOptions {
    fake_sys::bootstrap_options()
}

fn item<'a>(rs: &'a [StepReport], step: Step, path: &str) -> Option<&'a Planned> {
    rs.iter()
        .filter(|r| r.step == step)
        .flat_map(|r| &r.items)
        .find(|i| i.path == path)
}

/// The S04 and S24 words for `install.json`.
fn words(rs: &[StepReport]) -> (Option<&'static str>, Option<&'static str>) {
    let w = |s| item(rs, s, INSTALL_RECORD).map(|i| i.change.word());
    (w(Step::S04), w(Step::S24))
}

/// A host with Fort installed, and the clock moved on.
fn installed() -> (Root, FakeSys) {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    fake.tick();
    (root, fake)
}

/// Dry run, then the real run, on one host: both give `want` for S04 and S24.
fn parity(fake: &FakeSys, root: &Root, o: &UpOptions, want: (&str, &str)) {
    let dry = UpOptions {
        dry_run: true,
        ..o.clone()
    };
    let d = run(fake, root, &dry).0.unwrap();
    fake.tick();
    let r = run(fake, root, o).0.unwrap();
    let want = (Some(want.0), Some(want.1));
    assert_eq!(words(&r), want, "the real run");
    assert_eq!(words(&d), want, "the dry run");
}

fn edit_record(root: &Root, f: impl FnOnce(&mut serde_json::Value)) {
    let path = root.0.path(INSTALL_RECORD);
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    f(&mut v);
    fs::write(&path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
}

// contract: OPS-001
#[test]
fn up_dry_run_s24_skips_when_the_install_is_unchanged() {
    let (root, fake) = installed();
    parity(&fake, &root, &opts(), ("skip", "skip"));
}

// contract: OPS-001
#[test]
fn up_dry_run_matches_apply_on_a_fresh_host() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    parity(&fake, &root, &opts(), ("create", "update"));
}

#[test]
fn up_dry_run_s04_updates_and_s24_skips_for_an_input_only_change() {
    let (root, fake) = installed();
    let o = UpOptions {
        api_names: vec!["fort.internal".into()],
        ..opts()
    };
    parity(&fake, &root, &o, ("update", "skip"));
}

#[test]
fn up_dry_run_s24_updates_on_a_stale_stored_checksum() {
    let (root, fake) = installed();
    edit_record(&root, |v| {
        v["rendered"][FORTD_TOML] = format!("sha256:{}", "0".repeat(64)).into();
    });
    parity(&fake, &root, &opts(), ("skip", "update"));
}

#[test]
fn up_dry_run_s24_updates_when_an_earlier_step_changes_a_recorded_value() {
    let (root, fake) = installed();
    let o = UpOptions {
        oidc: Some(OidcInputs {
            issuer: "https://idp.example.test".into(),
            client_id: "fort".into(),
            audience: None,
            groups_claim: None,
        }),
        ..opts()
    };
    parity(&fake, &root, &o, ("update", "update"));
}

#[test]
fn up_dry_run_s24_updates_under_rotate_otlp() {
    let (root, fake) = installed();
    let o = UpOptions {
        rotate: vec![RotateKey::Otlp],
        yes: true,
        ..opts()
    };
    parity(&fake, &root, &o, ("skip", "update"));
}

#[test]
fn up_dry_run_s24_skips_with_a_trusted_gateway() {
    let (root, fake) = installed();
    let n = fake.cmds().len();
    let dry = UpOptions {
        dry_run: true,
        ..opts()
    };
    let d = run(&fake, &root, &dry).0.unwrap();
    assert_eq!(words(&d).1, Some("skip"));
    // Nothing is fetched or unpacked to know the gateway's hash.
    let cmds: Vec<_> = fake.cmds().into_iter().skip(n).collect();
    assert!(!cmds.iter().any(|c| c.program == bin::TAR), "{cmds:?}");
    assert!(
        !cmds
            .iter()
            .any(|c| c.program == bin::CURL && !c.args.contains(&"/dev/null".to_owned())),
        "{cmds:?}"
    );
}

#[test]
fn up_dry_run_s24_updates_with_an_untrusted_gateway() {
    let (root, fake) = installed();
    // The record lost the gateway's digest: the file is not trusted, so the real run fetches
    // and verifies the tarball and records the digest anew.
    edit_record(&root, |v| {
        let rendered = v["rendered"].as_object_mut().unwrap();
        rendered.retain(|k, _| !k.ends_with("openshell-gateway"));
    });
    parity(&fake, &root, &opts(), ("skip", "update"));
}

#[test]
fn up_dry_run_s24_ignores_the_bootstrap_step() {
    let (root, fake) = installed();
    // S21's conditional bootstrap never makes S24 change: the token is not in `install.json`.
    let dry = UpOptions {
        dry_run: true,
        ..opts()
    };
    let d = run(&fake, &root, &dry).0.unwrap();
    let bootstrap = d.iter().find(|r| r.step == Step::S21).unwrap();
    assert_ne!(bootstrap.items[0].change.word(), "skip");
    assert_eq!(words(&d).1, Some("skip"));
    let reissue = UpOptions {
        reissue_bootstrap_token: true,
        ..opts()
    };
    parity(&fake, &root, &reissue, ("skip", "skip"));
}

#[test]
fn up_dry_run_matches_apply_on_a_version_upgrade() {
    let (root, mut fake) = installed();
    fake.1.manifest.fort_version = "9.9.9".into();
    parity(&fake, &root, &opts(), ("update", "update"));
}

#[test]
fn up_dry_run_matches_apply_when_docker0_changes() {
    let (root, _) = installed();
    let moved = FakeSys::fresh_ubuntu().docker0("172.20.0.0/16", "172.20.0.1");
    parity(&moved, &root, &opts(), ("update", "update"));
}

#[test]
fn up_dry_run_matches_apply_when_the_api_addr_changes() {
    let (root, fake) = (
        Root::new(),
        FakeSys::fresh_ubuntu().local_addr("eth0", "10.0.1.30"),
    );
    run(&fake, &root, &opts()).0.unwrap();
    fake.tick();
    let o = UpOptions {
        api_addr: Some("10.0.1.30".parse().unwrap()),
        ..opts()
    };
    parity(&fake, &root, &o, ("update", "update"));
}

#[test]
fn up_dry_run_matches_apply_when_the_tools_subnet_changes() {
    // The subnet is never renumbered once recorded, so it differs only on a fresh host whose
    // free range is not the default one.
    let (root, fake) = (
        Root::new(),
        FakeSys::fresh_ubuntu().route("172.30.0.0/24", "eth1"),
    );
    let dry = UpOptions {
        dry_run: true,
        ..opts()
    };
    let (d, d_out) = run(&fake, &root, &dry);
    fake.tick();
    let (r, r_out) = run(&fake, &root, &opts());
    let line = |o: &str| {
        o.lines()
            .find(|l| l.contains("tools_subnet"))
            .map(String::from)
    };
    assert!(line(&r_out).is_some(), "{r_out}");
    assert_eq!(line(&d_out), line(&r_out));
    assert_eq!(words(&d.unwrap()), words(&r.unwrap()));
}

#[test]
fn up_dry_run_matches_apply_when_the_firewall_mode_changes() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let none = UpOptions {
        firewall: Some(Firewall::None),
        ..opts()
    };
    run(&fake, &root, &none).0.unwrap();
    fake.tick();
    let o = UpOptions {
        firewall: Some(Firewall::Nftables),
        ..opts()
    };
    parity(&fake, &root, &o, ("update", "update"));
}

#[test]
fn up_dry_run_matches_apply_when_the_firewall_rules_change() {
    let (root, fake) = installed();
    let o = UpOptions {
        firewall: Some(Firewall::None),
        ..opts()
    };
    parity(&fake, &root, &o, ("update", "update"));
}

#[test]
fn up_dry_run_matches_apply_with_a_new_override() {
    let (root, fake) = installed();
    parity(&fake, &root, &overrides(&["time"]), ("update", "skip"));
}

#[test]
fn up_dry_run_matches_apply_when_a_fort_binary_changes() {
    let (root, fake) = installed();
    fs::write(fake.1.bins.join("fort"), b"a newer fort").unwrap();
    parity(&fake, &root, &opts(), ("skip", "update"));
}

#[test]
fn up_dry_run_matches_apply_when_a_docker_hold_is_acquired() {
    // The operator held docker-ce first, so Fort does not own that hold; the operator then
    // releases it, and the next run acquires it.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    fake.host(|h| h.held.insert("docker-ce".into()));
    run(&fake, &root, &opts()).0.unwrap();
    fake.tick();
    fake.host(|h| h.held.remove("docker-ce"));
    parity(&fake, &root, &opts(), ("skip", "update"));
}

#[test]
fn up_dry_run_matches_apply_with_holds_left_by_a_failed_run() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    fake.host(|h| h.held.insert("docker-ce".into()));
    run(&fake, &root, &opts()).0.unwrap();
    fake.tick();
    // A failed run recorded that it took docker-ce before it died.
    fs::write(root.0.path(PENDING.path), "hold docker-ce\n").unwrap();
    parity(&fake, &root, &opts(), ("skip", "update"));
}

#[test]
fn up_dry_run_matches_apply_when_fort_enables_the_wait_unit() {
    // The operator enabled the wait unit first (not Fort's); then disables it, and Fort
    // enables it, so the record gains it.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    fake.host(|h| h.unit(WAIT).enabled = true);
    run(&fake, &root, &opts()).0.unwrap();
    fake.tick();
    fake.host(|h| h.unit(WAIT).enabled = false);
    parity(&fake, &root, &opts(), ("skip", "update"));
}

#[test]
fn up_dry_run_matches_apply_when_the_pepper_mode_is_wrong() {
    // A mode-only drift changes no hash: S24 stays skip.
    let (root, fake) = installed();
    let path = root.0.path(TOKEN_PEPPER);
    let mut perm = fs::metadata(&path).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o644);
    fs::set_permissions(&path, perm).unwrap();
    parity(&fake, &root, &opts(), ("skip", "skip"));
}
