//! `fort up --rotate`, key changes and service edge cases on the scripted host (M15b2): a
//! requested rotation repairs an incoherent set, the API certificate follows its address, a
//! Fort leaf restarts only `fortd`, fortd's start is waited for exactly as long as it can
//! succeed, and the time-sync wait unit is Fort's only when Fort enabled it.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

use std::fs;

use fake_sys::{FakeSys, Root, run};
use fort_cli::cmd::ops::RotateKey;
use fort_cli::ops::sys::{Cmd, bin};
use fort_cli::ops::up::{UpOptions, Wait as _};
use fort_config::install_record::{INSTALL_RECORD, InstallRecord};

fn opts() -> UpOptions {
    fake_sys::bootstrap_options()
}

fn since(fake: &FakeSys, from: usize) -> Vec<Cmd> {
    fake.cmds().into_iter().skip(from).collect()
}

fn has(cmds: &[Cmd], program: &str, args: &[&str]) -> bool {
    cmds.iter().any(|c| c.program == program && c.args == args)
}

#[test]
fn rotation_repairs_pki_and_api_cert_follows_address() {
    let (root, fake) = (
        Root::new(),
        FakeSys::fresh_ubuntu().local_addr("eth0", "10.0.1.30"),
    );
    run(&fake, &root, &opts()).0.unwrap();
    // A new API address reissues the API certificate; the next run keeps it.
    fake.tick();
    let api = root.read("/var/lib/fort/tls/api.pem");
    let moved = UpOptions {
        api_addr: Some("10.0.1.30".parse().unwrap()),
        ..opts()
    };
    let (r, out) = run(&fake, &root, &moved);
    r.unwrap();
    assert!(out.contains("S09 update rotate ca-leaves"), "{out}");
    assert_ne!(root.read("/var/lib/fort/tls/api.pem"), api);
    fake.tick();
    let (r, out) = run(&fake, &root, &moved);
    r.unwrap();
    assert!(!out.contains("rotate ca-leaves"), "{out}");

    // An incoherent OpenShell set refuses a plain run; the requested rotation repairs it.
    fake.tick();
    let ca = root.read("/etc/openshell/tls/ca.pem");
    fs::write(root.0.path("/etc/openshell/tls/server.pem"), ca).unwrap();
    assert!(run(&fake, &root, &moved).0.is_err());
    fake.tick();
    let repair = UpOptions {
        rotate: vec![RotateKey::OpenshellPki],
        yes: true,
        ..moved
    };
    run(&fake, &root, &repair).0.unwrap();
}

#[test]
fn fort_leaf_change_restarts_fortd_only() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    // A new API leaf (here: removed, so S10 issues it again) restarts fortd, never the gateway.
    fake.tick();
    for f in ["/var/lib/fort/tls/api.pem", "/var/lib/fort/tls/api.key"] {
        fs::remove_file(root.0.path(f)).unwrap();
    }
    let n = fake.cmds().len();
    run(&fake, &root, &opts()).0.unwrap();
    let cmds = since(&fake, n);
    assert!(has(
        &cmds,
        bin::SYSTEMCTL,
        &["restart", "--no-block", "fortd.service"]
    ));
    assert!(
        !cmds.iter().any(|c| c.first_arg() == "restart"
            && c.args.iter().any(|a| a == "openshell-gateway.service"))
    );

    // After a pepper rotation the notice names the command that issues a new token.
    fake.tick();
    let pepper = UpOptions {
        rotate: vec![RotateKey::Pepper],
        yes: true,
        ..opts()
    };
    let (r, out) = run(&fake, &root, &pepper);
    r.unwrap();
    assert!(
        out.contains("sudo fort up --reissue-bootstrap-token"),
        "{out}"
    );
}

#[test]
fn dry_run_plans_leaf_renewal() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    // 380 days on, the 397-day Fort leaves are due: the plan shows the renewal and fortd's
    // restart, and no gateway restart.
    fake.advance(380 * 86_400_000);
    let dry = UpOptions {
        dry_run: true,
        ..opts()
    };
    let (r, out) = run(&fake, &root, &dry);
    r.unwrap();
    assert!(
        out.contains("S09 update /var/lib/fort/tls/api.pem"),
        "{out}"
    );
    assert!(out.contains("S18 update service fortd.service"), "{out}");
    assert!(
        out.contains("S19 skip service openshell-gateway.service"),
        "{out}"
    );
}

#[test]
fn long_migration_is_waited_for() {
    // fortd stays `activating` for two hours (a large migration): S18 keeps waiting.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    fake.host(|h| h.activating = 7200);
    run(&fake, &root, &opts()).0.unwrap();
    assert!(fake.host(|h| h.activating) == 0);
}

#[test]
fn dead_fortd_fails_fast_and_unrecorded_gateway_is_kept() {
    // fortd in `Restart=` back-off never becomes ready: S18 fails at once, not after 120 s.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    fake.host(|h| h.dead = true);
    let e = run(&fake, &root, &opts()).0.unwrap_err();
    assert!(e.to_string().contains("fortd did not become ready"), "{e}");
    assert!(fake.1.wait.elapsed().as_secs() < 120);

    // A gateway binary the record lacks is checked against a fresh tarball; the same bytes do
    // not restart the gateway (and every agent).
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    let mut rec = InstallRecord::parse(&root.read(INSTALL_RECORD)).unwrap();
    rec.rendered
        .retain(|k, _| !k.ends_with("openshell-gateway"));
    fs::write(root.0.path(INSTALL_RECORD), rec.to_json().unwrap()).unwrap();
    fake.tick();
    let n = fake.cmds().len();
    run(&fake, &root, &opts()).0.unwrap();
    let restart = ["restart", "--no-block", "openshell-gateway.service"];
    assert!(!has(&since(&fake, n), bin::SYSTEMCTL, &restart));
}

#[test]
fn time_wait_unit_is_fort_s_only_when_fort_enabled_it() {
    // The operator had already enabled it: it is not recorded, so uninstall leaves it alone.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let wait = "systemd-time-wait-sync.service";
    fake.host(|h| h.unit(wait).enabled = true);
    run(&fake, &root, &opts()).0.unwrap();
    let rec = InstallRecord::parse(&root.read(INSTALL_RECORD)).unwrap();
    assert_eq!(rec.time_wait_unit, None);

    // After a completed install an inactive wait unit is left to the next boot.
    fake.tick();
    fake.host(|h| h.unit(wait).active = false);
    let n = fake.cmds().len();
    run(&fake, &root, &opts()).0.unwrap();
    let start = ["start", wait];
    assert!(!has(&since(&fake, n), bin::SYSTEMCTL, &start));
}

#[test]
fn time_wait_ownership_survives_a_failed_first_install() {
    // Fort enables the wait unit, the first install fails at S19, and the retry still records
    // the unit as Fort's, so uninstall can disable it.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    fake.host(|h| h.readyz = false);
    assert!(run(&fake, &root, &opts()).0.is_err());
    fake.tick();
    fake.host(|h| h.readyz = true);
    run(&fake, &root, &opts()).0.unwrap();
    let rec = InstallRecord::parse(&root.read(INSTALL_RECORD)).unwrap();
    assert_eq!(
        rec.time_wait_unit.as_deref(),
        Some("systemd-time-wait-sync.service")
    );
}
