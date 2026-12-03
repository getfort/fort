//! `fort up` S05–S24 on the scripted host (M15b2): OPS-001 (a second run changes nothing),
//! OPS-006 (nothing unverified is installed), `fort down`, the firewall, the resolved subnet,
//! the time-sync wait unit and pending applies across a failed run.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

use std::fs;

use fake_sys::{FakeSys, Root, run};
use fort_cli::cmd::ops::Firewall;
use fort_cli::cmd::ops::RotateKey;
use fort_cli::ops::fsops::Change;
use fort_cli::ops::sys::{Cmd, bin};
use fort_cli::ops::up::{UpOptions, down::down};
use fort_config::install_record::{FirewallMode, INSTALL_RECORD, InstallRecord};
use fort_toolhost::container::image::pinned_reference;

const TS: i64 = 1_792_659_605_250;

fn opts() -> UpOptions {
    fake_sys::bootstrap_options()
}

fn firewall(mode: Firewall) -> UpOptions {
    UpOptions {
        firewall: Some(mode),
        ..opts()
    }
}

/// The commands recorded after the first `from`.
fn since(fake: &FakeSys, from: usize) -> Vec<Cmd> {
    fake.cmds().into_iter().skip(from).collect()
}

fn has(cmds: &[Cmd], program: &str, args: &[&str]) -> bool {
    cmds.iter().any(|c| c.program == program && c.args == args)
}

// contract: OPS-001
#[test]
#[allow(clippy::too_many_lines, reason = "three runs of one contract")]
fn ops_001_up_twice() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (r, out) = run(&fake, &root, &opts());
    r.unwrap();
    assert!(out.contains("Fort is running."), "{out}");
    for u in [
        "fortd.service",
        "openshell-gateway.service",
        "fort-firewall.service",
    ] {
        assert!(
            fake.host(|h| h.units[u].active && h.units[u].enabled),
            "{u}"
        );
    }

    // The second run reports every item as skip, restarts nothing and backs nothing up.
    fake.tick();
    let n = fake.cmds().len();
    let reports = run(&fake, &root, &opts()).0.unwrap();
    for r in &reports {
        assert!(r.all_skip(), "{r:?}");
    }
    let cmds = since(&fake, n);
    assert!(
        !cmds
            .iter()
            .any(|c| ["restart", "start", "stop"].contains(&c.first_arg())),
        "{cmds:?}"
    );
    assert!(
        !root
            .0
            .path("/var/backups/fort")
            .read_dir()
            .unwrap()
            .any(|_| true)
    );

    // A drifted gateway.toml is restored, backed up first, and only the gateway restarts.
    fake.tick();
    let gw = root.0.path("/etc/openshell/gateway.toml");
    let drifted = format!("{}# drift\n", fs::read_to_string(&gw).unwrap());
    fs::write(&gw, &drifted).unwrap();
    let n = fake.cmds().len();
    let (reports, out) = run(&fake, &root, &opts());
    assert!(
        out.contains("S19 warn: restarting the gateway restarts every agent"),
        "{out}"
    );
    let reports = reports.unwrap();
    let changed: Vec<_> = reports
        .iter()
        .flat_map(|r| &r.items)
        .filter(|i| i.change != Change::Skip)
        .collect();
    assert_eq!(changed.len(), 2, "{changed:?}");
    assert_eq!(changed[0].path, "/etc/openshell/gateway.toml");
    assert_eq!(changed[1].path, "service openshell-gateway.service");
    let saved = root.0.path(&format!(
        "/var/backups/fort/{}/etc/openshell/gateway.toml",
        TS + 2000
    ));
    assert_eq!(fs::read_to_string(saved).unwrap(), drifted);
    let cmds = since(&fake, n);
    assert!(has(
        &cmds,
        bin::SYSTEMCTL,
        &["restart", "--no-block", "openshell-gateway.service"]
    ));
    assert!(!has(
        &cmds,
        bin::SYSTEMCTL,
        &["restart", "--no-block", "fortd.service"]
    ));
}

// contract: OPS-006
#[test]
fn ops_006_hash_mismatch() {
    // A tarball with one byte flipped: exit 1, `tar` never runs, `releases/` stays empty.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let url = fake.1.manifest.openshell.gateway_x86_64.url.clone();
    // The release URL moved with the upstream repository (M26a); the hash still decides.
    assert!(
        url.starts_with("https://github.com/ai-openshell/openshell/releases/download/v0.1.9/"),
        "{url}"
    );
    let mut bad = fake_sys::TARBALL.to_vec();
    bad[0] ^= 1;
    fake.host(|h| h.downloads.insert(url, bad));
    let (r, _) = run(&fake, &root, &opts());
    let e = r.unwrap_err();
    assert_eq!(e.exit_code(), 1);
    assert!(
        e.to_string()
            .contains("does not match the release manifest"),
        "{e}"
    );
    assert!(!fake.cmds().iter().any(|c| c.program == bin::TAR));
    let rel = root.0.path("/opt/openshell/releases");
    assert_eq!(fs::read_dir(rel).unwrap().count(), 0);

    // An image Docker serves under the wrong digest: exit 1 at S07.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let sup = pinned_reference(&fake.1.manifest.openshell.supervisor);
    fake.1.docker.wrong_digest(&sup);
    let (r, out) = run(&fake, &root, &opts());
    let e = r.unwrap_err();
    assert_eq!(e.exit_code(), 1);
    assert!(e.to_string().contains("OPS-006"), "{e}");
    assert!(!out.contains("S08"), "{out}");

    // gateway.toml names every image only by digest.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    let gw = root.read("/etc/openshell/gateway.toml");
    let images: Vec<_> = gw
        .lines()
        .filter(|l| l.contains("_image ") && !l.contains("policy"))
        .collect();
    assert_eq!(images.len(), 3, "{gw}");
    assert!(images.iter().all(|l| l.contains("@sha256:")), "{images:?}");

    // --openshell-tarball: `tar` reads the private copy that was hashed, never the given path.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let given = fake.1.home.join("gateway.tar.gz");
    fs::write(&given, fake_sys::TARBALL).unwrap();
    let local = UpOptions {
        openshell_tarball: Some(given.clone()),
        ..opts()
    };
    run(&fake, &root, &local).0.unwrap();
    let tar = fake
        .cmds()
        .into_iter()
        .find(|c| c.program == bin::TAR)
        .unwrap();
    assert_ne!(tar.args[1], given.display().to_string());
    assert!(
        !fake
            .cmds()
            .iter()
            .any(|c| c.program == bin::CURL && !c.args.contains(&"/dev/null".to_owned()))
    );
}

#[test]
fn down_keeps_firewall() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    let (before, n) = (root.tree(), fake.cmds().len());
    down(&fake).unwrap();
    let cmds = since(&fake, n);
    let units: Vec<_> = cmds.iter().map(|c| c.args.join(" ")).collect();
    assert_eq!(
        units,
        [
            "stop openshell-gateway.service",
            "stop fortd.service",
            "disable openshell-gateway.service",
            "disable fortd.service"
        ]
    );
    assert!(fake.host(
        |h| h.units["fort-firewall.service"].active && h.units["fort-firewall.service"].enabled
    ));
    assert_eq!(root.tree(), before);
}

#[test]
fn firewall_converges_when_active() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    let nft = root.0.path("/etc/fort/firewall.nft").display().to_string();
    for (mode, text) in [
        (Firewall::None, "delete table inet fort"),
        (Firewall::Nftables, "table inet fort {"),
    ] {
        fake.tick();
        let n = fake.cmds().len();
        run(&fake, &root, &firewall(mode)).0.unwrap();
        let cmds = since(&fake, n);
        assert!(has(&cmds, bin::NFT, &["-c", "-f", &nft]), "{cmds:?}");
        assert!(has(&cmds, bin::NFT, &["-f", &nft]), "{cmds:?}");
        assert!(
            !cmds
                .iter()
                .any(|c| c.args.iter().any(|a| a == "fort-firewall.service")
                    && ["restart", "stop", "start"].contains(&c.first_arg()))
        );
        assert!(root.read("/etc/fort/firewall.nft").contains(text));
    }
}

#[test]
fn up_nondefault_subnet() {
    let (root, fake) = (
        Root::new(),
        FakeSys::fresh_ubuntu().network("other", "172.30.0.0/24", false),
    );
    // The operator's own hold is not recorded as Fort's, on this run or the next.
    fake.host(|h| h.held.insert("containerd.io".into()));
    for _ in 0..2 {
        run(&fake, &root, &opts()).0.unwrap();
        let rec = InstallRecord::parse(&root.read(INSTALL_RECORD)).unwrap();
        assert_eq!(rec.held_packages, ["docker-ce"]);
        fake.tick();
    }
    // A first install that fails after S17 still records the holds Fort made.
    {
        let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
        fake.host(|h| h.readyz = false);
        assert!(run(&fake, &root, &opts()).0.is_err());
        fake.tick();
        fake.host(|h| h.readyz = true);
        run(&fake, &root, &opts()).0.unwrap();
        let rec = InstallRecord::parse(&root.read(INSTALL_RECORD)).unwrap();
        assert_eq!(rec.held_packages, ["containerd.io", "docker-ce"]);
    }
    assert!(
        root.read("/etc/fort/fortd.toml")
            .contains("subnet = \"172.30.1.0/24\"")
    );
    assert!(
        root.read("/etc/fort/firewall.nft")
            .contains("172.30.1.0/24")
    );
    let net = fake.1.docker.network("fort-tools").unwrap();
    assert_eq!(net.subnets, ["172.30.1.0/24"]);
}

#[test]
fn time_wait_dropin() {
    let dropin = "/etc/systemd/system/systemd-time-wait-sync.service.d/fort.conf";
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    assert_eq!(root.read(dropin), "[Service]\nTimeoutStartSec=180\n");
    let args: Vec<String> = fake
        .cmds()
        .iter()
        .filter(|c| c.program == bin::SYSTEMCTL)
        .map(|c| c.args.join(" "))
        .collect();
    let at = |s: &str| args.iter().position(|a| a == s).unwrap();
    assert!(at("daemon-reload") < at("enable systemd-time-wait-sync.service"));
    assert!(
        at("enable systemd-time-wait-sync.service") < at("start systemd-time-wait-sync.service")
    );
    let rec = InstallRecord::parse(&root.read(INSTALL_RECORD)).unwrap();
    assert!(rec.rendered.contains_key(dropin));

    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    fake.host(|h| h.unit_files = vec!["chrony-wait.service".into()]);
    run(&fake, &root, &opts()).0.unwrap();
    assert!(!root.0.path(dropin).exists());
    assert!(fake.host(|h| h.units["chrony-wait.service"].enabled));

    // The wait unit timing out (no NTP yet) only warns; any other failure stops `up`.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    fake.host(|h| h.wait_result = Some("timeout"));
    let (r, out) = run(&fake, &root, &opts());
    r.unwrap();
    assert!(
        out.contains("the clock is not synchronized yet (warn)"),
        "{out}"
    );
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    fake.host(|h| h.wait_result = Some("exit-code"));
    assert!(run(&fake, &root, &opts()).0.is_err());

    // A first install that failed before S17: the retry still starts the wait unit.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    fake.host(|h| h.failing.push((bin::CURL, "--fail".into())));
    assert!(run(&fake, &root, &opts()).0.is_err());
    fake.tick();
    fake.host(|h| h.failing.clear());
    run(&fake, &root, &opts()).0.unwrap();
    assert!(has(
        &fake.cmds(),
        bin::SYSTEMCTL,
        &["start", "systemd-time-wait-sync.service"]
    ));
}

#[test]
fn failed_run_applies_pending() {
    let pending = "/var/lib/fort/up.pending";
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    // fortd.toml changes, then S17 fails before S18: the restart stays owed.
    let oidc = UpOptions {
        oidc: Some(fort_cli::ops::render_files::OidcInputs {
            issuer: "https://id.example.test".into(),
            client_id: "fort".into(),
            audience: None,
            groups_claim: None,
        }),
        ..opts()
    };
    fake.tick();
    // An empty selection state from dpkg is an error, never "not held" (SPA-642).
    fake.host(|h| h.dpkg_want = Some(String::new()));
    assert!(run(&fake, &root, &oidc).0.is_err());
    assert_eq!(root.read(pending), "restart_fortd\n");
    fake.tick();
    fake.host(|h| h.dpkg_want = None);
    let n = fake.cmds().len();
    run(&fake, &root, &oidc).0.unwrap();
    assert!(has(
        &since(&fake, n),
        bin::SYSTEMCTL,
        &["restart", "--no-block", "fortd.service"]
    ));
    assert!(!root.0.path(pending).exists());

    // none → nftables with `nft -f` failing: the next run loads the rules.
    fake.tick();
    run(&fake, &root, &firewall(Firewall::None)).0.unwrap();
    fake.tick();
    fake.host(|h| h.failing.push((bin::NFT, "-f".into())));
    assert!(run(&fake, &root, &firewall(Firewall::Nftables)).0.is_err());
    assert_eq!(root.read(pending), "apply_firewall\n");
    fake.tick();
    fake.host(|h| h.failing.clear());
    let n = fake.cmds().len();
    run(&fake, &root, &firewall(Firewall::Nftables)).0.unwrap();
    let nft = root.0.path("/etc/fort/firewall.nft").display().to_string();
    assert!(has(&since(&fake, n), bin::NFT, &["-f", &nft]));
}

#[test]
fn up_input_change_same_clock() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    let first = root.read(INSTALL_RECORD);
    // No tick: the same run timestamp.
    run(&fake, &root, &firewall(Firewall::None)).0.unwrap();
    let dir = root.0.path(&format!("/var/backups/fort/{TS}"));
    let saved = fs::read_to_string(dir.join("var/lib/fort/install.json")).unwrap();
    assert_eq!(saved, first);
    let rec = InstallRecord::parse(&root.read(INSTALL_RECORD)).unwrap();
    assert_eq!(rec.firewall, FirewallMode::None);
}

#[test]
fn owed_reload_and_restarts_survive_a_failure() {
    let pending = "/var/lib/fort/up.pending";
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    // A drifted unit is rewritten, then `daemon-reload` fails: the reload stays owed.
    fake.tick();
    let unit = root.0.path("/etc/systemd/system/fortd.service");
    fs::write(&unit, "[Unit]\n").unwrap();
    fake.host(|h| h.failing.push((bin::SYSTEMCTL, "daemon-reload".into())));
    assert!(run(&fake, &root, &opts()).0.is_err());
    assert_eq!(root.read(pending), "restart_fortd\ndaemon_reload\n");
    fake.tick();
    fake.host(|h| h.failing.clear());
    let n = fake.cmds().len();
    run(&fake, &root, &opts()).0.unwrap();
    let cmds = since(&fake, n);
    let at = |a: &[&str]| {
        cmds.iter()
            .position(|c| c.program == bin::SYSTEMCTL && c.args == a)
            .unwrap()
    };
    assert!(at(&["daemon-reload"]) < at(&["restart", "--no-block", "fortd.service"]));

    // A rotation owes its restarts before the key changes: when a later rotation in the same
    // run fails (here the second `otlp`, whose backup collides), the first one's stay owed.
    fake.tick();
    let rotate = UpOptions {
        rotate: vec![RotateKey::Otlp, RotateKey::Otlp],
        yes: true,
        ..opts()
    };
    let token = root.read("/var/lib/fort/keys/otlp.token");
    assert!(run(&fake, &root, &rotate).0.is_err());
    assert_ne!(root.read("/var/lib/fort/keys/otlp.token"), token);
    assert_eq!(root.read(pending), "restart_fortd\nrestart_gateway\n");
    fake.tick();
    let n = fake.cmds().len();
    run(&fake, &root, &opts()).0.unwrap();
    assert!(has(
        &since(&fake, n),
        bin::SYSTEMCTL,
        &["restart", "--no-block", "openshell-gateway.service"]
    ));
}

#[test]
fn binaries_repaired_and_dry_run_plans_rotation() {
    use std::os::unix::fs::PermissionsExt as _;
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    let gw = root
        .0
        .path("/opt/openshell/releases/0.1.9/bin/openshell-gateway");
    let fortd = root.0.path("/opt/fort/releases/0.0.0/bin/fortd");
    for p in [&gw, &fortd] {
        fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let bin_dir = root.0.path("/opt/fort/releases/0.0.0/bin");
    let gw_dir = root.0.path("/opt/openshell/releases/0.1.9");
    for d in [&bin_dir, &gw_dir] {
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fake.tick();
    let (r, out) = run(&fake, &root, &opts());
    r.unwrap();
    assert!(
        out.contains("S06 fix-perms /opt/openshell/releases/0.1.9/bin/openshell-gateway"),
        "{out}"
    );
    assert!(
        out.contains("S05 fix-perms /opt/fort/releases/0.0.0/bin/fortd"),
        "{out}"
    );
    for p in [&gw, &fortd, &bin_dir, &gw_dir] {
        assert_eq!(
            fs::metadata(p).unwrap().permissions().mode() & 0o7777,
            0o755
        );
    }

    let dry = UpOptions {
        dry_run: true,
        rotate: vec![RotateKey::Otlp],
        reissue_bootstrap_token: true,
        ..opts()
    };
    let before = root.tree();
    let (r, out) = run(&fake, &root, &dry);
    r.unwrap();
    for line in [
        "S12 update rotate otlp",
        "S18 update service fortd.service",
        "S19 update service openshell-gateway.service",
        "S21 update revoke and reissue the bootstrap token",
        "S24 update /var/lib/fort/install.json",
    ] {
        assert!(out.contains(line), "{line}: {out}");
    }
    assert_eq!(root.tree(), before);
}

/// A Docker that is down: every connect fails, and the attempts are counted.
struct Down(std::sync::atomic::AtomicU32);

impl fort_cli::ops::up::DockerSource for Down {
    fn get(&self) -> Result<&dyn fort_toolhost::container::Docker, fort_cli::ops::up::UpError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Err(fort_cli::ops::up::UpError::Failed(
            "Docker is not reachable".into(),
        ))
    }
}

#[test]
fn docker_connected_only_after_checks() {
    use fort_cli::ops::sys::SysError;
    let timeout = SysError::Timeout {
        program: bin::DOCKER,
        after: fort_cli::ops::sys::docker_deadline(),
    };
    let fake = FakeSys::fresh_ubuntu().fail_cmd(bin::DOCKER, "info", timeout);
    let (root, down) = (Root::new(), Down(std::sync::atomic::AtomicU32::new(0)));
    let dry = UpOptions {
        dry_run: true,
        ..opts()
    };
    let mut out = Vec::new();
    let r = fake_sys::with_docker(&fake, &root, &down, |ctx| {
        fort_cli::ops::up::up(ctx, &dry, &mut out)
    });
    assert_eq!(r.unwrap_err().exit_code(), 3);
    assert!(String::from_utf8(out).unwrap().contains("S01 FAIL docker"));
    assert_eq!(down.0.load(std::sync::atomic::Ordering::Relaxed), 0);
}
