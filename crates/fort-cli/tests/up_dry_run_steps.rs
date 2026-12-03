//! `fort up --dry-run` against the real run, step by step (SPA-374 items 8, 9, 10a, 10c, 10d and
//! 11): the live unit actions, a KEK rotation's restart, `fix-perms`, the tools network, a
//! missing leaf and `--images-dir`.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use fake_sys::{FakeSys, Root, run};
use fort_cli::cmd::ops::RotateKey;
use fort_cli::ops::sys::{Cmd, bin};
use fort_cli::ops::up::{Step, StepReport, UpOptions};
use fort_config::keys::{GATE_TLS_CERT, GATE_TLS_KEY, TOKEN_PEPPER};
use fort_testkit::docker::DockerOp;

type Edit = fn(&mut fort_toolhost::container::NetworkInfo);

const FIREWALL: &str = "fort-firewall.service";
const GATEWAY: &str = "openshell-gateway.service";
const NFT: &str = "/etc/fort/firewall.nft";

fn opts() -> UpOptions {
    fake_sys::bootstrap_options()
}

fn dry(o: UpOptions) -> UpOptions {
    UpOptions { dry_run: true, ..o }
}

fn installed() -> (Root, FakeSys) {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    fake.tick();
    (root, fake)
}

fn word(rs: &[StepReport], step: Step, path: &str) -> Option<&'static str> {
    rs.iter()
        .filter(|r| r.step == step)
        .flat_map(|r| &r.items)
        .find(|i| i.path == path)
        .map(|i| i.change.word())
}

/// Every item of the plan, as `<step> <path>`.
fn labels(rs: &[StepReport]) -> Vec<String> {
    rs.iter()
        .flat_map(|r| r.items.iter().map(|i| i.path.clone()))
        .collect()
}

/// The plan line a state-changing command should have (`None` for a read).
fn label(c: &Cmd) -> Option<String> {
    let a: Vec<&str> = c.args.iter().map(String::as_str).collect();
    match (c.program, a.as_slice()) {
        (bin::SYSTEMCTL, ["daemon-reload"]) => Some("systemctl daemon-reload".into()),
        (bin::SYSTEMCTL, ["enable", u]) => Some(format!("enable {u}")),
        (bin::SYSTEMCTL, ["start", u]) => Some(format!("start {u}")),
        (bin::SYSTEMCTL, ["start" | "restart", "--no-block", u]) => Some(format!("service {u}")),
        (bin::NFT, ["-f", _]) => Some("nft -f".into()),
        _ => None,
    }
}

fn has_label(plan: &[String], want: &str) -> bool {
    plan.iter()
        .any(|l| l == want || (want == "nft -f" && l.starts_with(want)))
}

/// The dry run on a host, then the real run: every state-changing command the real run issued
/// has a dry-run line, and the dry run's live actions are all things the real run did.
fn assert_dry_run_lists_the_real_actions(
    fake: &FakeSys,
    root: &Root,
    o: &UpOptions,
) -> Vec<String> {
    let d = run(fake, root, &dry(o.clone())).0.unwrap();
    let plan = labels(&d);
    fake.tick();
    let n = fake.cmds().len();
    run(fake, root, o).0.unwrap();
    let real: Vec<String> = fake.cmds().iter().skip(n).filter_map(label).collect();
    for r in &real {
        assert!(
            has_label(&plan, r),
            "the real run did {r:?}; the plan has {plan:?}"
        );
    }
    for p in plan.iter().filter(|p| {
        p.starts_with("start ") || p.starts_with("nft -f") || *p == "systemctl daemon-reload"
    }) {
        let want = if p.starts_with("nft -f") { "nft -f" } else { p };
        assert!(
            real.iter().any(|r| r == want),
            "the plan has {p:?}; the real run did {real:?}"
        );
    }
    plan
}

#[test]
fn up_dry_run_lists_the_live_unit_actions_on_a_fresh_host() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let plan = assert_dry_run_lists_the_real_actions(&fake, &root, &opts());
    for want in [
        format!("start {FIREWALL}"),
        "systemctl daemon-reload".into(),
        "start systemd-time-wait-sync.service".into(),
    ] {
        assert!(has_label(&plan, &want), "{want}: {plan:?}");
    }
    assert!(!plan.iter().any(|l| l.starts_with("nft -f")), "{plan:?}");
}

#[test]
fn up_dry_run_lists_nft_reload_for_an_active_firewall() {
    let (root, fake) = installed();
    // The rules drift, so the active firewall owes a reload (`nft -f`), not a start.
    fs::write(root.0.path(NFT), "# drift\n").unwrap();
    let plan = assert_dry_run_lists_the_real_actions(&fake, &root, &opts());
    assert!(plan.iter().any(|l| l.starts_with("nft -f")), "{plan:?}");
    assert!(!has_label(&plan, &format!("start {FIREWALL}")), "{plan:?}");
}

#[test]
fn up_dry_run_of_a_kek_rotation_shows_fortd_restarting() {
    let (root, fake) = installed();
    let o = UpOptions {
        rotate: vec![RotateKey::ToolsecretsKek],
        yes: true,
        ..opts()
    };
    let d = run(&fake, &root, &dry(o.clone())).0.unwrap();
    fake.tick();
    let r = run(&fake, &root, &o).0.unwrap();
    let fortd = "service fortd.service";
    assert_eq!(word(&r, Step::S18, fortd), Some("create"));
    assert_eq!(word(&d, Step::S18, fortd), Some("create"));
}

#[test]
fn up_dry_run_shows_fix_perms_for_a_key() {
    let (root, fake) = installed();
    let path = root.0.path(TOKEN_PEPPER);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let d = run(&fake, &root, &dry(opts())).0.unwrap();
    assert_eq!(word(&d, Step::S09, TOKEN_PEPPER), Some("fix-perms"));
    fake.tick();
    let r = run(&fake, &root, &opts()).0.unwrap();
    assert_eq!(word(&r, Step::S09, TOKEN_PEPPER), Some("fix-perms"));
}

#[test]
fn up_dry_run_fails_on_a_different_tools_subnet() {
    // The `fort-tools` network exists on another subnet than the one resolved: the real run
    // fails at S08, and the dry run fails with the same message.
    let (root, fake) = installed();
    let mut net = fake.1.docker.network("fort-tools").unwrap();
    net.subnets = vec!["172.30.9.0/24".into()];
    fake.1.docker.with_network("fort-tools", net);
    let d = run(&fake, &root, &dry(opts())).0;
    let r = run(&fake, &root, &opts()).0;
    let (d, r) = (d.unwrap_err(), r.unwrap_err());
    assert_eq!(d.to_string(), r.to_string());
}

#[test]
fn up_dry_run_network_check_is_read_only_and_agrees_with_the_real_run() {
    // The dry run inspects the network once and never calls anything that could create it; a
    // network differing in any one respect fails it exactly as the real run fails.
    let (root, fake) = installed();
    let before = fake.1.docker.calls_of(DockerOp::InspectNetwork).len();
    run(&fake, &root, &dry(opts())).0.unwrap();
    let docker = &fake.1.docker;
    assert_eq!(docker.calls_of(DockerOp::InspectNetwork).len(), before + 1);
    assert!(
        docker.calls_of(DockerOp::CreateNetwork).len() <= 1,
        "created once, by the install"
    );
    let good = docker.network("fort-tools").unwrap();
    let edits: [(&str, Edit); 5] = [
        ("driver", |n| n.driver = "overlay".into()),
        ("subnet", |n| n.subnets = vec!["172.30.9.0/24".into()]),
        ("option", |n| {
            n.options
                .insert("com.docker.network.bridge.enable_icc".into(), "true".into());
        }),
        ("ipv6", |n| n.ipv6 = true),
        ("label", |n| n.labels.clear()),
    ];
    for (what, edit) in edits {
        let mut net = good.clone();
        edit(&mut net);
        docker.with_network("fort-tools", net);
        let created = docker.calls_of(DockerOp::CreateNetwork).len();
        let d = run(&fake, &root, &dry(opts())).0.unwrap_err();
        let r = run(&fake, &root, &opts()).0.unwrap_err();
        assert_eq!(d.to_string(), r.to_string(), "{what}");
        assert_eq!(
            docker.calls_of(DockerOp::CreateNetwork).len(),
            created,
            "{what}"
        );
    }
}

#[test]
fn up_dry_run_missing_leaf_restarts_only_fortd() {
    let (root, fake) = installed();
    fs::remove_file(root.0.path(GATE_TLS_CERT)).unwrap();
    fs::remove_file(root.0.path(GATE_TLS_KEY)).unwrap();
    let d = run(&fake, &root, &dry(opts())).0.unwrap();
    fake.tick();
    let r = run(&fake, &root, &opts()).0.unwrap();
    let svc = |rs: &[StepReport], step, unit: &str| word(rs, step, &format!("service {unit}"));
    assert_eq!(svc(&r, Step::S19, GATEWAY), Some("skip"));
    for (step, unit) in [(Step::S18, "fortd.service"), (Step::S19, GATEWAY)] {
        assert_eq!(svc(&d, step, unit), svc(&r, step, unit), "{unit}");
    }
}

fn images_dir(root: &Root) -> std::path::PathBuf {
    let dir = root.0.root.join("images");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("a.tar"), b"an image tarball").unwrap();
    dir
}

fn loaded(fake: &FakeSys, from: usize) -> bool {
    fake.cmds()
        .iter()
        .skip(from)
        .any(|c| c.program == bin::DOCKER && c.first_arg() == "load")
}

#[test]
fn up_images_dir_is_not_loaded_when_all_images_are_present() {
    let (root, fake) = installed();
    let o = UpOptions {
        images_dir: Some(images_dir(&root)),
        ..opts()
    };
    let n = fake.cmds().len();
    run(&fake, &root, &o).0.unwrap();
    assert!(
        !loaded(&fake, n),
        "docker load ran with every image present"
    );
}

#[test]
fn up_images_dir_is_loaded_when_one_is_missing() {
    // The fake Docker does not gain an image by `docker load`, so the run refuses after it.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let o = UpOptions {
        images_dir: Some(images_dir(&root)),
        ..opts()
    };
    let n = fake.cmds().len();
    let e = run(&fake, &root, &o).0.unwrap_err();
    assert!(e.to_string().contains("--images-dir"), "{e}");
    assert!(loaded(&fake, n), "docker load did not run");
}
