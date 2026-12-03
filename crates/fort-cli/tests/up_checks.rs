//! The S01 checks one by one, the parsers behind them, a second run, and the `--dry-run` plan.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

use fake_sys::{FakeSys, Root, run};
use fort_cli::ops::fsops::Change;
use fort_cli::ops::prereq::{
    CheckId, Effective, HostFacts, Outcome, Resolved, Source, check_all, gather,
};
use fort_cli::ops::prereq::{Ipv4Net, parse_listeners, parse_routes};
use fort_cli::ops::sys::bin;
use fort_cli::ops::up::UpOptions;

fn eff() -> Effective {
    Effective {
        api_addr: Resolved {
            value: Some(("10.0.1.20".parse().unwrap(), Source::DefaultRoute)),
            conflict: None,
        },
        tools_subnet: Resolved {
            value: Some((Ipv4Net::parse("172.30.0.0/24").unwrap(), Source::Default)),
            conflict: None,
        },
        console_listen: None,
        firewall: fort_config::install_record::FirewallMode::Nftables,
    }
}

fn outcome(f: &HostFacts, id: CheckId) -> Outcome {
    check_all(f, &eff())
        .into_iter()
        .find(|c| c.id == id)
        .unwrap()
        .outcome
}

#[test]
#[allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::type_complexity,
    reason = "one row per check"
)]
fn prereq_parsers() {
    let good = gather(&FakeSys::fresh_ubuntu());
    for c in check_all(&good, &eff()) {
        assert_eq!(c.outcome, Outcome::Pass, "{:?}", c.id);
    }
    let s = |t: &str| Ok(t.to_owned());
    let fails: Vec<(CheckId, Box<dyn Fn(&mut HostFacts)>)> = vec![
        (
            CheckId::Os,
            Box::new(|f| f.os_release = s("ID=debian\nVERSION_ID=\"12\"\n")),
        ),
        (CheckId::Arch, Box::new(|f| f.uname_m = s("armv7l"))),
        (
            CheckId::Systemd,
            Box::new(|f| f.systemd_version = s("systemd 249 (249.11)")),
        ),
        (CheckId::Systemd, Box::new(|f| f.run_systemd = false)),
        (
            CheckId::Kernel,
            Box::new(|f| f.osrelease = s("6.1.0-13-amd64")),
        ),
        (
            CheckId::Landlock,
            Box::new(|f| f.lsm = s("lockdown,capability,yama")),
        ),
        (CheckId::Landlock, Box::new(|f| f.osrelease = s("6.1.0"))),
        (CheckId::Cgroup2, Box::new(|f| f.cgroup2 = false)),
        (
            CheckId::Docker,
            Box::new(|f| {
                f.docker_info =
                    s(r#"{"ServerVersion":"27.5.1","CgroupVersion":"2","Driver":"overlay2"}"#);
            }),
        ),
        (
            CheckId::Docker,
            Box::new(|f| {
                f.docker_info =
                    s(r#"{"ServerVersion":"28.1.1","CgroupVersion":"1","Driver":"overlay2"}"#);
            }),
        ),
        (
            CheckId::Docker,
            Box::new(|f| {
                f.docker_info =
                    s(r#"{"ServerVersion":"28.1.1","CgroupVersion":"2","Driver":"btrfs"}"#);
            }),
        ),
        (CheckId::Docker0, Box::new(|f| f.docker0_up = Ok(false))),
        (CheckId::Glibc, Box::new(|f| f.glibc = s("glibc 2.27"))),
        (
            CheckId::Disk,
            Box::new(|f| f.disk = Ok(vec![5 << 30, 50 << 30])),
        ),
        (
            CheckId::Disk,
            Box::new(|f| f.disk = Err("df timed out".into())),
        ),
    ];
    for (id, edit) in fails {
        let mut f = good.clone();
        edit(&mut f);
        assert!(matches!(outcome(&f, id), Outcome::Fail(_)), "{id:?}");
    }
    let mut f = good.clone();
    f.timedatectl = s("no");
    assert!(matches!(outcome(&f, CheckId::Time), Outcome::Warn(_)));
    f.apparmor = s("1");
    assert!(matches!(outcome(&f, CheckId::Apparmor), Outcome::Warn(_)));

    // `/proc/net/route`: the default route is kept as /0, a down route is skipped, a
    // non-contiguous mask refuses.
    let head = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n";
    let routes = parse_routes(&format!(
        "{head}eth0\t00000000\t0101000A\t0003\t0\t0\t100\t00000000\neth1\t0000A8C0\t00000000\t0000\t0\t0\t0\t00FFFFFF\n"
    ))
    .unwrap();
    assert_eq!(routes.len(), 1);
    assert!(routes[0].is_default());
    assert_eq!(
        parse_routes(&format!(
            "{head}eth0\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FF00FF\n"
        )),
        None
    );
    let l = parse_listeners("LISTEN 0 4096 *:7443 *:*\nLISTEN 0 4096 [::ffff:10.0.1.20]:7444 [::]:* users:((\"a\",pid=7,fd=3))\n").unwrap();
    assert_eq!(
        (l[0].addr.to_string(), l[0].pids.len()),
        ("0.0.0.0".into(), 0)
    );
    assert_eq!((l[1].port, l[1].pids.clone()), (7444, vec![7]));

    // A second run changes nothing.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &fake_sys::bootstrap_options()).0.unwrap();
    let before = fake.mutating().len();
    let reports = run(&fake, &root, &fake_sys::bootstrap_options()).0.unwrap();
    assert_eq!(fake.mutating().len(), before);
    assert!(
        fake.cmds()
            .iter()
            .all(|c| c.program != bin::USERADD || before > 0)
    );
    for r in &reports {
        assert!(r.all_skip(), "{r:?}");
        assert!(r.items.iter().all(|i| i.change == Change::Skip));
    }
}

#[test]
fn up_dry_run_snapshot() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let before = root.tree();
    let (r, out) = run(
        &fake,
        &root,
        &UpOptions {
            dry_run: true,
            ..fake_sys::bootstrap_options()
        },
    );
    r.unwrap();
    assert!(fake.mutating().is_empty());
    fake.assert_read_only();
    assert_eq!(root.tree(), before);
    insta::assert_snapshot!(out);
}
