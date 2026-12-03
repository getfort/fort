//! The API address and tools subnet are resolved read-only before S01 checks them; a flag wins
//! over the record; a conflict blocks but an override keeps the value.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

use fake_sys::{FakeSys, Root, overrides, run};
use fort_cli::ops::prereq::CheckId;
use fort_cli::ops::sys::{STDOUT_LIMIT, SysError, bin};
use fort_cli::ops::up::{UpError, UpOptions};
use fort_config::install_record::{INSTALL_RECORD, InstallRecord};

const RECORD: &str = r#"{"fort_version":"0.1.0","openshell_version":"0.1.5",
"previous":{"fort_version":null,"openshell_version":null},"docker0_ip":"172.17.0.1",
"api_addr":"API","tools_subnet":"NET","firewall":"nftables","rendered":{},"held_packages":[],
"overrides":[],"updated_at":"2026-10-22T10:00:00.000Z"}"#;

fn root_with(api: &str, net: &str) -> Root {
    let root = Root::new();
    std::fs::create_dir_all(root.0.path("/var/lib/fort")).unwrap();
    let rec = RECORD.replace("API", api).replace("NET", net);
    std::fs::write(root.0.path(INSTALL_RECORD), rec).unwrap();
    root
}

/// Runs `up` and returns (exit code, output); 0 on success.
fn code(fake: &FakeSys, root: &Root, opts: &UpOptions) -> (u8, String) {
    let before = root.tree();
    let (r, out) = run(fake, root, opts);
    let code = r.as_ref().map_or_else(UpError::exit_code, |_| 0);
    if code != 0 {
        assert_eq!(root.tree(), before, "a failed run changed files");
        fake.assert_read_only();
    }
    (code, out)
}

fn dry(o: UpOptions) -> UpOptions {
    UpOptions { dry_run: true, ..o }
}

#[test]
fn up_effective_api_addr_blocks_before_changes() {
    let held = |a: &str| {
        FakeSys::fresh_ubuntu()
            .local_addr("eth1", "10.0.1.12")
            .listener(a, 7443, Some(200))
    };
    let flag = UpOptions {
        api_addr: Some("10.0.1.30".parse().unwrap()),
        ..fake_sys::bootstrap_options()
    };
    let foreign = |a: &str| FakeSys::fresh_ubuntu().listener(a, 7443, Some(200));
    let ss_big = || {
        let err = SysError::OutputTooLarge {
            program: bin::SS,
            limit: STDOUT_LIMIT,
        };
        FakeSys::fresh_ubuntu().fail_cmd(bin::SS, "-Hltnp", err)
    };
    #[rustfmt::skip]
    let rows: Vec<(&str, FakeSys, Root, UpOptions, u8, &str)> = vec![
        ("recorded", held("10.0.1.12"), root_with("10.0.1.12", "172.30.0.0/24"), fake_sys::bootstrap_options(), 3, "10.0.1.12:7443 is held"),
        ("default route", held("10.0.1.20"), Root::new(), fake_sys::bootstrap_options(), 3, "10.0.1.20:7443 is held"),
        ("flag wins", held("10.0.1.12").local_addr("eth2", "10.0.1.30"), root_with("10.0.1.12", "172.30.0.0/24"), dry(flag.clone()), 0, "S02 api_addr 10.0.1.30 (flag)"),
        ("gone", FakeSys::fresh_ubuntu(), root_with("10.0.1.12", "172.30.0.0/24"), fake_sys::bootstrap_options(), 3, "10.0.1.12 is not a local address"),
        ("gone, overridden", FakeSys::fresh_ubuntu(), root_with("10.0.1.12", "172.30.0.0/24"), dry(overrides(&["ports"])), 0, "S02 api_addr 10.0.1.12 (recorded)"),
        ("invalid recorded", held("10.0.1.20"), root_with("10.0.1.300", "172.30.0.0/24"), fake_sys::bootstrap_options(), 3, "invalid API address \"10.0.1.300\""),
        ("invalid recorded, flag wins", FakeSys::fresh_ubuntu(), root_with("10.0.1.300", "172.30.0.0/24"), dry(UpOptions { api_addr: Some("10.0.1.20".parse().unwrap()), ..fake_sys::bootstrap_options() }), 0, "S02 api_addr 10.0.1.20 (flag)"),
        ("no candidate", FakeSys::fresh_ubuntu().no_default_route(), Root::new(), fake_sys::bootstrap_options(), 3, "no default route"),
        ("no candidate, overridden", FakeSys::fresh_ubuntu().no_default_route(), Root::new(), dry(overrides(&["ports"])), 1, ""),
        ("ss too large", ss_big(), Root::new(), fake_sys::bootstrap_options(), 3, "/usr/bin/ss output larger than 1 MiB"),
        ("ss too large, overridden", ss_big(), Root::new(), dry(overrides(&["ports"])), 0, "(overridden)"),
        ("fortd's own pid", held("10.0.1.20").unit_pid("fortd.service", 200), Root::new(), dry(fake_sys::bootstrap_options()), 0, "S01 pass ports"),
        ("gateway's pid on fortd's port", held("10.0.1.20").unit_pid("openshell-gateway.service", 200), Root::new(), fake_sys::bootstrap_options(), 3, "outside fortd.service"),
        ("no pid", FakeSys::fresh_ubuntu().listener("10.0.1.20", 7443, None), Root::new(), fake_sys::bootstrap_options(), 3, "is held"),
        ("systemctl show fails", held("10.0.1.20").fail_cmd(bin::SYSTEMCTL, "show", SysError::Spawn { program: bin::SYSTEMCTL }), Root::new(), fake_sys::bootstrap_options(), 3, "systemctl could not be run"),
        ("wildcard v4", foreign("0.0.0.0"), Root::new(), fake_sys::bootstrap_options(), 3, "is held"),
        ("wildcard v6", foreign("[::]"), Root::new(), fake_sys::bootstrap_options(), 3, "is held"),
        ("v4-mapped", foreign("[::ffff:10.0.1.20]"), Root::new(), fake_sys::bootstrap_options(), 3, "is held"),
        ("other v4", foreign("10.0.1.99"), Root::new(), dry(fake_sys::bootstrap_options()), 0, "S01 pass ports"),
        ("other v6", foreign("[2001:db8::1]"), Root::new(), dry(fake_sys::bootstrap_options()), 0, "S01 pass ports"),
    ];
    for (name, fake, root, opts, want, text) in rows {
        let (got, out) = code(&fake, &root, &opts);
        assert_eq!(got, want, "{name}: {out}");
        assert!(out.contains(text), "{name}: {out}");
    }
}

#[test]
fn up_recorded_subnet_revalidated() {
    let rec = || root_with("10.0.1.20", "172.30.0.0/24");
    let other = || FakeSys::fresh_ubuntu().network("other", "172.30.0.0/16", false);
    #[rustfmt::skip]
    let rows: Vec<(&str, FakeSys, Root, UpOptions, u8, &str)> = vec![
        ("overlaps a network", other(), rec(), fake_sys::bootstrap_options(), 3, "now overlaps network other"),
        ("overlaps a route", FakeSys::fresh_ubuntu().route("172.30.0.0/24", "eth1"), rec(), fake_sys::bootstrap_options(), 3, "route 172.30.0.0/24 via eth1"),
        ("reused", FakeSys::fresh_ubuntu(), rec(), dry(fake_sys::bootstrap_options()), 0, "S02 tools_subnet 172.30.0.0/24 (recorded)"),
        ("network differs", FakeSys::fresh_ubuntu().network("fort-tools", "172.30.1.0/24", true), rec(), fake_sys::bootstrap_options(), 3, "fort-tools has 172.30.1.0/24, install.json records 172.30.0.0/24"),
        ("foreign fort-tools", FakeSys::fresh_ubuntu().network("fort-tools", "172.30.0.0/24", false), Root::new(), fake_sys::bootstrap_options(), 3, "not made by Fort"),
        ("foreign, overridden", FakeSys::fresh_ubuntu().network("fort-tools", "172.30.0.0/24", false), Root::new(), dry(overrides(&["subnet"])), 1, ""),
        ("fresh, default route present", FakeSys::fresh_ubuntu(), Root::new(), dry(fake_sys::bootstrap_options()), 0, "S02 tools_subnet 172.30.0.0/24 (default)"),
        ("fresh, first /24 taken", FakeSys::fresh_ubuntu().network("other", "172.30.0.0/24", false), Root::new(), dry(fake_sys::bootstrap_options()), 0, "S02 tools_subnet 172.30.1.0/24 (default)"),
        ("own bridge route", FakeSys::fresh_ubuntu().network("fort-tools", "172.30.0.0/24", true).route("172.30.0.0/24", "arc-tools0"), rec(), dry(fake_sys::bootstrap_options()), 0, "S02 tools_subnet 172.30.0.0/24 (existing network)"),
        ("broad VPN route", FakeSys::fresh_ubuntu().route("172.16.0.0/12", "tun0"), Root::new(), fake_sys::bootstrap_options(), 3, "no free /24"),
        ("invalid recorded subnet", FakeSys::fresh_ubuntu(), root_with("10.0.1.20", "172.30.1.1/24"), fake_sys::bootstrap_options(), 3, "invalid tools subnet \"172.30.1.1/24\""),
        ("invalid recorded subnet, overridden", FakeSys::fresh_ubuntu(), root_with("10.0.1.20", "172.30.1.1/24"), dry(overrides(&["subnet"])), 1, ""),
        ("routes unreadable", FakeSys::fresh_ubuntu().unreadable("/proc/net/route"), Root::new(), fake_sys::bootstrap_options(), 3, "cannot read routes"),
        ("routes unreadable, overridden", FakeSys::fresh_ubuntu().unreadable("/proc/net/route"), Root::new(), dry(UpOptions { api_addr: Some("10.0.1.20".parse().unwrap()), ..overrides(&["subnet"]) }), 0, "S02 tools_subnet 172.30.0.0/24 (default)"),
    ];
    for (name, fake, root, opts, want, text) in rows {
        let (got, out) = code(&fake, &root, &opts);
        assert_eq!(got, want, "{name}: {out}");
        assert!(out.contains(text), "{name}: {out}");
    }

    // The override path proceeds with the recorded value and records the override.
    let root = rec();
    let (r, out) = run(&other(), &root, &overrides(&["subnet"]));
    r.unwrap();
    assert!(
        out.contains("S02 tools_subnet 172.30.0.0/24 (recorded)"),
        "{out}"
    );
    let saved = InstallRecord::parse(&root.read(INSTALL_RECORD)).unwrap();
    assert_eq!(
        (saved.tools_subnet.as_str(), saved.overrides),
        ("172.30.0.0/24", vec!["subnet".to_owned()])
    );
    assert_eq!(CheckId::parse("subnet"), Some(CheckId::Subnet));
}
