//! `fort up` console flags on the scripted host (SPA-395): the section is rendered, recorded
//! (paths, never bytes), kept on a rerun, turned off by `--no-console`, probed as `fortd` would
//! open the files, and its listen address is checked against the host's ports.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/console_host.rs"]
mod console_host;
#[path = "common/fake_sys.rs"]
mod fake_sys;

use std::fmt::Write as _;
use std::fs;

use console_host::{
    CERT, KEY, SECRET, TOML, cli, console, installed, installed_on, probes_since, record, refused,
    with, with_console, word,
};
use fake_sys::{FakeSys, run};
use fort_cli::ops::render_files::{fortd_sandbox, fortd_service};
use fort_cli::ops::sys::bin;
use fort_cli::ops::up::{ConsoleFlags, Step, UpOptions};
use fort_config::DaemonConfig;
use fort_config::install_record::INSTALL_RECORD;

#[test]
fn up_console_flags_render_the_console_section() {
    let (root, fake) = installed();
    let reports = run(&fake, &root, &with(console())).0.unwrap();
    let toml = root.read(TOML);
    let section = &toml[toml.find("[console]").unwrap()..];
    for want in [
        "enabled = true",
        "listen = \"10.0.1.20:7451\"",
        "public_url = \"https://app.example.test\"",
        "tls_cert = \"/etc/fort/console.pem\"",
        "tls_key = \"/etc/fort/console.key\"",
        "environment_name = \"demo\"",
        "client_id = \"console\"",
        "client_secret_file = \"/etc/fort/secrets/console.secret\"",
    ] {
        assert!(section.contains(want), "{want}: {section}");
    }
    assert_eq!(word(&reports, Step::S13, TOML), Some("update"));
    let c = record(&root).inputs.unwrap().console.unwrap();
    assert_eq!(c.listen.to_string(), "10.0.1.20:7451");
    assert_eq!(c.tls_key.unwrap().to_str(), Some(KEY));
}

#[test]
fn up_console_flags_are_kept_on_a_plain_rerun() {
    let (root, fake) = with_console();
    let reports = run(&fake, &root, &UpOptions::default()).0.unwrap();
    for r in &reports {
        assert!(r.all_skip(), "{r:?}");
    }
    assert!(root.read(TOML).contains("listen = \"10.0.1.20:7451\""));
    assert!(record(&root).inputs.unwrap().console.is_some());
}

#[test]
fn up_no_console_turns_it_off_and_clears_the_record() {
    let (root, fake) = with_console();
    let off = with(ConsoleFlags {
        enable: Some(false),
        ..ConsoleFlags::default()
    });
    run(&fake, &root, &off).0.unwrap();
    let toml = root.read(TOML);
    assert!(toml[toml.find("[console]").unwrap()..].starts_with("[console]\nenabled = false"));
    assert!(record(&root).inputs.unwrap().console.is_none());
}

#[test]
fn up_console_record_keeps_paths_never_secret_bytes() {
    let (root, fake) = installed();
    let (_, first) = run(&fake, &root, &with(console()));
    fake.tick();
    let (_, second) = run(&fake, &root, &UpOptions::default());
    let record = root.read(INSTALL_RECORD);
    assert!(record.contains(SECRET) && record.contains(KEY), "{record}");
    for (what, text) in [
        ("install.json", &record),
        ("output", &first),
        ("rerun", &second),
    ] {
        assert!(!text.contains("DISTINCTIVE"), "{what} holds secret bytes");
    }
}

#[test]
fn up_console_probe_argv_matches_the_fortd_unit() {
    let (root, fake) = installed();
    let n = fake.cmds().len();
    run(&fake, &root, &with(console())).0.unwrap();
    let cfg = DaemonConfig::default();
    let unit = fortd_service(&cfg);
    let sandbox = fortd_sandbox(&cfg);
    let keys: Vec<&str> = sandbox.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "SupplementaryGroups",
            "ProtectHome",
            "PrivateTmp",
            "ProtectSystem",
            "ReadOnlyPaths",
            "NoNewPrivileges"
        ]
    );
    for (k, v) in &sandbox {
        assert!(
            unit.lines().any(|l| l == format!("{k}={v}")),
            "{k}={v} is not in the unit"
        );
    }
    let probes = probes_since(&fake, n);
    let paths: Vec<&str> = probes
        .iter()
        .map(|c| c.args.last().unwrap().as_str())
        .collect();
    assert_eq!(paths, [CERT, KEY, SECRET]);
    let mut want: Vec<String> = [
        "--wait",
        "--pipe",
        "--quiet",
        "--collect",
        "--uid=fort",
        "--gid=fort",
    ]
    .map(String::from)
    .into();
    for (k, v) in &sandbox {
        want.extend(["-p".into(), format!("{k}={v}")]);
    }
    want.extend(["--".into(), bin::TEST.into(), "-r".into()]);
    for (probe, path) in probes.iter().zip([CERT, KEY, SECRET]) {
        let mut argv = want.clone();
        argv.push(path.into());
        assert_eq!(probe.args, argv);
        assert_eq!(probe.program, bin::SYSTEMD_RUN);
    }
}

#[test]
fn up_console_probe_is_not_run_without_console_flags() {
    let (root, fake) = installed();
    let n = fake.cmds().len();
    run(&fake, &root, &UpOptions::default()).0.unwrap();
    assert!(probes_since(&fake, n).is_empty());
}

#[test]
fn up_console_files_that_pass_the_probe_are_accepted() {
    let (root, fake) = installed();
    run(&fake, &root, &with(console())).0.unwrap();
    assert!(root.read(TOML).contains("enabled = true"));
}

fn ss_filters(fake: &FakeSys, from: usize) -> Vec<String> {
    fake.cmds()
        .into_iter()
        .skip(from)
        .filter(|c| c.program == bin::SS && c.args.iter().any(|a| a.contains("sport")))
        .map(|c| c.args.join(" "))
        .collect()
}

#[test]
fn up_console_ss_filter_includes_the_console_port() {
    let (root, fake) = installed();
    let n = fake.cmds().len();
    run(&fake, &root, &UpOptions::default()).0.unwrap();
    assert!(ss_filters(&fake, n).iter().all(|f| !f.contains(":7451")));
    fake.tick();
    let n = fake.cmds().len();
    run(&fake, &root, &with(console())).0.unwrap();
    assert!(
        ss_filters(&fake, n)
            .iter()
            .any(|f| f.contains("sport = :7451"))
    );
    fake.tick();
    let n = fake.cmds().len();
    let custom = with(ConsoleFlags {
        listen: Some("10.0.1.20:7461".parse().unwrap()),
        ..ConsoleFlags::default()
    });
    run(&fake, &root, &custom).0.unwrap();
    assert!(
        ss_filters(&fake, n)
            .iter()
            .any(|f| f.contains("sport = :7461"))
    );
}

fn custom_port() -> UpOptions {
    with(ConsoleFlags {
        listen: Some("10.0.1.20:7461".parse().unwrap()),
        ..console()
    })
}

#[test]
fn up_console_listen_on_a_gateway_port_is_refused() {
    let (root, fake) = installed();
    let o = with(ConsoleFlags {
        listen: Some("127.0.0.1:17670".parse().unwrap()),
        tls_cert: None,
        tls_key: None,
        ..console()
    });
    refused(&fake, &root, &o, 3);
}

#[test]
fn up_console_listen_held_by_another_process_is_refused() {
    let (root, fake) = installed_on(FakeSys::fresh_ubuntu().listener("10.0.1.20", 7461, Some(999)));
    let msg = refused(&fake, &root, &custom_port(), 3);
    assert!(msg.contains("ports"), "{msg}");
}

#[test]
fn up_console_listen_held_by_fortd_on_a_rerun_is_allowed() {
    let fake = FakeSys::fresh_ubuntu()
        .listener("10.0.1.20", 7461, Some(4242))
        .unit_pid("fortd.service", 4242);
    let (root, fake) = installed_on(fake);
    run(&fake, &root, &custom_port()).0.unwrap();
}

#[test]
fn up_console_flag_overrides_one_field_of_a_recorded_console() {
    let (root, fake) = with_console();
    let o = cli(&["--console-environment-name", "staging"]).unwrap();
    run(&fake, &root, &o).0.unwrap();
    let c = record(&root).inputs.unwrap().console.unwrap();
    assert_eq!(c.environment_name.as_deref(), Some("staging"));
    assert_eq!(c.listen.to_string(), "10.0.1.20:7451");
    assert!(root.read(TOML).contains("environment_name = \"staging\""));
}

#[test]
fn up_console_flags_need_console() {
    let (root, fake) = installed();
    assert!(cli(&["--console", "--no-console"]).is_err());
    let o = cli(&["--console-environment-name", "x"]).unwrap();
    let msg = refused(&fake, &root, &o, 2);
    assert!(msg.contains("--console"), "{msg}");
}

#[test]
fn up_console_non_loopback_without_tls_is_refused_before_any_change() {
    let (root, fake) = installed();
    let o = with(ConsoleFlags {
        tls_cert: None,
        tls_key: None,
        ..console()
    });
    refused(&fake, &root, &o, 2);
    let half = with(ConsoleFlags {
        tls_key: None,
        ..console()
    });
    refused(&fake, &root, &half, 2);
}

#[test]
fn up_console_listen_clash_with_the_defaulted_api_address_is_refused() {
    // The API listens on the default-route address (10.0.1.20) at 7443 unless told otherwise.
    let clash = with(ConsoleFlags {
        listen: Some("10.0.1.20:7443".parse().unwrap()),
        ..console()
    });
    let (root, fake) = installed_on(FakeSys::fresh_ubuntu().local_addr("eth0", "10.0.1.30"));
    refused(&fake, &root, &clash, 2);
    let moved = UpOptions {
        api_addr: Some("10.0.1.30".parse().unwrap()),
        ..clash
    };
    run(&fake, &root, &moved).0.unwrap();
}

#[test]
fn up_dry_run_shows_the_console_change() {
    let (root, fake) = installed();
    let before = root.read(TOML);
    let n = fake.cmds().len();
    let dry = UpOptions {
        dry_run: true,
        ..with(console())
    };
    let d = run(&fake, &root, &dry).0.unwrap();
    assert_eq!(word(&d, Step::S13, TOML), Some("update"));
    assert_eq!(root.read(TOML), before, "the dry run wrote");
    assert!(probes_since(&fake, n).is_empty(), "the dry run probed");
    fake.tick();
    let r = run(&fake, &root, &with(console())).0.unwrap();
    for (step, path) in [
        (Step::S13, TOML),
        (Step::S04, INSTALL_RECORD),
        (Step::S24, INSTALL_RECORD),
    ] {
        assert_eq!(word(&d, step, path), word(&r, step, path), "{path}");
    }
}

#[test]
fn up_console_hand_edit_is_drift() {
    use sha2::{Digest, Sha256};
    let (root, _fake) = with_console();
    let hash = |text: &str| {
        let hex = Sha256::digest(text.as_bytes())
            .iter()
            .fold(String::new(), |mut acc, b| {
                let _ = write!(acc, "{b:02x}");
                acc
            });
        format!("sha256:{hex}")
    };
    let recorded = record(&root).rendered[TOML].clone();
    assert_eq!(hash(&root.read(TOML)), recorded);
    let text = root.read(TOML);
    fs::write(root.0.path(TOML), text.replace("demo", "hand-edited")).unwrap();
    assert_ne!(
        hash(&root.read(TOML)),
        recorded,
        "D07 hashes the whole file"
    );
}

#[test]
fn up_console_ipv4_mapped_addresses_are_canonicalised() {
    // `[::ffff:127.0.0.1]` is 127.0.0.1: it clashes with the gateway's port and with a listener
    // on the IPv4 address, as `fort-config`'s own check reads it.
    let plain = |listen: &str| {
        with(ConsoleFlags {
            listen: Some(listen.parse().unwrap()),
            tls_cert: None,
            tls_key: None,
            ..console()
        })
    };
    let (root, fake) = installed();
    refused(&fake, &root, &plain("[::ffff:127.0.0.1]:17670"), 3);
    let (root, fake) = installed_on(FakeSys::fresh_ubuntu().listener("127.0.0.1", 7461, Some(999)));
    refused(&fake, &root, &plain("[::ffff:127.0.0.1]:7461"), 3);
}
