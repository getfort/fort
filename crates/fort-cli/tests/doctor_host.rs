//! `fort doctor`'s host checks on a host `fort up` installed (M15d, design/11 §3.6): D01, D04,
//! D05, D08, D13, D18 and D21, as root and not; D05 and D22 with the console (M22b).

#![allow(clippy::unwrap_used, clippy::panic)]
#![allow(
    clippy::format_collect,
    clippy::format_push_string,
    clippy::too_many_lines,
    reason = "scripted command output is clearest built with format!; one scenario per check group"
)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

#[path = "common/doctor.rs"]
mod doctor_host;

#[path = "common/doctor_live.rs"]
mod live;

use doctor_host::{Installed, exit, no_match, ok};
use fort_cli::cmd::ops::Firewall;
use fort_cli::ops::doctor::journal;
use fort_cli::ops::doctor::{Check, FORTD_TOML, Level, Report};
use fort_cli::ops::render_files::fortd_toml;
use fort_cli::ops::sys::bin;
use fort_cli::ops::up::UpOptions;
use fort_config::DaemonConfig;
use fort_config::auth::OidcIssuer;
use live::{FORTD_PID, GATEWAY_PID, healthy, healthy_host, nft_listing, record, ss, table_a};

fn row<'a>(r: &'a Report, id: &str) -> &'a Check {
    r.checks.iter().find(|c| c.id == id).unwrap()
}

fn doctor(h: &Installed) -> Report {
    h.doctor(Err("no fortd".into()), Err("no store".into()), false)
}

#[test]
fn doctor_host_checks() {
    let h = healthy_host();
    let r = doctor(&h);
    for id in ["D01", "D04", "D05", "D08", "D13", "D18", "D21"] {
        assert_eq!(row(&r, id).result, Level::Ok, "{:?}", row(&r, id));
    }

    // D04: more than three restarts in the last hour warn; an inactive unit fails.
    let journal: String =
        "systemd[1]: fortd.service: Scheduled restart job, restart counter is at 1.\n".repeat(4);
    let args = journal::query("fortd.service", "Scheduled restart job");
    h.answer(bin::JOURNALCTL, &args, ok(&journal));
    assert_eq!(row(&doctor(&h), "D04").result, Level::Warn);
    h.answer(
        bin::SYSTEMCTL,
        &["is-active", "fortd.service"],
        exit(3, "inactive\n"),
    );
    let d04 = doctor(&h);
    assert_eq!(row(&d04, "D04").result, Level::Fail);
    assert!(row(&d04, "D04").detail.contains("fortd.service"));
    h.answer(
        bin::SYSTEMCTL,
        &["is-active", "fortd.service"],
        ok("active\n"),
    );

    // D05: anything on a wildcard address fails, and so does a missing listener.
    let mut rows = table_a(&h);
    rows.push(("0.0.0.0".into(), 7444, FORTD_PID));
    ss(&h, &rows);
    let d05 = doctor(&h);
    assert_eq!(row(&d05, "D05").result, Level::Fail);
    assert!(
        row(&d05, "D05").detail.contains("0.0.0.0"),
        "{:?}",
        row(&d05, "D05")
    );
    ss(&h, &table_a(&h)[1..]);
    assert_eq!(row(&doctor(&h), "D05").result, Level::Fail);
    ss(&h, &table_a(&h));

    // D08: the gateway running with telemetry on fails (OPS-002).
    let environ = format!("/proc/{GATEWAY_PID}/environ");
    h.host_file(&environ, Some("OPENSHELL_TELEMETRY_ENABLED=true\0"));
    assert_eq!(row(&doctor(&h), "D08").result, Level::Fail);
    h.host_file(&environ, Some("OPENSHELL_TELEMETRY_ENABLED=false\0"));

    // D18: systemd-timesyncd warns; an unsynchronised clock warns.
    h.answer(
        bin::SYSTEMCTL,
        &["is-active", "systemd-timesyncd.service"],
        ok("active\n"),
    );
    assert_eq!(row(&doctor(&h), "D18").result, Level::Warn);
    let ntp = ["show", "-p", "NTPSynchronized", "--value"];
    h.answer(bin::TIMEDATECTL, &ntp, ok("no\n"));
    assert_eq!(row(&doctor(&h), "D18").result, Level::Warn);

    // D21: a held package with an upgrade from a -security pocket warns.
    let held = record(&h).held_packages;
    assert!(!held.is_empty(), "fort up holds the Docker packages");
    let inst = format!(
        "Inst {} [28.1.0-1] (28.1.1-1 Docker:noble/noble-security [amd64])\n",
        held[0]
    );
    h.answer(bin::APT_GET, &["-s", "--ignore-hold", "upgrade"], ok(&inst));
    let d21 = doctor(&h);
    assert_eq!(row(&d21, "D21").result, Level::Warn);
    assert!(
        row(&d21, "D21").detail.contains("(security)"),
        "{:?}",
        row(&d21, "D21")
    );
}

#[test]
fn doctor_d13_firewall() {
    let h = healthy_host();
    assert_eq!(row(&doctor(&h), "D13").result, Level::Ok);

    // A changed rule fails.
    let changed = nft_listing(&h).replacen(
        "ct state established,related accept",
        "ct state established accept",
        1,
    );
    h.answer(bin::NFT, &["list", "table", "inet", "fort"], ok(&changed));
    let r = doctor(&h);
    assert_eq!(row(&r, "D13").result, Level::Fail, "{:?}", row(&r, "D13"));

    // The table not loaded fails.
    h.answer(bin::NFT, &["list", "table", "inet", "fort"], exit(1, ""));
    assert_eq!(row(&doctor(&h), "D13").result, Level::Fail);

    // An install with `--firewall none` warns.
    let none = Installed::with(&UpOptions {
        firewall: Some(Firewall::None),
        ..fake_sys::bootstrap_options()
    });
    healthy(&none);
    assert_eq!(row(&doctor(&none), "D13").result, Level::Warn);
}

#[test]
fn doctor_non_root_skips_host() {
    let h = healthy_host();
    h.as_uid(1000);
    let r = doctor(&h);
    assert_eq!(row(&r, "D08").result, Level::Skip);
    assert_eq!(row(&r, "D13").result, Level::Skip);
    let d04 = row(&r, "D04");
    assert_eq!(d04.result, Level::Ok, "{d04:?}");
    assert!(d04.detail.contains("need root"), "{d04:?}");
    assert!(
        !h.cmds()
            .iter()
            .any(|c| c.program == bin::JOURNALCTL || c.program == bin::NFT),
        "a non-root run reads no journal and no ruleset"
    );
}

/// D05 counts a Unix socket only while something listens on it: a regular file or a socket
/// whose process exited (on disk, but not in `ss -Hlx`) fails.
#[test]
fn doctor_d05_unix_sockets() {
    use fort_cli::ops::doctor::host::UNIX_LISTENERS_ARGS;

    let h = healthy_host();
    assert_eq!(row(&doctor(&h), "D05").result, Level::Ok);

    // admin.sock is a stale file: present on disk, not listening.
    let stale = h.root.0.path("/run/fort/admin.sock");
    std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
    std::fs::write(&stale, "").unwrap();
    h.answer(
        bin::SS,
        &UNIX_LISTENERS_ARGS,
        ok(&live::unix_listening(&live::SOCKETS[..2])),
    );
    let d05 = doctor(&h);
    let d05 = row(&d05, "D05");
    assert_eq!(d05.result, Level::Fail, "{d05:?}");
    assert!(
        d05.detail.contains("not listening: /run/fort/admin.sock"),
        "{d05:?}"
    );
}

/// Rewrites `fortd.toml` with an OIDC issuer (the console needs one) and `edit` applied.
fn console_config(h: &Installed, edit: impl FnOnce(&mut DaemonConfig)) {
    let path = h.root.0.path(FORTD_TOML);
    let mut cfg = fort_config::load(&path).unwrap();
    if cfg.auth.oidc.issuers.is_empty() {
        let issuer: OidcIssuer = toml::from_str(
            "name = \"corp\"\nissuer = \"https://idp.example\"\nclient_id = \"fort\"\ndefault = true\n",
        )
        .unwrap();
        cfg.auth.oidc.issuers.push(issuer);
    }
    edit(&mut cfg);
    std::fs::write(&path, fortd_toml(&cfg).unwrap()).unwrap();
    assert!(
        fort_config::load(&path).is_ok(),
        "the edited fortd.toml loads"
    );
}

/// The host listens on port 7451 at `addrs` (`ss` lists them in its own form, `[::1]`).
fn console_listening(h: &Installed, addrs: &[&str]) {
    let text: String = addrs
        .iter()
        .map(|a| format!("LISTEN 0      4096    {a}:7451     0.0.0.0:* users:((\"x\",pid={FORTD_PID},fd=9))\n"))
        .collect();
    h.answer(bin::SS, &["-Hltnp", "( sport = :7451 )"], ok(&text));
}

/// D05 knows the enabled console's listener, IPv4 or IPv6; a stray listener on its port still
/// fails while it is disabled, and a wildcard one fails ARC-007 (design/17 §2.3).
#[test]
fn doctor_report_console_enabled() {
    let h = healthy_host();
    console_ipv4(&h);
    console_ipv6(&h);
    console_disabled(&h);
}

fn d05(h: &Installed) -> Check {
    row(&doctor(h), "D05").clone()
}

fn console_ipv4(h: &Installed) {
    // Enabled on 127.0.0.1:7451 and listening there: ok, named in the detail.
    console_config(h, |c| c.console.enabled = true);
    console_listening(h, &["127.0.0.1"]);
    let r = d05(h);
    assert_eq!(r.result, Level::Ok, "{r:?}");
    assert!(r.detail.contains("7451@127.0.0.1 console"), "{r:?}");
    // Enabled and not listening fails.
    console_listening(h, &[]);
    let r = d05(h);
    assert_eq!(r.result, Level::Fail, "{r:?}");
    assert!(r.detail.contains("not listening: 127.0.0.1:7451"), "{r:?}");
    // A wildcard listener on the console's port fails ARC-007, IPv6 or IPv4.
    for wild in ["[::]", "*"] {
        console_listening(h, &[wild]);
        let r = d05(h);
        assert_eq!(r.result, Level::Fail, "{r:?}");
        assert!(r.detail.contains("(ARC-007)"), "{r:?}");
    }
}

fn console_ipv6(h: &Installed) {
    // Enabled on [::1]:7451: a native IPv6 listener matches; the IPv4 loopback does not.
    console_config(h, |c| c.console.listen = "[::1]:7451".parse().unwrap());
    console_listening(h, &["[::1]"]);
    let r = d05(h);
    assert_eq!(r.result, Level::Ok, "{r:?}");
    assert!(r.detail.contains("7451@::1 console"), "{r:?}");
    console_listening(h, &["127.0.0.1"]);
    let r = d05(h);
    assert_eq!(r.result, Level::Fail, "{r:?}");
    assert!(
        r.detail.contains("unexpected listeners: 127.0.0.1:7451"),
        "{r:?}"
    );

    // An IPv4-mapped listener still matches its §A entry.
    let mut rows = table_a(h);
    rows.get_mut(1).unwrap().0 = "[::ffff:127.0.0.1]".into();
    ss(h, &rows);
    console_listening(h, &["[::1]"]);
    assert_eq!(d05(h).result, Level::Ok, "{:?}", d05(h));
    ss(h, &table_a(h));
}

fn console_disabled(h: &Installed) {
    // Disabled with a stray listener on 7451: unexpected, as before; D22 is info.
    console_config(h, |c| {
        c.console.enabled = false;
        c.console.listen = "127.0.0.1:7451".parse().unwrap();
    });
    console_listening(h, &["127.0.0.1"]);
    let r = doctor(h);
    let d = row(&r, "D05");
    assert_eq!(d.result, Level::Fail, "{d:?}");
    assert!(
        d.detail.contains("unexpected listeners: 127.0.0.1:7451"),
        "{d:?}"
    );
    assert_eq!(row(&r, "D22").result, Level::Info);
    assert_eq!(row(&r, "D22").detail, "disabled");
    console_listening(h, &[]);
    let r = d05(h);
    assert_eq!(r.result, Level::Ok, "{r:?}");
    assert!(!r.detail.contains("console"), "{r:?}");
}

/// D22's certificate read: unreadable is `skip` when not root, `fail` as root.
#[test]
fn doctor_d22_tls_cert_unreadable() {
    let h = healthy_host();
    console_config(&h, |c| {
        c.console.enabled = true;
        c.console.public_url = "https://console.example:7451".into();
        c.console.tls_cert = Some("/etc/fort/console/missing.crt".into());
        c.console.tls_key = Some("/etc/fort/console/missing.key".into());
    });
    let d22 = row(&doctor(&h), "D22").clone();
    assert_eq!(d22.result, Level::Fail, "{d22:?}");
    assert!(d22.detail.contains("missing.crt cannot be read"), "{d22:?}");
    h.as_uid(1000);
    assert_eq!(row(&doctor(&h), "D22").result, Level::Skip);
}

/// D04 reads a bounded query, not a unit's whole hour (SPA-618): the restart lines only, the
/// newest 2,000, message text only, and the runner keeps only those lines. A read it cannot
/// make fails the check with a reason, and an empty answer is not a failure.
#[test]
fn doctor_d04_reads_only_the_restart_lines() {
    // contract: OPS-011 (a check that cannot read its evidence fails, so doctor exits 1)
    let h = healthy_host();
    let before = h.cmds().len();
    assert_eq!(row(&doctor(&h), "D04").result, Level::Ok);
    let asked: Vec<_> = h.cmds()[before..]
        .iter()
        .filter(|c| {
            c.program == bin::JOURNALCTL && c.args.contains(&"Scheduled restart job".to_owned())
        })
        .cloned()
        .collect();
    let units = [
        "fort-firewall.service",
        "fortd.service",
        "openshell-gateway.service",
    ];
    assert_eq!(asked.len(), units.len(), "one query per unit");
    for (c, unit) in asked.iter().zip(units) {
        let a: Vec<&str> = c.args.iter().map(String::as_str).collect();
        assert_eq!(a, journal::query(unit, "Scheduled restart job"), "{unit}");
        for flag in ["--since", "--grep", "--lines", "--output"] {
            assert!(a.contains(&flag), "{unit}: {flag}");
        }
        assert_eq!(
            c.keep,
            ["Scheduled restart job"],
            "{unit}: the runner keeps those lines"
        );
    }

    // Nothing matched: `--grep` exits 1 with nothing on stdout or stderr. Not a failure.
    let q = journal::query("fortd.service", "Scheduled restart job");
    h.answer(bin::JOURNALCTL, &q, no_match());
    assert_eq!(row(&doctor(&h), "D04").result, Level::Ok);
    // Anything else fails the check and says why, after each answer: output with exit 1, exit 1
    // with a reason on stderr and nothing on stdout (journalctl exits 1 for every failure, and
    // the runner's filter can empty the stdout of a failed run), and any other status.
    for (answer, what) in [
        (exit(1, "partial"), "exit 1 with output"),
        (exit(1, ""), "exit 1 with stderr only"),
        (exit(2, ""), "exit 2"),
    ] {
        h.answer(bin::JOURNALCTL, &q, answer);
        let d04 = doctor(&h);
        let d04 = row(&d04, "D04");
        assert_eq!(d04.result, Level::Fail, "{what}: {d04:?}");
        assert!(
            d04.detail.contains("cannot read fortd.service's journal"),
            "{what}: {d04:?}"
        );
    }
}

/// The other host-sized reads are filtered the same way (SPA-618): D05 reads only the lines of
/// the three sockets it checks out of every listening Unix socket on the host, and D21 only the
/// held packages' `Inst` lines out of every pending upgrade.
#[test]
fn doctor_d05_d21_read_only_the_lines_they_need() {
    let h = healthy_host();
    let before = h.cmds().len();
    let _ = doctor(&h);
    let cmds = h.cmds()[before..].to_vec();
    let find = |program: &str, first: &str| {
        cmds.iter()
            .find(|c| c.program == program && c.first_arg() == first)
            .cloned()
            .unwrap_or_else(|| panic!("{program} {first} was not run"))
    };
    let ss = find(bin::SS, "-Hlx");
    assert_eq!(
        ss.keep,
        [
            "/run/fort/icp/validate.sock",
            "/run/fort/icp/audit.sock",
            "/run/fort/admin.sock"
        ]
    );
    let held = record(&h).held_packages;
    let apt = find(bin::APT_GET, "-s");
    let want: Vec<String> = held.iter().map(|p| format!("Inst {p} ")).collect();
    assert_eq!(apt.keep, want);
}
