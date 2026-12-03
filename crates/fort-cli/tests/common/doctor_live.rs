//! The live state of a healthy install for doctor's host checks (M15d): §A's listeners, the
//! units' pids, the gateway's environment, the sockets, the loaded `inet fort` table and no
//! pending upgrades. A test crate declares `doctor_host` (`common/doctor.rs`) and `fake_sys`.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(
    clippy::format_collect,
    clippy::format_push_string,
    reason = "scripted command output is clearest built with format!"
)]

use fort_cli::ops::sys::{FORT_PORTS, bin, lookup_user};
use fort_config::install_record::{INSTALL_RECORD, InstallRecord};

use fort_cli::ops::doctor::host::UNIX_LISTENERS_ARGS;

use crate::doctor_host::{Installed, ok};

/// fortd's Unix sockets at their default paths.
pub const SOCKETS: [&str; 3] = [
    "/run/fort/icp/validate.sock",
    "/run/fort/icp/audit.sock",
    "/run/fort/admin.sock",
];

/// `ss -Hlx` listing `paths` as listening.
pub fn unix_listening(paths: &[&str]) -> String {
    paths
        .iter()
        .enumerate()
        .map(|(i, p)| format!("u_str LISTEN 0      4096   {p} {} * 0\n", 1000 + i))
        .collect()
}

pub const GATEWAY_PID: u32 = 200;
pub const FORTD_PID: u32 = 100;

pub fn record(h: &Installed) -> InstallRecord {
    InstallRecord::parse(&h.root.read(INSTALL_RECORD)).unwrap()
}

/// The `ss` filter `listeners` passes.
pub fn ss_args() -> Vec<String> {
    let filter = FORT_PORTS
        .iter()
        .map(|p| format!("sport = :{p}"))
        .collect::<Vec<_>>()
        .join(" or ");
    vec!["-Hltnp".into(), format!("( {filter} )")]
}

pub fn ss(h: &Installed, rows: &[(String, u16, u32)]) {
    let text: String = rows
        .iter()
        .map(|(addr, port, pid)| {
            format!(
                "LISTEN 0      4096    {addr}:{port}     0.0.0.0:* users:((\"x\",pid={pid},fd=3))\n"
            )
        })
        .collect();
    let args = ss_args();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    h.answer(bin::SS, &args, ok(&text));
}

/// §A's listeners, held by fortd and the gateway.
pub fn table_a(h: &Installed) -> Vec<(String, u16, u32)> {
    let rec = record(h);
    let lo = "127.0.0.1".to_owned();
    vec![
        (rec.api_addr.clone(), 7443, FORTD_PID),
        (lo.clone(), 7444, FORTD_PID),
        (lo.clone(), 7417, FORTD_PID),
        (lo.clone(), 7449, FORTD_PID),
        (rec.docker0_ip, 7450, FORTD_PID),
        (lo.clone(), 17670, GATEWAY_PID),
        (lo.clone(), 17671, GATEWAY_PID),
        (lo, 17672, GATEWAY_PID),
    ]
}

/// The rendered `firewall.nft` as `nft list table inet fort` prints it: no comments, tabs,
/// blank lines between chains, sets in its own order and the numeric skuid.
pub fn nft_listing(h: &Installed) -> String {
    let rendered = h.root.read("/etc/fort/firewall.nft");
    let uid = lookup_user(h, "fort").unwrap().unwrap().uid;
    let mut out = String::new();
    let mut inside = false;
    for line in rendered.lines() {
        let t = line.trim();
        if t == "table inet fort {" {
            inside = true;
        }
        if !inside || t.starts_with('#') {
            continue;
        }
        let depth = line.len() - line.trim_start().len();
        let t = t
            .replace(
                "{ 7444, 7417, 7449, 7450, 17670, 17671, 17672 }",
                "{ 7417, 7444, 7449, 7450, 17670, 17671, 17672 }",
            )
            .replace("meta skuid != \"fort\"", &format!("meta skuid != {uid}"));
        if t.starts_with("chain") && !out.ends_with("{\n") {
            out.push('\n');
        }
        out += &format!("{}{t}\n", "\t".repeat(depth / 2));
    }
    out
}

/// fortd and the gateway running with their pids, telemetry off, §A's listeners, fortd's
/// sockets, the firewall loaded and no pending upgrade.
pub fn healthy(h: &Installed) {
    for (unit, pid) in [
        ("fortd.service", FORTD_PID),
        ("openshell-gateway.service", GATEWAY_PID),
    ] {
        h.answer(
            bin::SYSTEMCTL,
            &["show", "-p", "MainPID", "--value", unit],
            ok(&format!("{pid}\n")),
        );
    }
    h.host_file(
        &format!("/proc/{GATEWAY_PID}/environ"),
        Some("PATH=/usr/bin\0OPENSHELL_TELEMETRY_ENABLED=false\0"),
    );
    ss(h, &table_a(h));
    h.answer(bin::SS, &UNIX_LISTENERS_ARGS, ok(&unix_listening(&SOCKETS)));
    h.answer(
        bin::NFT,
        &["list", "table", "inet", "fort"],
        ok(&nft_listing(h)),
    );
    h.answer(
        bin::APT_GET,
        &["-s", "--ignore-hold", "upgrade"],
        ok("Reading package lists...\n0 upgraded, 0 newly installed\n"),
    );
}

pub fn healthy_host() -> Installed {
    let h = Installed::new();
    healthy(&h);
    h
}
