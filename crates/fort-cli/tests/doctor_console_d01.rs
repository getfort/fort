//! `fort doctor` D01 and the console's port (SPA-395): the prerequisites are re-run with the
//! port of the enabled `[console]` of the running `fortd.toml`, taken once, so the sockets `ss`
//! collects and what the ports check judges are the same address.

#![allow(clippy::unwrap_used, clippy::panic)]
#![allow(
    clippy::format_collect,
    reason = "scripted command output is clearest built with format!"
)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

#[path = "common/doctor.rs"]
mod doctor_host;

#[path = "common/doctor_live.rs"]
mod live;

use std::fs;

use doctor_host::{Installed, ok};
use fort_cli::ops::doctor::{Check, FORTD_TOML, Level, Report};
use fort_cli::ops::render_files::fortd_toml;
use fort_cli::ops::sys::{FORT_PORTS, bin};
use fort_config::auth::OidcIssuer;
use fort_config::install_record::{INSTALL_RECORD, InstallRecord, RecordedConsole, RecordedInputs};
use live::{FORTD_PID, healthy_host, record, table_a};

fn row<'a>(r: &'a Report, id: &str) -> &'a Check {
    r.checks.iter().find(|c| c.id == id).unwrap()
}

fn doctor(h: &Installed) -> Report {
    h.doctor(Err("no fortd".into()), Err("no store".into()), false)
}

/// `fortd.toml` with the console on at its default 127.0.0.1:7451 (it needs an OIDC issuer).
fn console_on(h: &Installed) {
    let path = h.root.0.path(FORTD_TOML);
    let mut cfg = fort_config::load(&path).unwrap();
    let issuer: OidcIssuer = toml::from_str(
        "name = \"corp\"\nissuer = \"https://idp.example\"\nclient_id = \"fort\"\ndefault = true\n",
    )
    .unwrap();
    cfg.auth.oidc.issuers.push(issuer);
    cfg.console.enabled = true;
    fs::write(&path, fortd_toml(&cfg).unwrap()).unwrap();
    assert!(
        fort_config::load(&path).is_ok(),
        "the edited fortd.toml loads"
    );
}

/// `ss`, asked about Fort's ports and `extra`, lists §A's listeners and the console's port held
/// by `pid`.
fn console_held_by(h: &Installed, extra: u16, pid: u32) {
    let filter = FORT_PORTS
        .iter()
        .chain(&[extra])
        .map(|p| format!("sport = :{p}"))
        .collect::<Vec<_>>()
        .join(" or ");
    let mut rows = table_a(h);
    rows.push(("127.0.0.1".into(), extra, pid));
    let text: String = rows
        .iter()
        .map(|(a, p, pid)| {
            format!("LISTEN 0      4096    {a}:{p}     0.0.0.0:* users:((\"x\",pid={pid},fd=3))\n")
        })
        .collect();
    h.answer(bin::SS, &["-Hltnp", &format!("( {filter} )")], ok(&text));
}

#[test]
fn doctor_d01_checks_the_console_port() {
    let h = healthy_host();
    console_on(&h);
    // A process that is not fortd on the console's port fails D01; fortd's own passes.
    console_held_by(&h, 7451, 999);
    let d01 = row(&doctor(&h), "D01").clone();
    assert_eq!(d01.result, Level::Fail, "{d01:?}");
    assert!(d01.detail.contains("console"), "{d01:?}");
    console_held_by(&h, 7451, FORTD_PID);
    assert_eq!(row(&doctor(&h), "D01").result, Level::Ok);
}

#[test]
fn doctor_d01_asks_ss_for_no_console_port_when_it_is_off() {
    // (D05 asks about 7451 on its own; D01's filter, the one with Fort's ports, must not.)
    let h = healthy_host();
    doctor(&h);
    let asked = h.cmds();
    assert!(
        !asked.iter().any(|c| c.program == bin::SS
            && c.args
                .iter()
                .any(|a| a.contains("sport = :7443") && a.contains(":7451"))),
        "{asked:?}"
    );
}

// contract: OPS-007
#[test]
fn doctor_d01_uses_the_configured_console_address_not_the_recorded_one() {
    let h = healthy_host();
    console_on(&h);
    // The record says the console was set up on 7499; `fortd.toml` (what runs) says 7451.
    let path = h.root.0.path(INSTALL_RECORD);
    let mut rec: InstallRecord = record(&h);
    rec.inputs = Some(RecordedInputs {
        console: Some(RecordedConsole {
            listen: "127.0.0.1:7499".parse().unwrap(),
            public_url: "http://127.0.0.1:7499".into(),
            tls_cert: None,
            tls_key: None,
            environment_name: None,
            oidc_client_id: None,
            oidc_client_secret_file: None,
        }),
        ..RecordedInputs::default()
    });
    fs::write(&path, rec.to_json().unwrap()).unwrap();
    console_held_by(&h, 7451, 999);
    let d01 = row(&doctor(&h), "D01").clone();
    assert_eq!(
        d01.result,
        Level::Fail,
        "the configured port is judged: {d01:?}"
    );
    let asked = h.cmds();
    let ss: Vec<String> = asked
        .iter()
        .filter(|c| c.program == bin::SS)
        .map(|c| c.args.join(" "))
        .collect();
    assert!(ss.iter().any(|a| a.contains("sport = :7451")), "{ss:?}");
    assert!(ss.iter().all(|a| !a.contains(":7499")), "{ss:?}");
}
