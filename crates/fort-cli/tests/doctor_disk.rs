//! `fort doctor`'s D14 disk check on a host `fort up` installed (M15d, design/11 §3.6,
//! design/15 §6.1): the thresholds (OPS-017), Docker's real root and the ledger's growth.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

#[path = "common/doctor.rs"]
mod doctor_host;

use doctor_host::{FakeDoctorApi, Installed, check, fake_store, ok, versions};
use fort_cli::ops::doctor::Level;
use fort_cli::ops::sys::{Cmd, bin};
use fort_core::TimestampMs;
use fort_store::sqlite::{Db, shipped_version};

const GIB: u64 = 1 << 30;

/// `df` for D14: the databases' directory and Docker's root.
fn df(host: &Installed, free: u64) {
    host.answer(
        bin::DF,
        &["-B1", "--output=avail", "/var/lib/fort", "/var/lib/docker"],
        ok(&format!("    Avail\n{free}\n{free}\n")),
    );
}

// contract: OPS-017
#[test]
fn ops_017_disk_warn_metric() {
    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let (_, store) = fake_store();
    df(&host, 50 * GIB);
    let d14 = check(&host.doctor(Ok(&api), Ok(&store), false), "D14");
    assert_eq!(d14.result, Level::Ok, "{d14:?}");

    df(&host, 4 * GIB);
    let d14 = check(&host.doctor(Ok(&api), Ok(&store), false), "D14");
    assert_eq!(d14.result, Level::Warn, "{d14:?}");
    assert!(d14.detail.contains("disk.warn_free_bytes"), "{d14:?}");

    df(&host, GIB / 2);
    let d14 = check(&host.doctor(Ok(&api), Ok(&store), false), "D14");
    assert_eq!(d14.result, Level::Fail, "{d14:?}");
    assert!(d14.detail.contains("ledger.min_free_bytes"), "{d14:?}");

    // df that cannot be read fails closed.
    host.answer(
        bin::DF,
        &["-B1", "--output=avail", "/var/lib/fort", "/var/lib/docker"],
        ok("garbage"),
    );
    let d14 = check(&host.doctor(Ok(&api), Ok(&store), false), "D14");
    assert_eq!(d14.result, Level::Fail, "{d14:?}");
}

/// D14 measures Docker's actual data root, and an unknown root fails.
#[test]
fn doctor_d14_docker_root() {
    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let (_, store) = fake_store();
    let info = Cmd::docker(&["info", "--format", "{{json .}}"]);
    let info_args: Vec<&str> = info.args.iter().map(String::as_str).collect();
    host.answer(
        info.program,
        &info_args,
        ok("{\"DockerRootDir\":\"/srv/docker\"}\n"),
    );
    host.answer(
        bin::DF,
        &["-B1", "--output=avail", "/var/lib/fort", "/srv/docker"],
        ok(&format!("    Avail\n{}\n{}\n", 50 * GIB, GIB / 2)),
    );
    let d14 = check(&host.doctor(Ok(&api), Ok(&store), false), "D14");
    assert_eq!(d14.result, Level::Fail, "{d14:?}");
    assert!(d14.detail.contains("/srv/docker"), "{d14:?}");

    host.answer(info.program, &info_args, ok("{}\n"));
    let d14 = check(&host.doctor(Ok(&api), Ok(&store), false), "D14");
    assert_eq!(d14.result, Level::Fail, "{d14:?}");
    assert!(d14.detail.contains("root directory is unknown"), "{d14:?}");
}

/// D14 prints `ledger.db`'s size even when growth is not known yet (under an hour of
/// history), and the lifetime estimate once it is.
#[test]
fn doctor_d14_ledger_line() {
    use fort_core::ledger::ts;
    use fort_proto::v1::{LedgerEntry, QueryLedgerResponse};

    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let (_, mut store) = fake_store();
    let ledger = host.root.0.path("/var/lib/fort/ledger.db");
    std::fs::write(&ledger, vec![0_u8; 1 << 20]).unwrap();
    store.ledger_path = ledger;
    df(&host, 50 * GIB);
    let first = |ago_ms: i64| {
        let at = TimestampMs::from_millis(fort_cli::ops::sys::Sys::now(&host).as_millis() - ago_ms);
        *api.query.lock().unwrap() = Ok(QueryLedgerResponse {
            entries: vec![LedgerEntry {
                ts: ts::format(at).unwrap(),
                ..LedgerEntry::default()
            }],
            ..QueryLedgerResponse::default()
        });
    };

    first(10 * 60_000);
    let d14 = check(&host.doctor(Ok(&api), Ok(&store), false), "D14");
    assert!(
        d14.detail
            .contains("ledger.db 0.0 GiB; growth not known yet"),
        "{d14:?}"
    );

    // 1 MiB over 10 days with 50 GiB free: 512,000 days.
    first(10 * 86_400_000);
    let d14 = check(&host.doctor(Ok(&api), Ok(&store), false), "D14");
    assert!(
        d14.detail.contains("≈ 512000 days left (lifetime average)"),
        "{d14:?}"
    );
}

/// D03 (R56): a pending migration needs 1.1 × the database + 64 MiB free both where its
/// `VACUUM INTO` backup goes (`store.backups_dir`) and on the database's own filesystem.
#[test]
fn doctor_d03_pending_migration_space() {
    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let (_, mut store) = fake_store();
    let (state, ledger) = (shipped_version(Db::State), shipped_version(Db::Ledger));
    store.meta = versions(state - 1, ledger);
    let state = host.root.0.path("/var/lib/fort/state.db");
    std::fs::write(&state, vec![0_u8; 1 << 20]).unwrap();
    store.state_path = state;
    let df_two = |backups: u64, db: u64| {
        host.answer(
            bin::DF,
            &[
                "-B1",
                "--output=avail",
                "/var/lib/fort/backups",
                "/var/lib/fort",
            ],
            ok(&format!("    Avail\n{backups}\n{db}\n")),
        );
    };

    df_two(10 * GIB, 10 * GIB);
    let d03 = check(&host.doctor(Ok(&api), Ok(&store), false), "D03");
    assert_eq!(d03.result, Level::Warn, "{d03:?}");
    assert!(d03.detail.contains("a migration is pending"), "{d03:?}");

    // The backup destination is short, though the database's filesystem is not.
    df_two(32 << 20, 10 * GIB);
    let d03 = check(&host.doctor(Ok(&api), Ok(&store), false), "D03");
    assert_eq!(d03.result, Level::Fail, "{d03:?}");
    assert!(d03.detail.contains("/var/lib/fort/backups"), "{d03:?}");

    // And the other way round.
    df_two(10 * GIB, 32 << 20);
    let d03 = check(&host.doctor(Ok(&api), Ok(&store), false), "D03");
    assert_eq!(d03.result, Level::Fail, "{d03:?}");
}
