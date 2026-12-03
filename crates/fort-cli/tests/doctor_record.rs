//! `doctor::run_with_record` (SPA-392): the checks run over the record they are given, not the
//! one on disk, so `fort up` can check the record S24 is about to save. No scripted hook: the
//! real function, on the healthy installed host.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

#[path = "common/doctor.rs"]
mod doctor_host;

use std::fs;

use doctor_host::Installed;
use fort_cli::ops::doctor::{Ctx, Level, Report, Versions, run, run_with_record};
use fort_config::install_record::{INSTALL_RECORD, InstallRecord};

const FORTD_TOML: &str = "/etc/fort/fortd.toml";

fn with_ctx<T>(host: &Installed, deep: bool, f: impl FnOnce(&Ctx<'_>) -> T) -> T {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let versions = rt.block_on(Versions::of(Err("no store".into())));
    f(&Ctx {
        sys: host,
        layout: &host.root.0,
        rt: rt.handle().clone(),
        api: Err("no fortd".into()),
        store: Err("no store".into()),
        versions: &versions,
        deep,
    })
}

fn d07(r: &Report) -> Level {
    r.checks.iter().find(|c| c.id == "D07").unwrap().result
}

fn ids(r: &Report) -> Vec<&'static str> {
    r.checks.iter().map(|c| c.id).collect()
}

/// A copy of `rec` whose `fortd.toml` hash is wrong.
fn stale(rec: &InstallRecord) -> InstallRecord {
    let mut s = rec.clone();
    s.rendered
        .insert(FORTD_TOML.into(), format!("sha256:{}", "0".repeat(64)));
    s
}

fn write(host: &Installed, rec: &InstallRecord) {
    fs::write(host.root.0.path(INSTALL_RECORD), rec.to_json().unwrap()).unwrap();
}

// contract: OPS-007
#[test]
fn doctor_run_with_record_uses_the_given_record_not_the_file() {
    let host = Installed::new();
    let good = InstallRecord::parse(&fs::read_to_string(host.root.0.path(INSTALL_RECORD)).unwrap())
        .unwrap();

    // The file on disk is stale and the candidate is right: the candidate is what counts.
    write(&host, &stale(&good));
    with_ctx(&host, false, |c| {
        assert_eq!(d07(&run(c)), Level::Fail, "`run` reads the stale file");
        assert_eq!(d07(&run_with_record(c, good.clone())), Level::Ok);
    });

    // The reverse: a right file and a wrong candidate fail.
    write(&host, &good);
    with_ctx(&host, false, |c| {
        assert_eq!(d07(&run(c)), Level::Ok);
        assert_eq!(d07(&run_with_record(c, stale(&good))), Level::Fail);
    });
}

// contract: OPS-011
#[test]
fn doctor_run_with_record_runs_every_check_but_the_deep_one() {
    let host = Installed::new();
    let good = InstallRecord::parse(&fs::read_to_string(host.root.0.path(INSTALL_RECORD)).unwrap())
        .unwrap();
    let all: Vec<String> = (1..=22).map(|n| format!("D{n:02}")).collect();
    with_ctx(&host, false, |c| {
        let ran = ids(&run_with_record(c, good.clone()));
        let want: Vec<&str> = all
            .iter()
            .map(String::as_str)
            .filter(|i| *i != "D19")
            .collect();
        assert_eq!(ran, want);
    });
    with_ctx(&host, true, |c| {
        let ran = ids(&run_with_record(c, good.clone()));
        assert_eq!(ran, all.iter().map(String::as_str).collect::<Vec<_>>());
    });
}
