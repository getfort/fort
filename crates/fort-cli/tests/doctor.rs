//! `fort doctor` on a host `fort up` installed (M15d, design/11 §3.6): the exit code and the
//! schema line (OPS-011), the JSON form, non-root runs, `--deep` and `--probe`.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

#[path = "common/doctor.rs"]
mod doctor_host;

#[path = "common/doctor_live.rs"]
mod live;

use doctor_host::{FakeDoctorApi, Installed, fake_store, ok};
use fort_cli::ops::doctor::{DoctorStore, Level, Report};
use fort_cli::ops::sys::bin;
use fort_core::identity::{BindingId, PrincipalKind, RoleName, Scope, ServiceAccountName};
use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::{ActorRef, OrgId, PrincipalId, TimestampMs};
use fort_store::repos::IdentityRepo;
use fort_store::sqlite::{Db, shipped_version};
use fort_store::types::{BindingSubject, NewBinding, NewServiceAccount};

fn draft() -> LedgerDraft {
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let stream = StreamId::new("system").unwrap();
    LedgerDraft::new(
        stream,
        TimestampMs::from_millis(0),
        Actor::System {},
        None,
        body,
    )
    .unwrap()
}

/// A healthy store: shipped versions, one enabled global admin, no stops or tool servers.
fn healthy_store(host: &Installed) -> DoctorStore {
    let (fake, mut store) = fake_store();
    store.meta = doctor_host::versions(shipped_version(Db::State), shipped_version(Db::Ledger));
    let id: PrincipalId = "01JB2K6Y8Q9V3W4X5Y6Z7A8B01".parse().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let sa = NewServiceAccount {
            id,
            org_id: OrgId::default(),
            name: ServiceAccountName::new("ops-admin").unwrap(),
            display: String::new(),
            created_by: ActorRef::system(),
            now: TimestampMs::from_millis(0),
        };
        fake.create_service_account(&sa, draft()).await.unwrap();
        let b = NewBinding {
            id: "01JB2K6Y8Q9V3W4X5Y6Z7A8B51".parse::<BindingId>().unwrap(),
            org_id: OrgId::default(),
            role: RoleName::new("admin").unwrap(),
            scope: Scope::Global,
            subject: BindingSubject::Principal {
                id,
                kind: PrincipalKind::ServiceAccount,
            },
            created_by: ActorRef::system(),
            now: TimestampMs::from_millis(0),
        };
        fake.insert_binding(&b, draft()).await.unwrap();
    });
    // A backup of each database, and plenty of disk.
    let dir = host.root.0.path("/var/lib/fort/backups");
    std::fs::create_dir_all(&dir).unwrap();
    for db in [Db::State, Db::Ledger] {
        let name = format!("{}-{}-20261101T101500Z.db", db.name(), shipped_version(db));
        std::fs::write(dir.join(name), b"").unwrap();
    }
    let free = 100_u64 << 30;
    host.answer(
        bin::DF,
        &["-B1", "--output=avail", "/var/lib/fort", "/var/lib/docker"],
        ok(&format!("    Avail\n{free}\n{free}\n")),
    );
    store
}

fn failing(r: &Report) -> Vec<String> {
    r.checks
        .iter()
        .filter(|c| c.result == Level::Fail)
        .map(|c| format!("{} {}: {} ({})", c.id, c.check, c.detail, c.fix))
        .collect()
}

// contract: OPS-011
#[test]
fn ops_011_doctor_exit_and_schema_versions() {
    let host = live::healthy_host();
    let api = FakeDoctorApi::default();
    let store = healthy_store(&host);
    let versions = format!(
        "schema: state.db {s}/{s}, ledger.db {l}/{l}",
        s = shipped_version(Db::State),
        l = shipped_version(Db::Ledger)
    );

    let healthy = host.doctor(Ok(&api), Ok(&store), false);
    assert_eq!(failing(&healthy), Vec::<String>::new());
    assert_eq!(healthy.exit_code(), 0);
    assert!(
        healthy.text(false).contains(&versions),
        "{}",
        healthy.text(false)
    );

    // The gateway stopped: exit 1, and the versions still print.
    host.fake
        .host(|h| h.unit("openshell-gateway.service").active = false);
    let broken = host.doctor(Ok(&api), Ok(&store), false);
    assert_eq!(broken.exit_code(), 1);
    assert!(
        broken
            .checks
            .iter()
            .any(|c| c.id == "D04" && c.result == Level::Fail),
        "{:?}",
        failing(&broken)
    );
    let d04 = broken.checks.iter().find(|c| c.id == "D04").unwrap();
    assert!(d04.fix.contains("journalctl"), "{d04:?}");
    assert!(!d04.fix.contains("fort logs"), "{d04:?}");
    let text = broken.text(false);
    assert!(text.contains(&versions), "{text}");
    assert!(text.contains("failed,"), "{text}");
}

#[test]
fn doctor_deep_fails() {
    let host = Installed::new();
    let plain = host.doctor(Err("no fortd".into()), Err("no store".into()), false);
    assert!(plain.checks.iter().all(|c| c.id != "D19"));
    let deep = host.doctor(Err("no fortd".into()), Err("no store".into()), true);
    let d19 = deep.checks.iter().find(|c| c.id == "D19").unwrap();
    assert_eq!(d19.result, Level::Fail);
    assert!(d19.detail.contains("not available"), "{d19:?}");
}

#[test]
fn doctor_json_schema() {
    let host = Installed::new();
    let report = host.doctor(Err("no fortd".into()), Err("no store".into()), false);
    let v: serde_json::Value = serde_json::from_str(&report.json()).unwrap();
    let checks = v["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 21);
    for c in checks {
        for key in ["id", "check", "result", "detail", "fix"] {
            assert!(c.get(key).is_some(), "{key} missing in {c}");
        }
    }
    for db in ["state", "ledger"] {
        assert!(
            v["schema"][db]["applied"].is_null(),
            "an unreadable store has no version"
        );
        assert!(v["schema"][db]["supported"].as_i64().unwrap() >= 1);
    }
    assert_eq!(v["failed"].as_u64().unwrap(), report.failed as u64);
    assert_eq!(v["warnings"].as_u64().unwrap(), report.warnings as u64);
}

/// `--keep-on-failure` only means something with `--probe`: a usage error otherwise (exit 2),
/// before any check runs. (`--probe` itself runs the real host checks, so it is covered by
/// `doctor_probe.rs` and the e2e suite.)
#[tokio::test]
async fn doctor_keep_on_failure_needs_probe() {
    use std::io::Cursor;
    use std::sync::{Arc, Mutex};

    use fort_cli::{Ctx, Sink};
    use fort_core::SystemClock;

    let (out, err) = (
        Arc::new(Mutex::new(Vec::<u8>::new())),
        Arc::new(Mutex::new(Vec::<u8>::new())),
    );
    let (o, e): (Sink, Sink) = (out.clone(), err.clone());
    let dir = std::env::temp_dir().join(format!("fdoc{}-probe", std::process::id()));
    let ctx = Ctx {
        config_dir: Some(dir.clone()),
        fort_token: None,
        stdin: Mutex::new(Box::new(Cursor::new(Vec::new()))),
        out: o,
        err: e,
        is_tty: false,
        stdin_tty: false,
        clock: Arc::new(SystemClock),
        admin_socket: dir.join("admin.sock"),
        browser: false,
    };
    let code = fort_cli::run_args(["fort", "doctor", "--keep-on-failure"], &ctx).await;
    assert_eq!(code, 2);
    assert!(out.lock().unwrap().is_empty(), "no check ran");
    let err = String::from_utf8(err.lock().unwrap().clone()).unwrap();
    assert!(err.contains("--probe"), "{err}");
}

/// Not root: exactly the checks marked (r) skip; the fortd checks without a connection fail.
#[test]
fn doctor_non_root_skips_only_r() {
    let host = live::healthy_host();
    let store = healthy_store(&host);
    host.as_uid(1000);
    let r = host.doctor(Err("no credential".into()), Ok(&store), false);
    let skipped: Vec<&str> = r
        .checks
        .iter()
        .filter(|c| c.result == Level::Skip)
        .map(|c| c.id)
        .collect();
    assert_eq!(skipped, ["D08", "D09", "D13"], "{:?}", r.checks);
    for id in ["D06", "D15", "D17"] {
        let c = r.checks.iter().find(|c| c.id == id).unwrap();
        assert_eq!(c.result, Level::Fail, "{c:?}");
    }
}

/// M15d Q8: an unreadable `ledger.db` never hides `state.db`'s version (OPS-011's schema line)
/// or its D03 row.
// contract: OPS-011
#[test]
fn doctor_one_database_unreadable() {
    use fort_cli::ops::doctor::{DbVersion, Versions};

    let host = live::healthy_host();
    let api = FakeDoctorApi::default();
    let state = shipped_version(Db::State);
    let versions = Versions {
        state: DbVersion {
            applied: Ok(state),
            path: host.root.0.path("/var/lib/fort/state.db"),
        },
        ledger: DbVersion {
            applied: Err("ledger.db cannot be opened read-only: corrupt".into()),
            path: host.root.0.path("/var/lib/fort/ledger.db"),
        },
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let store = Err("ledger.db cannot be opened read-only: corrupt".to_owned());
    let r = host.doctor_with(Ok(&api), store, &versions, false, &rt);
    assert_eq!(r.schema.state.applied, Some(state));
    assert_eq!(r.schema.ledger.applied, None);
    let text = r.text(false);
    assert!(
        text.contains(&format!(
            "schema: state.db {state}/{state}, ledger.db unreadable/"
        )),
        "{text}"
    );
    let d03 = r.checks.iter().find(|c| c.id == "D03").unwrap();
    assert_eq!(d03.result, Level::Fail, "{d03:?}");
    assert!(
        d03.detail.contains(&format!("state.db {state}/{state}")),
        "{d03:?}"
    );
    assert!(d03.detail.contains("ledger.db cannot be opened"), "{d03:?}");
    assert_eq!(r.exit_code(), 1);
}
