//! `fort doctor` over real database files (SPA-401, design/11 §3.6): when `ledger.db` cannot be
//! opened, `state.db` still answers D12, D16 and D17 and its version is still printed; the
//! diagnosis never changes either file.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

#[path = "common/doctor.rs"]
mod doctor_host;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use doctor_host::{Installed, check};
use fort_cli::ops::doctor::{Level, Opened, store};
use fort_core::approval::{StopRecord, StopScope, StopVia};
use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::{ActorRef, OrgId, StopId, TimestampMs};
use fort_store::repos::StopRepo;
use fort_store::sqlite::{
    BackupPolicy, Db, NoHooks, SqliteDb, SqliteOptions, SqliteStore, migrate, shipped_version,
};
use fort_store::types::StopUnit;

const NOW: TimestampMs = TimestampMs::from_millis(1_794_052_800_000);

fn db_path(host: &Installed, name: &str) -> PathBuf {
    host.root.0.path(&format!("/var/lib/fort/{name}.db"))
}

/// `state.db` (with one active global stop) and `ledger.db`, migrated, in the host's data dir.
async fn seed(host: &Installed) {
    let dir = host.root.0.path("/var/lib/fort");
    std::fs::create_dir_all(&dir).unwrap();
    let policy = BackupPolicy {
        dir: dir.join("backups"),
        keep: 5,
    };
    let open = |db: Db, name: &'static str| {
        let (path, policy) = (db_path(host, name), policy.clone());
        async move {
            let d = SqliteDb::open(db, &path, &SqliteOptions::default())
                .await
                .unwrap();
            let _ = migrate(&d, &policy, NOW, &NoHooks).await.unwrap();
            Arc::new(d)
        }
    };
    let (state, ledger) = (
        open(Db::State, "state").await,
        open(Db::Ledger, "ledger").await,
    );
    let store = SqliteStore::new(state.clone(), ledger.clone()).unwrap();
    let draft = LedgerDraft::new(
        StreamId::new("system").unwrap(),
        NOW,
        Actor::System {},
        None,
        EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {}),
    )
    .unwrap();
    store
        .engage(&StopUnit {
            stop: StopRecord {
                id: StopId::from_ulid(ulid::Ulid(7)),
                scope: StopScope::All,
                stopped_by: ActorRef::system(),
                via: StopVia::Cli,
                reason: None,
                stopped_at: NOW,
                released_by: None,
                released_at: None,
            },
            org_id: OrgId::default(),
            outbox: vec![draft],
        })
        .await
        .unwrap();
    state.close().await;
    ledger.close().await;
}

fn digest(path: &Path) -> Option<Vec<u8>> {
    std::fs::read(path).ok()
}

/// Doctor's `open` and every store check over `host`'s files.
fn run(host: &Installed, rt: &tokio::runtime::Runtime) -> (Opened, fort_cli::ops::doctor::Report) {
    let opened = rt.block_on(store::open(&host.root.0));
    let report = host.doctor_with(
        Err("no fortd".into()),
        opened.store.as_ref().map_err(Clone::clone),
        &opened.versions,
        false,
        rt,
    );
    (opened, report)
}

fn assert_state_answers(opened: &Opened, report: &fort_cli::ops::doctor::Report) {
    assert!(opened.store.is_ok(), "{:?}", opened.store.as_ref().err());
    assert_eq!(
        opened.versions.state.applied,
        Ok(shipped_version(Db::State))
    );
    assert!(opened.versions.ledger.applied.is_err());
    let d16 = check(report, "D16");
    assert!(d16.detail.contains("global stop active"), "{d16:?}");
    let d12 = check(report, "D12");
    assert_ne!(d12.result, Level::Fail, "{d12:?}");
    let d17 = check(report, "D17");
    assert!(!d17.detail.contains("cannot be opened"), "{d17:?}");
}

/// A host, its databases seeded; `Installed::new` blocks, so no test here is async.
fn seeded() -> (Installed, tokio::runtime::Runtime) {
    let host = Installed::new();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(seed(&host));
    (host, rt)
}

#[test]
fn doctor_open_with_corrupt_ledger_still_reads_state() {
    let (host, rt) = seeded();
    std::fs::write(db_path(&host, "ledger"), b"this is not a database").unwrap();
    let (state, ledger) = (
        digest(&db_path(&host, "state")),
        digest(&db_path(&host, "ledger")),
    );
    let (opened, report) = run(&host, &rt);
    assert_state_answers(&opened, &report);
    // Neither file changed.
    assert_eq!(digest(&db_path(&host, "state")), state);
    assert_eq!(digest(&db_path(&host, "ledger")), ledger);
}

#[test]
fn doctor_open_with_missing_ledger_still_reads_state() {
    let (host, rt) = seeded();
    let ledger = db_path(&host, "ledger");
    std::fs::remove_file(&ledger).unwrap();
    for side in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{side}", ledger.display()));
    }
    let (opened, report) = run(&host, &rt);
    assert_state_answers(&opened, &report);
    assert!(!ledger.exists(), "doctor created ledger.db");
}

#[test]
fn doctor_open_with_unreadable_state_is_an_error() {
    let (host, rt) = seeded();
    std::fs::write(db_path(&host, "state"), b"this is not a database").unwrap();
    let (opened, report) = run(&host, &rt);
    let err = opened.store.err().expect("no store without state.db");
    assert!(err.contains("state.db"), "{err}");
    assert_eq!(check(&report, "D16").result, Level::Fail);
    assert!(opened.versions.state.applied.is_err());
}
