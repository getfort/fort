//! D15 and the ledger rollback flag in `state.db` (SEC-007, SPA-466): while it is set, or cannot
//! be read, D15 fails whatever the ledger verifies to.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

#[path = "common/doctor.rs"]
mod doctor_host;

use std::sync::Arc;

use doctor_host::{FakeDoctorApi, Installed, check, fake_store, ok};
use fort_cli::ops::doctor::fortd::METRICS_ARGS;
use fort_cli::ops::doctor::{DoctorApi, DoctorStore, Level};
use fort_cli::ops::sys::bin;
use fort_store::StoreError;
use fort_store::repos::CheckpointHeadRepo as _;
use fort_store::types::TimestampMs;

const HEALTHY_METRICS: &str = "# TYPE fort_degraded gauge\n\
fort_degraded{reason=\"gateway_extension_auth\"} 0\nfort_degraded{reason=\"config_drift\"} 0\n";

fn d15(store: Result<&DoctorStore, String>) -> fort_cli::ops::doctor::Check {
    let host = Installed::new();
    host.answer(bin::CURL, &METRICS_ARGS, ok(HEALTHY_METRICS));
    let api = FakeDoctorApi::default();
    check(
        &host.doctor(Ok(&api as &dyn DoctorApi), store, false),
        "D15",
    )
}

fn flagged() -> DoctorStore {
    let (fake, store) = fake_store();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let at = TimestampMs::from_millis(1_700_000_000_000);
    rt.block_on(fake.mark_rollback_suspected(at)).unwrap();
    store
}

// contract: SEC-007
#[test]
fn d15_fails_while_rollback_flag_set() {
    let got = d15(Ok(&flagged()));
    assert_eq!(got.result, Level::Fail, "{got:?}");
    assert!(
        got.detail
            .contains("ledger rollback suspected since 2023-11-14T22:13:20.000Z"),
        "{got:?}"
    );
}

#[test]
fn d15_passes_without_flag() {
    let (_, store) = fake_store();
    let got = d15(Ok(&store));
    assert_eq!(got.result, Level::Ok, "{got:?}");
}

// contract: SEC-007
#[test]
fn d15_fails_when_flag_unreadable() {
    let (_, mut store) = fake_store();
    let unreadable = Arc::new(fort_testkit::FakeStore::new());
    unreadable.fail_next(StoreError::Io);
    store.heads = unreadable;
    let got = d15(Ok(&store));
    assert_eq!(got.result, Level::Fail, "{got:?}");
    assert!(
        got.detail.contains("rollback flag cannot be read"),
        "{got:?}"
    );
    // No store at all: the flag cannot be read either.
    let got = d15(Err("state.db cannot be opened read-only".into()));
    assert_eq!(got.result, Level::Fail, "{got:?}");
}

// contract: SEC-007
#[test]
fn sec_007_purged_marker_keeps_d15_failing() {
    // fortd's ledger verifies clean and holds no `ledger_rollback_suspected` (retention purged
    // it): the flag alone keeps D15 failing.
    let got = d15(Ok(&flagged()));
    assert_eq!(got.result, Level::Fail, "{got:?}");
    assert!(
        got.fix.contains("ledger_rollback_suspected entry"),
        "{got:?}"
    );
}

// contract: SEC-007
#[test]
fn d15_passes_after_accept_heads() {
    // The same repository the doctor reads: flagged, D15 fails; the operator's acceptance
    // (`fort ledger accept-heads`, SPA-474) clears the flag in the store; D15 passes.
    let (fake, store) = fake_store();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let at = TimestampMs::from_millis(1_700_000_000_000);
    rt.block_on(fake.mark_rollback_suspected(at)).unwrap();
    let before = d15(Ok(&store));
    assert_eq!(before.result, Level::Fail, "{before:?}");
    rt.block_on(fake.accept_heads(&fort_core::OrgId::default(), 2, &[], at))
        .unwrap();
    let after = d15(Ok(&store));
    assert_eq!(after.result, Level::Ok, "{after:?}");
}
