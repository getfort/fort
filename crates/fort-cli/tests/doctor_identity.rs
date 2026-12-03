//! D17's authorisation part (SPA-492, design/11 §3.6): fortd's
//! `fort_degraded{reason="authz_rebuild"}` from its metrics page. 1 or NaN fails, 0 is ok, a
//! missing line warns, an unreadable page or value fails.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

#[path = "common/doctor.rs"]
mod doctor_host;

use doctor_host::{
    AUTHZ, FakeDoctorApi, Installed, Metrics, check, fake_store, healthy_metrics, ok,
    render_metrics, with, without,
};
use fort_cli::ops::doctor::fortd::METRICS_ARGS;
use fort_cli::ops::doctor::{Check, DoctorApi, DoctorStore, Level};
use fort_cli::ops::sys::{Sys as _, SysError, bin};
use fort_core::identity::{BindingId, PrincipalKind, RoleName, Scope, ServiceAccountName};
use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::{ActorRef, OrgId, PrincipalId, TimestampMs};
use fort_store::repos::IdentityRepo;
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

/// A store with one enabled service account bound to `admin @ global`, so D17's admin part is ok.
fn one_admin() -> DoctorStore {
    let (fake, store) = fake_store();
    let id: PrincipalId = "01JB2K6Y8Q9V3W4X5Y6Z7A8B02".parse().unwrap();
    let sa = NewServiceAccount {
        id,
        org_id: OrgId::default(),
        name: ServiceAccountName::new("bootstrap-admin").unwrap(),
        display: String::new(),
        created_by: ActorRef::system(),
        now: TimestampMs::from_millis(0),
    };
    let binding = NewBinding {
        id: "01JB2K6Y8Q9V3W4X5Y6Z7A8B52".parse::<BindingId>().unwrap(),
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
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        fake.create_service_account(&sa, draft()).await.unwrap();
        fake.insert_binding(&binding, draft()).await.unwrap();
    });
    store
}

/// D17 and D20 with `m` as fortd's metrics page.
fn run(host: &Installed, store: &DoctorStore, m: &Metrics) -> (Check, Check) {
    host.answer(bin::CURL, &METRICS_ARGS, ok(&render_metrics(m)));
    let api = FakeDoctorApi::default();
    let report = host.doctor(Ok(&api as &dyn DoctorApi), Ok(store), false);
    (check(&report, "D17"), check(&report, "D20"))
}

#[test]
fn doctor_d17_reports_a_failed_authz_rebuild() {
    let host = Installed::new();
    let store = one_admin();
    let healthy = healthy_metrics(host.now());

    // 1: the last rebuild failed. D17 fails; D20 (another reason) stays ok.
    let (d17, d20) = run(&host, &store, &with(&healthy, AUTHZ, "1"));
    assert_eq!(d17.result, Level::Fail, "{d17:?}");
    assert!(
        d17.detail.contains("authorisation rebuild failed"),
        "{d17:?}"
    );
    assert!(d17.fix.contains("restart fortd"), "{d17:?}");
    assert_eq!(d20.result, Level::Ok, "{d20:?}");

    // 0: current.
    let (d17, _) = run(&host, &store, &healthy);
    assert_eq!(d17.result, Level::Ok, "{d17:?}");
    assert!(d17.detail.contains("authorisation set current"), "{d17:?}");

    // NaN: not a known-good state.
    let (d17, _) = run(&host, &store, &with(&healthy, AUTHZ, "NaN"));
    assert_eq!(d17.result, Level::Fail, "{d17:?}");

    // Not a number.
    let (d17, _) = run(&host, &store, &with(&healthy, AUTHZ, "x"));
    assert_eq!(d17.result, Level::Fail, "{d17:?}");
    assert!(d17.detail.contains("unreadable"), "{d17:?}");

    // No line (an older fortd): an unknown state warns.
    let (d17, _) = run(&host, &store, &without(&healthy, AUTHZ));
    assert_eq!(d17.result, Level::Warn, "{d17:?}");
    assert!(
        d17.detail
            .contains("does not report the authorisation state"),
        "{d17:?}"
    );

    // The metrics page cannot be read: fail closed.
    host.fail(
        bin::CURL,
        &METRICS_ARGS,
        SysError::Failed {
            program: bin::CURL,
            status: 7,
            stderr_tail: String::new(),
        },
    );
    let api = FakeDoctorApi::default();
    let d17 = check(
        &host.doctor(Ok(&api as &dyn DoctorApi), Ok(&store), false),
        "D17",
    );
    assert_eq!(d17.result, Level::Fail, "{d17:?}");
    assert!(d17.detail.contains("metrics cannot be read"), "{d17:?}");
}
