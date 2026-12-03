//! D17 over the real doctor path (M25e): only `fort up --local-auth --no-console`'s own run turns
//! "no enabled global admin" from `fail` into `warn`. A plain run, a standalone `fort doctor`
//! and a run where an administrator exists report as before.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

#[path = "common/doctor.rs"]
mod doctor_host;

use doctor_host::{FakeDoctorApi, Installed, check, fake_store};
use fort_cli::ops::doctor::{
    Ctx, Level, RunFlags, Versions, run, run_with_record, run_with_record_flags,
};
use fort_config::install_record::{INSTALL_RECORD, InstallRecord};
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

async fn admin(s: &impl IdentityRepo) {
    let id: PrincipalId = "01JB2K6Y8Q9V3W4X5Y6Z7A8B02".parse().unwrap();
    let sa = NewServiceAccount {
        id,
        org_id: OrgId::default(),
        name: ServiceAccountName::new("someone").unwrap(),
        display: String::new(),
        created_by: ActorRef::system(),
        now: TimestampMs::from_millis(0),
    };
    s.create_service_account(&sa, draft()).await.unwrap();
    let b = NewBinding {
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
    s.insert_binding(&b, draft()).await.unwrap();
}

// contract: OPS-019
#[test]
fn local_deferred_install_d17_warns_only_in_its_own_run() {
    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let (fake, store) = fake_store();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let versions = rt.block_on(Versions::of(Ok(&store)));
    let ctx = Ctx {
        sys: &host,
        layout: &host.root.0,
        rt: rt.handle().clone(),
        api: Ok(&api),
        store: Ok(&store),
        versions: &versions,
        deep: false,
    };
    let text = std::fs::read_to_string(host.root.0.path(INSTALL_RECORD)).unwrap();
    let record = InstallRecord::parse(&text).unwrap();
    let deferred = RunFlags {
        deferred_admin: true,
    };

    // No administrator: the deferred run warns and says why; nothing else changes.
    let d = check(
        &run_with_record_flags(&ctx, record.clone(), deferred),
        "D17",
    );
    assert_eq!(d.result, Level::Warn, "{d:?}");
    assert!(d.detail.contains("deferred"), "{d:?}");
    // A plain `fort up` and a standalone `fort doctor` still fail.
    let plain = check(&run_with_record(&ctx, record.clone()), "D17");
    assert_eq!(plain.result, Level::Fail, "{plain:?}");
    assert!(
        plain.detail.contains("no enabled global admin"),
        "{plain:?}"
    );
    let standalone = check(&run(&ctx), "D17");
    assert_eq!(standalone.result, Level::Fail, "{standalone:?}");

    // With an administrator the flag changes nothing: no deferral warning.
    rt.block_on(admin(&*fake));
    let with = check(&run_with_record_flags(&ctx, record, deferred), "D17");
    assert_eq!(with.result, Level::Ok, "{with:?}");
    assert!(!with.detail.contains("deferred"), "{with:?}");
}
