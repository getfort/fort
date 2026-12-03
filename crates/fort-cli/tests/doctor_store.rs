//! `fort doctor`'s store checks on a host `fort up` installed (M15d, design/11 §3.6): D03
//! schema and backups, D12 tool servers, D16 stops and D17 identity (D14 is in `doctor_disk.rs`).

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

#[path = "common/doctor.rs"]
mod doctor_host;

use std::sync::Arc;

use doctor_host::{FakeDoctorApi, Installed, check, fake_store, ok, versions};
use fort_cli::ops::doctor::{DoctorStore, Level};
use fort_cli::ops::sys::bin;
use fort_core::approval::{StopRecord, StopScope, StopVia};
use fort_core::identity::{
    BindingId, GroupKey, IssuerUrl, PrincipalKind, RoleName, Scope, ServiceAccountName,
};
use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::toolhost::{
    SpecHash, ToolHostErrorKind, ToolServerId, ToolServerName, ToolServerState, ToolServerStatus,
};
use fort_core::{ActorRef, AgentId, OrgId, PrincipalId, ProjectId, StopId, TimestampMs};
use fort_proto::v1::{GetAuthConfigResponse, TokenInfo, ToolServer};
use fort_store::StoreError;
use fort_store::repos::{IdentityRepo, StopRepo, ToolServerRepo};
use fort_store::sqlite::{Db, shipped_version};
use fort_store::types::{
    BindingSubject, Desired, EngageRow, NewBinding, NewServiceAccount, PageOf, ReleaseUnit,
    SealedBlob, StopUnit, ToolServerQuery, ToolServerRecord,
};
use tonic::async_trait;

fn ulid(n: u8) -> String {
    format!("01JB2K6Y8Q9V3W4X5Y6Z7A8B{n:02}")
}

/// D03 reads backups from `store.backups_dir` in `fortd.toml`.
#[test]
fn doctor_d03_configured_backups() {
    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let (state, ledger) = (shipped_version(Db::State), shipped_version(Db::Ledger));
    let (_, mut store) = fake_store();
    store.meta = versions(state, ledger);
    let toml = host.root.0.path("/etc/fort/fortd.toml");
    let text = std::fs::read_to_string(&toml).unwrap();
    let moved = text.replace(
        "backups_dir = \"${data_dir}/backups\"",
        "backups_dir = \"/srv/fort-backups\"",
    );
    assert_ne!(moved, text, "fortd.toml names backups_dir");
    std::fs::write(&toml, moved).unwrap();
    let dir = host.root.0.path("/srv/fort-backups");
    std::fs::create_dir_all(&dir).unwrap();
    for name in [
        format!("state-{state}-20261101T101500Z.db"),
        format!("ledger-{ledger}-20261101T101500Z.db"),
    ] {
        std::fs::write(dir.join(name), b"").unwrap();
    }
    let d03 = check(&host.doctor(Ok(&api), Ok(&store), false), "D03");
    assert_eq!(d03.result, Level::Ok, "{d03:?}");
    assert!(d03.detail.contains("20261101T101500Z"), "{d03:?}");
}

/// Tool-server rows for D12; every write is refused.
struct Servers(Vec<ToolServerRecord>);

#[async_trait]
impl ToolServerRepo for Servers {
    async fn list(&self, _: ToolServerQuery) -> Result<PageOf<ToolServerRecord>, StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn desired_all(&self) -> Result<Vec<ToolServerRecord>, StoreError> {
        Ok(self.0.clone())
    }
    async fn refresh_spec_hashes(
        &self,
        _: &[fort_store::types::SpecRefresh],
    ) -> Result<u32, StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn set_status(
        &self,
        _: &ToolServerId,
        _: &ToolServerStatus,
        _: TimestampMs,
    ) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn set_rev(
        &self,
        _: &ToolServerId,
        _: u32,
        _: &str,
        _: TimestampMs,
    ) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn set_relay_token(
        &self,
        _: &ToolServerId,
        _: &SealedBlob,
        _: TimestampMs,
    ) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented)
    }
}

fn server(
    n: u8,
    name: &str,
    state: ToolServerState,
    err: Option<ToolHostErrorKind>,
) -> ToolServerRecord {
    ToolServerRecord {
        id: ulid(n).parse().unwrap(),
        org_id: OrgId::default(),
        project_id: ulid(90).parse::<ProjectId>().unwrap(),
        name: ToolServerName::new(name).unwrap(),
        image: format!("ghcr.io/acme/{name}:1@sha256:{}", "a".repeat(64))
            .parse()
            .unwrap(),
        spec_json: "{}".into(),
        spec_version: 1,
        spec_hash: SpecHash::from_bytes([1; 32]),
        desired: Desired::Present,
        rev: 1,
        container_id: None,
        state,
        last_error: err,
        restarts: 0,
        relay_token: None,
        created_at: TimestampMs::from_millis(0),
        updated_at: TimestampMs::from_millis(0),
        deleted_at: None,
    }
}

fn with_servers(rows: Vec<ToolServerRecord>) -> DoctorStore {
    let (_, mut store) = fake_store();
    store.tool_servers = Arc::new(Servers(rows));
    store
}

#[test]
fn doctor_d12_states() {
    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let d12 = |store: &DoctorStore| check(&host.doctor(Ok(&api), Ok(store), false), "D12");

    let none = d12(&with_servers(vec![]));
    assert_eq!(none.result, Level::Ok, "{none:?}");
    let healthy = d12(&with_servers(vec![server(
        1,
        "github",
        ToolServerState::Healthy,
        None,
    )]));
    assert_eq!(healthy.result, Level::Ok, "{healthy:?}");

    let unhealthy = d12(&with_servers(vec![server(
        1,
        "github",
        ToolServerState::Unhealthy,
        Some(ToolHostErrorKind::HealthTimeout),
    )]));
    assert_eq!(unhealthy.result, Level::Warn, "{unhealthy:?}");
    assert!(unhealthy.detail.contains("health_timeout"), "{unhealthy:?}");
    let bare = d12(&with_servers(vec![server(
        1,
        "github",
        ToolServerState::Unhealthy,
        None,
    )]));
    assert_eq!(bare.result, Level::Warn, "{bare:?}");

    let crash = d12(&with_servers(vec![
        server(1, "github", ToolServerState::Healthy, None),
        server(2, "jira", ToolServerState::CrashLoop, None),
    ]));
    assert_eq!(crash.result, Level::Fail, "{crash:?}");
    assert!(crash.detail.contains("jira crash loop"), "{crash:?}");

    // No store: the API's FAILED is a fail that points at the exact state.
    *api.tool_servers.lock().unwrap() = Ok(vec![ToolServer {
        name: "jira".into(),
        state: fort_proto::v1::ToolServerState::Failed as i32,
        ..ToolServer::default()
    }]);
    let fallback = check(&host.doctor(Ok(&api), Err("no store".into()), false), "D12");
    assert_eq!(fallback.result, Level::Fail, "{fallback:?}");
    assert!(fallback.fix.contains("run as root"), "{fallback:?}");

    // Neither store nor API: fail.
    let blind = check(
        &host.doctor(Err("no fortd".into()), Err("no store".into()), false),
        "D12",
    );
    assert_eq!(blind.result, Level::Fail, "{blind:?}");
}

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

/// A service account bound to `admin @ global`.
async fn admin(s: &impl IdentityRepo, n: u8, name: &str) -> PrincipalId {
    let id: PrincipalId = ulid(n).parse().unwrap();
    let sa = NewServiceAccount {
        id,
        org_id: OrgId::default(),
        name: ServiceAccountName::new(name).unwrap(),
        display: String::new(),
        created_by: ActorRef::system(),
        now: TimestampMs::from_millis(0),
    };
    s.create_service_account(&sa, draft()).await.unwrap();
    bind(
        s,
        n + 50,
        BindingSubject::Principal {
            id,
            kind: PrincipalKind::ServiceAccount,
        },
    )
    .await;
    id
}

async fn bind(s: &impl IdentityRepo, n: u8, subject: BindingSubject) {
    let b = NewBinding {
        id: ulid(n).parse::<BindingId>().unwrap(),
        org_id: OrgId::default(),
        role: RoleName::new("admin").unwrap(),
        scope: Scope::Global,
        subject,
        created_by: ActorRef::system(),
        now: TimestampMs::from_millis(0),
    };
    s.insert_binding(&b, draft()).await.unwrap();
}

fn token(age_days: i64, now: TimestampMs) -> TokenInfo {
    TokenInfo {
        description: "bootstrap".into(),
        created_time: Some(prost_types::Timestamp {
            seconds: now.as_millis() / 1000 - age_days * 86_400,
            nanos: 0,
        }),
        ..TokenInfo::default()
    }
}

#[test]
fn doctor_d17_admin() {
    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let (fake, store) = fake_store();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let d17 = |store: &DoctorStore| check(&host.doctor(Ok(&api), Ok(store), false), "D17");

    // A disabled admin and a bound group with no enabled member: no admin at all.
    rt.block_on(async {
        let id = admin(&*fake, 1, "old-admin").await;
        fake.set_disabled(&id, true, TimestampMs::from_millis(1), draft())
            .await
            .unwrap();
        let group = GroupKey {
            issuer: IssuerUrl::new("https://idp.example.com").unwrap(),
            name: "ops".into(),
        };
        bind(&*fake, 70, BindingSubject::Group(group)).await;
    });
    let none = d17(&store);
    assert_eq!(none.result, Level::Fail, "{none:?}");
    assert!(none.detail.contains("no enabled global admin"), "{none:?}");

    // One enabled holder; Slack off; no bootstrap token.
    rt.block_on(admin(&*fake, 2, "bootstrap-admin"));
    let one = d17(&store);
    assert_eq!(one.result, Level::Ok, "{one:?}");
    assert!(one.detail.contains("Slack not configured"), "{one:?}");

    // A 40-day-old bootstrap token warns; a 2-day-old one does not.
    let now = fort_cli::ops::sys::Sys::now(&host);
    *api.tokens.lock().unwrap() = Ok(vec![token(40, now)]);
    let old = d17(&store);
    assert_eq!(old.result, Level::Warn, "{old:?}");
    assert!(old.fix.contains("OIDC"), "{old:?}");
    *api.tokens.lock().unwrap() = Ok(vec![token(2, now)]);
    assert_eq!(d17(&store).result, Level::Ok);

    // An identity store this release cannot read fails closed.
    let (_, mut blind) = fake_store();
    blind.identity = None;
    let unavailable = d17(&blind);
    assert_eq!(unavailable.result, Level::Fail, "{unavailable:?}");
    assert!(
        unavailable.detail.contains("identity store not available"),
        "{unavailable:?}"
    );
}

#[test]
fn doctor_d17_oidc_and_no_api() {
    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let (fake, store) = fake_store();
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(admin(&*fake, 2, "bootstrap-admin"));
    let d17 = |store: &DoctorStore| check(&host.doctor(Ok(&api), Ok(store), false), "D17");
    // An OIDC issuer whose discovery does not answer warns.
    *api.auth_config.lock().unwrap() = Ok(GetAuthConfigResponse {
        issuers: vec![fort_proto::v1::AuthIssuer {
            name: "corp".into(),
            issuer: "https://idp.example.com".into(),
            ..fort_proto::v1::AuthIssuer::default()
        }],
    });
    host.answer(
        bin::CURL,
        &[
            "--silent",
            "--output",
            "/dev/null",
            "--max-time",
            "5",
            "--write-out",
            "%{http_code}",
            "https://idp.example.com/.well-known/openid-configuration",
        ],
        ok("503"),
    );
    let oidc = d17(&store);
    assert_eq!(oidc.result, Level::Warn, "{oidc:?}");
    assert!(oidc.detail.contains("corp"), "{oidc:?}");

    // No API: fail.
    let no_api = check(
        &host.doctor(Err("no fortd".into()), Ok(&store), false),
        "D17",
    );
    assert_eq!(no_api.result, Level::Fail, "{no_api:?}");
}

#[test]
fn doctor_d17_slack_on_warns() {
    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let (fake, store) = fake_store();
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(admin(&*fake, 2, "bootstrap-admin"));
    let path = host.root.0.path("/etc/fort/fortd.toml");
    let mut toml = std::fs::read_to_string(&path).unwrap();
    // `fort up` renders `[slack]` with `enabled = false`; turn it on with what it requires.
    let on = "[slack]\nenabled = true\napp_id = \"A0123\"\nteam_id = \"T0123\"\n\
              default_channel = \"C0123\"\n";
    assert!(toml.contains("[slack]\nenabled = false\n"), "{toml}");
    toml = toml.replace("[slack]\nenabled = false\n", on);
    std::fs::write(&path, toml).unwrap();
    let d17 = check(&host.doctor(Ok(&api), Ok(&store), false), "D17");
    assert_eq!(d17.result, Level::Warn, "{d17:?}");
    assert!(d17.detail.contains("does not report Slack"), "{d17:?}");
}

/// The given active stops; engaging or releasing is refused.
struct Stops(Vec<StopRecord>);

#[async_trait]
impl StopRepo for Stops {
    async fn engage(&self, _: &StopUnit) -> Result<EngageRow, StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn release(&self, _: &ReleaseUnit) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn load_active(&self) -> Result<Vec<StopRecord>, StoreError> {
        Ok(self.0.clone())
    }
}

#[test]
fn doctor_d03_schema_and_backups() {
    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let (state, ledger) = (shipped_version(Db::State), shipped_version(Db::Ledger));
    let (_, mut store) = fake_store();
    store.meta = versions(state, ledger);

    // At the shipped versions with no backup yet: warn.
    let d03 = check(&host.doctor(Ok(&api), Ok(&store), false), "D03");
    assert_eq!(d03.result, Level::Warn, "{d03:?}");
    assert!(
        d03.detail.contains(&format!("state.db {state}/{state}")),
        "{d03:?}"
    );
    assert!(d03.detail.contains("backups: none"), "{d03:?}");

    // A backup of each: ok, naming the newest.
    let dir = host.root.0.path("/var/lib/fort/backups");
    std::fs::create_dir_all(&dir).unwrap();
    for name in [
        format!("state-{state}-20261021T101500Z.db"),
        format!("state-{state}-20261101T101500Z.db"),
        format!("ledger-{ledger}-20261101T101500Z.db"),
    ] {
        std::fs::write(dir.join(name), b"").unwrap();
    }
    let d03 = check(&host.doctor(Ok(&api), Ok(&store), false), "D03");
    assert_eq!(d03.result, Level::Ok, "{d03:?}");
    assert!(d03.detail.contains("state-"), "{d03:?}");
    assert!(d03.detail.contains("20261101T101500Z"), "{d03:?}");
    assert!(!d03.detail.contains("20261021T101500Z"), "{d03:?}");

    // A database newer than the binary fails.
    store.meta = versions(state + 1, ledger);
    let d03 = check(&host.doctor(Ok(&api), Ok(&store), false), "D03");
    assert_eq!(d03.result, Level::Fail, "{d03:?}");
    assert!(d03.detail.contains("newer than this binary"), "{d03:?}");

    // No store: D03 fails.
    let blind = host.doctor(Ok(&api), Err("state.db cannot be opened".into()), false);
    assert_eq!(check(&blind, "D03").result, Level::Fail);
}

#[test]
fn doctor_d16_stops() {
    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let (_, mut store) = fake_store();
    let blind = host.doctor(Ok(&api), Err("state.db cannot be opened".into()), false);
    let d16 = check(&blind, "D16");
    assert_eq!(d16.result, Level::Fail, "{d16:?}");
    assert!(d16.detail.contains("group fort"), "{d16:?}");

    // D16 lists active stops.
    assert_eq!(
        check(&host.doctor(Ok(&api), Ok(&store), false), "D16").detail,
        "no active stop"
    );
    let agent: AgentId = ulid(5).parse().unwrap();
    store.stops = Arc::new(Stops(vec![StopRecord {
        id: ulid(6).parse::<StopId>().unwrap(),
        scope: StopScope::Agent(agent),
        stopped_by: ActorRef::system(),
        via: StopVia::Cli,
        reason: None,
        stopped_at: TimestampMs::from_millis(0),
        released_by: None,
        released_at: None,
    }]));
    let d16 = check(&host.doctor(Ok(&api), Ok(&store), false), "D16");
    assert_eq!(d16.result, Level::Info, "{d16:?}");
    assert!(d16.detail.contains(&agent.to_string()), "{d16:?}");
}
