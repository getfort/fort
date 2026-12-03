//! The start-up catalogue, served through the interceptor shell as the gateway reads it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::policy_ir::{CompilerVersion, EnvName, IrHash, ProjectName};
use fort_core::provider::{
    CredentialMode, ProviderEnv, ProviderId, ProviderName, ProviderParams, ProviderRecord,
    ProviderStatus,
};
use fort_core::runtime::ApplyId;
use fort_core::write_intent::WriteIntents;
use fort_core::{ActorRef, BundleHash, EngineId, ProjectId};
use fort_openshell::interceptor::InstanceRole;
use fort_openshell::profiles::Templates;
use fort_store::repos::{BundleRepo, ProjectRepo};
use fort_store::types::{
    CommitApply, Desired, DesiredProject, StageApply, StoredBundle, TimestampMs,
};
use fort_testkit::gateway::MockGateway;
use fort_testkit::supervisor::{TempDir, TokenMinter};
use fort_testkit::{FakeLedger, FakeStore, TestClock};
use fort_warden_gate::control_plane::GuardLimits;
use fort_warden_gate::{ControlPlaneGuardImpl, GuardDeps};

use super::*;

const T0: TimestampMs = TimestampMs::from_millis(1_700_000_000_000);

fn draft() -> LedgerDraft {
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    LedgerDraft::new(
        StreamId::new("system").unwrap(),
        T0,
        Actor::System {},
        None,
        body,
    )
    .unwrap()
}

/// Project `proj`, committed as an apply would.
async fn project(s: &FakeStore) -> ProjectId {
    let apply_id = ApplyId::from_ulid(ulid::Ulid::from_parts(9, 1));
    let bundle = StoredBundle {
        hash: BundleHash::from_bytes([1; 32]),
        ir_hash: IrHash::from_bytes([1; 32]),
        schema_version: 1,
        ir_version: 1,
        compiler_version: CompilerVersion::new("0.1.0").unwrap(),
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        source_tar: vec![1],
        ir_json: "{}".to_owned(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: T0,
        created_by: ActorRef::system(),
    };
    s.stage_apply(StageApply {
        apply_id,
        org_id: OrgId::default(),
        bundle,
        expected_active: None,
        applied_by: ActorRef::system(),
        request_id: None,
        diff_json: "{}".to_owned(),
        diff_version: 1,
        now: T0,
        step_up_use: None,
    })
    .await
    .unwrap();
    s.commit_apply(CommitApply {
        apply_id,
        org_id: OrgId::default(),
        projects: vec![DesiredProject {
            name: ProjectName::new("proj").unwrap(),
            desired: Desired::Present,
        }],
        agents: vec![],
        tool_servers: vec![],
        labels: vec![],
        record: draft(),
        now: T0,
    })
    .await
    .unwrap();
    let p = ProjectRepo::resolve(s, &OrgId::default(), "proj")
        .await
        .unwrap();
    p.unwrap().id
}

/// A provider `name` of `project`, rendered by `t` so its stored hash matches.
fn provider(n: u128, project: ProjectId, name: &str, params: ProviderParams) -> ProviderRecord {
    let (kind, key) = match params {
        ProviderParams::Openai {} => (ProviderKind::Openai, "OPENAI_API_KEY"),
        _ => (ProviderKind::Anthropic, "ANTHROPIC_API_KEY"),
    };
    let mut r = ProviderRecord {
        id: ProviderId::from_ulid(ulid::Ulid(n)),
        project_id: project,
        name: ProviderName::new(name).unwrap(),
        kind,
        mode: CredentialMode::ApiKey,
        params,
        template_version: 1,
        profile_id: format!("arc-proj-{name}"),
        profile_sha256: [0; 32],
        env: ProviderEnv {
            credential: vec![EnvName::new(key).unwrap()],
            plain: Vec::new(),
        },
        status: ProviderStatus::Ready {},
    };
    r.profile_sha256 = Templates::new().render(&r).unwrap().sha256;
    r
}

async fn shell(profiles: Arc<dyn ProfileCatalogSource>) -> (MockGateway, TempDir) {
    let dir = TempDir::new().unwrap();
    let minter = TokenMinter::new("fort-test").unwrap();
    let cfg = MockGateway::config(&dir, &minter).unwrap();
    let clock = TestClock::new(T0);
    let store = Arc::new(FakeStore::new());
    let intents = Arc::new(WriteIntents::new(
        WriteIntents::DEFAULT_TTL,
        WriteIntents::DEFAULT_CAPACITY,
        Arc::new(clock.clone()),
    ));
    let guard = ControlPlaneGuardImpl::new(GuardDeps {
        pinned: BTreeSet::new(),
        intents,
        middleware_name: "fort-mcp".into(),
        ledger: Arc::new(FakeLedger::new()),
        sandboxes: store.clone(),
        ops: store,
        clock: Arc::new(clock.clone()),
        limits: GuardLimits::default(),
    })
    .unwrap();
    let gw = MockGateway::start_serving(cfg, minter, Arc::new(guard), Arc::new(clock), profiles)
        .await
        .unwrap();
    (gw, dir)
}

// contract: PRV-007
#[tokio::test]
async fn prv_007_snapshot_equals_rendered_set() {
    let store = FakeStore::new();
    let p = project(&store).await;
    let rows = [
        provider(
            1,
            p,
            "anthropic",
            ProviderParams::Anthropic {
                auth: fort_core::provider::AnthropicAuth::XApiKey,
            },
        ),
        provider(2, p, "openai", ProviderParams::Openai {}),
        provider(
            3,
            p,
            "claude",
            ProviderParams::Anthropic {
                auth: fort_core::provider::AnthropicAuth::XApiKey,
            },
        ),
    ];
    for r in &rows {
        store.insert(r, draft()).await.unwrap();
    }
    store.delete(&rows[1].id, draft()).await.unwrap();
    // A row being deleted is still served: its OpenShell provider may still exist.
    let deleting = ProviderStatus::Deleting {};
    store.set_status(&rows[2].id, deleting, None).await.unwrap();
    let w = ProviderWiring::build(&store, &Templates::new())
        .await
        .unwrap();
    let (gw, _dir) = shell(w.profiles()).await;
    let token = gw.token(InstanceRole::Validate).unwrap();
    let (revision, ids) = gw
        .client(InstanceRole::Validate)
        .snapshot(Some(&token))
        .await
        .unwrap();
    assert_eq!(
        ids,
        [
            "arc-fort-probe-sentinel",
            "arc-proj-anthropic",
            "arc-proj-claude"
        ]
    );
    // The revision hashes every served (id, sha256): the rendered set, exactly.
    assert_eq!(revision, w.catalog.snapshot().revision);
    let served = w.catalog.snapshot().profiles;
    for r in [&rows[0], &rows[2]] {
        let got = served.iter().find(|s| s.id == r.profile_id).unwrap();
        assert_eq!(got.sha256, r.profile_sha256);
    }
    gw.shell.stop().await;
}

/// An Anthropic provider stored as v0.0.0 wrote it (`{"kind":"anthropic"}`), next to one with the
/// key as `Authorization: Bearer` (owner decision `3B` on #442): the catalogue builds, so an
/// upgraded install starts with no migration (§6.2).
#[tokio::test]
async fn prv_catalog_builds_with_registered_anthropic() {
    let store = FakeStore::new();
    let p = project(&store).await;
    let stored: ProviderParams =
        serde_json::from_value(serde_json::json!({"kind": "anthropic"})).unwrap();
    let bearer: ProviderParams =
        serde_json::from_value(serde_json::json!({"kind": "anthropic", "auth": "bearer"})).unwrap();
    store
        .insert(&provider(1, p, "anthropic", stored), draft())
        .await
        .unwrap();
    store
        .insert(&provider(2, p, "claude", bearer), draft())
        .await
        .unwrap();
    let w = ProviderWiring::build(&store, &Templates::new())
        .await
        .unwrap();
    let mut ids: Vec<_> = w
        .catalog
        .snapshot()
        .profiles
        .into_iter()
        .map(|p| p.id)
        .collect();
    ids.sort();
    assert_eq!(
        ids,
        [
            "arc-fort-probe-sentinel",
            "arc-proj-anthropic",
            "arc-proj-claude"
        ]
    );
}

/// A stored hash the templates no longer render is drift: fortd does not start (§6.2).
#[tokio::test]
async fn prv_catalog_drift_stops_start() {
    let store = FakeStore::new();
    let p = project(&store).await;
    let mut r = provider(
        1,
        p,
        "anthropic",
        ProviderParams::Anthropic {
            auth: fort_core::provider::AnthropicAuth::XApiKey,
        },
    );
    r.profile_sha256 = [9; 32];
    store.insert(&r, draft()).await.unwrap();
    let err = ProviderWiring::build(&store, &Templates::new())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            err,
            WiringError::Failed {
                component: "providers",
                ..
            }
        ),
        "{err}"
    );
    let empty = FakeStore::new();
    let w = ProviderWiring::build(&empty, &Templates::new())
        .await
        .unwrap();
    let ids: Vec<_> = w
        .catalog
        .snapshot()
        .profiles
        .into_iter()
        .map(|p| p.id)
        .collect();
    assert_eq!(ids, ["arc-fort-probe-sentinel"], "never an empty catalogue");
}

// contract: PRV-001
#[test]
fn prv_001_lint_reason_is_one_short_line() {
    // A newline, a tab and an escape become spaces; a long text is cut and says so.
    assert_eq!(clean("bad\nid\t\u{1b}[31mx"), "bad id  [31mx");
    assert_eq!(clean("  plain  "), "plain");
    let long = "é".repeat(500);
    let got = clean(&long);
    assert_eq!(got.chars().count(), REASON_MAX + 1, "cut, then the mark");
    assert!(got.ends_with('…'));
    assert_eq!(clean(&"a".repeat(REASON_MAX)), "a".repeat(REASON_MAX));
}

// SPA-625: a refresh wait shorter than OpenShell's 60 s sweep warns at start-up, naming
// the value and the sweep; the default and anything from 65 s up says nothing.
#[test]
fn refresh_wait_under_the_sweep_warns() {
    let with = |secs| {
        let cfg = fort_config::providers::ProvidersConfig {
            refresh_ready_timeout_secs: secs,
            ..Default::default()
        };
        super::refresh_wait_warning(&cfg)
    };
    for secs in [5, 30, 64] {
        let w = with(secs).expect("warns");
        assert!(w.contains(&format!("is {secs} s")), "{w}");
        assert!(w.contains("60 s sweep"), "{w}");
    }
    for secs in [65, 90, 300] {
        assert_eq!(with(secs), None, "{secs}");
    }
    let default = fort_config::providers::ProvidersConfig::default();
    assert_eq!(super::refresh_wait_warning(&default), None);
}
