//! State written through the store's own repositories (fortd's tests hold no SQL, ARC-009),
//! between a first start that migrated the databases and the start under test.

use std::path::Path;
use std::sync::Arc;

use fort_core::ledger::payload::{AgentChange, AgentSection, EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::policy_ir::{
    AgentKey, AgentName, CompilerVersion, ImageRef, IrHash, ProjectName, ServerName,
};
use fort_core::runtime::{ApplyId, IntentHashes};
use fort_core::toolhost::SpecHash;
use fort_core::{ActorRef, BundleHash, EngineId, OrgId};
use fort_store::repos::{BundleRepo, ProbeRepo};
use fort_store::sqlite::{Db, SqliteDb, SqliteOptions, SqliteStore};
use fort_store::types::{
    CommitApply, Desired, DesiredAgent, DesiredProject, DesiredToolServer, ProbeRows, StageApply,
    StoredBundle, TimestampMs,
};
use ulid::Ulid;

const T0: i64 = 1_700_000_000_000;

/// The install's two databases, opened for writing; closed by [`Seeded::close`].
pub(crate) struct Seeded {
    pub(crate) store: SqliteStore,
    state: Arc<SqliteDb>,
    ledger: Arc<SqliteDb>,
}

impl Seeded {
    pub(crate) async fn open(data: &Path) -> Self {
        let o = SqliteOptions::default();
        let state = Arc::new(
            SqliteDb::open(Db::State, &data.join("state.db"), &o)
                .await
                .unwrap(),
        );
        let ledger = Arc::new(
            SqliteDb::open(Db::Ledger, &data.join("ledger.db"), &o)
                .await
                .unwrap(),
        );
        let store = SqliteStore::new(state.clone(), ledger.clone()).unwrap();
        Self {
            store,
            state,
            ledger,
        }
    }

    pub(crate) async fn close(self) {
        self.state.close().await;
        self.ledger.close().await;
    }
}

fn draft() -> LedgerDraft {
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let at = TimestampMs::from_millis(T0);
    LedgerDraft::new(
        StreamId::new("system").unwrap(),
        at,
        Actor::System {},
        None,
        body,
    )
    .unwrap()
}

fn image() -> ImageRef {
    format!("registry.example/fort/agent@sha256:{}", "ab".repeat(32))
        .parse()
        .unwrap()
}

/// A stored bundle `n` compiled for IR version `ir_version`, with an IR that is never decoded.
pub(crate) fn bundle(n: u8, ir_version: u32) -> StoredBundle {
    StoredBundle {
        hash: BundleHash::from_bytes([n; 32]),
        ir_hash: IrHash::from_bytes([n; 32]),
        schema_version: 1,
        ir_version,
        compiler_version: CompilerVersion::new("0.1.0").unwrap(),
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        source_tar: vec![n],
        ir_json: "{}".to_owned(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: TimestampMs::from_millis(T0),
        created_by: ActorRef::system(),
    }
}

/// Stages and commits `b` as the org's active bundle, with no agents.
pub(crate) async fn activate(s: &SqliteStore, n: u128, b: StoredBundle) {
    activate_with(s, n, b, Vec::new()).await;
}

/// Stages and commits `b` over the active bundle, declaring project `acme` and `servers`.
pub(crate) async fn activate_with(
    s: &impl BundleRepo,
    n: u128,
    b: StoredBundle,
    servers: Vec<DesiredToolServer>,
) {
    let apply_id = ApplyId::from_ulid(Ulid::from_parts(1_700_000_000_000, n));
    let now = TimestampMs::from_millis(T0);
    let stage = StageApply {
        apply_id,
        org_id: OrgId::default(),
        bundle: b,
        expected_active: s
            .active(&OrgId::default())
            .await
            .unwrap()
            .map(|a| a.bundle_hash),
        applied_by: ActorRef::system(),
        request_id: None,
        diff_json: "{}".to_owned(),
        diff_version: 1,
        now,
        step_up_use: None,
    };
    s.stage_apply(stage).await.unwrap();
    let commit = CommitApply {
        apply_id,
        org_id: OrgId::default(),
        projects: vec![DesiredProject {
            name: ProjectName::new("acme").unwrap(),
            desired: Desired::Present,
        }],
        agents: Vec::new(),
        tool_servers: servers,
        labels: Vec::new(),
        record: draft(),
        now,
    };
    s.commit_apply(commit).await.unwrap();
}

/// A probe run's rows left by a crashed process (R101): agent `fort-probe/probe` and its
/// tool server.
pub(crate) async fn probe_leftover(s: &SqliteStore) {
    let b = bundle(200, fort_core::policy_ir::IR_VERSION);
    s.put_bundle(&b).await.unwrap();
    let hashes = IntentHashes {
        static_hash: [9; 32],
        network_hash: [9; 32],
        intent_hash: [9; 32],
    };
    let rows = ProbeRows {
        probe_id: ApplyId::from_ulid(Ulid::from_parts(1_700_000_000_000, 77)),
        bundle_hash: b.hash,
        tool_server: DesiredToolServer {
            project: ProjectName::new("fort-probe").unwrap(),
            name: ServerName::new("ops").unwrap(),
            image: image(),
            spec_json: "{}".to_owned(),
            spec_version: 1,
            spec_hash: SpecHash::from_bytes([7; 32]),
            desired: Desired::Present,
        },
        agents: vec![DesiredAgent {
            key: AgentKey {
                project: ProjectName::new("fort-probe").unwrap(),
                agent: AgentName::new("probe").unwrap(),
            },
            image: image(),
            spec_json: "{}".to_owned(),
            spec_version: 1,
            hashes,
            change: Some(AgentChange::Added),
            sections: vec![
                AgentSection::Network,
                AgentSection::Rules,
                AgentSection::Static,
            ],
        }],
    };
    s.create_rows(&rows, TimestampMs::from_millis(T0))
        .await
        .unwrap();
}

/// An agent deployed from a real compiled bundle, with a live sandbox, then stopped.
pub(crate) struct Stopped {
    pub(crate) agent: fort_core::AgentRef,
    pub(crate) generation: fort_core::Generation,
    pub(crate) sandbox: fort_core::SandboxId,
    pub(crate) bundle: BundleHash,
}

/// The sandbox id the supervisor's JWT names.
pub(crate) const SANDBOX: &str = "11111111-2222-4333-8444-555555555555";

/// The one-agent bundle `acme/bot` as a source directory; `comment` is appended to its
/// project file, so a different comment is a different bundle.
pub(crate) fn source_dir(comment: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fortd-src-{}-{}",
        std::process::id(),
        Ulid::generate()
    ));
    let image = format!("ghcr.io/acme/bot@sha256:{}", "2".repeat(64));
    let files = [
        ("fort.yaml", "kind: Bundle\nschema_version: 1\n".to_owned()),
        (
            "projects/acme/project.yaml",
            format!("kind: Project\nname: acme\n{comment}"),
        ),
        (
            "projects/acme/agents/bot.yaml",
            format!(
                "kind: Agent\nname: bot\nimage: {image}\ncommand: [\"/bin/bot\"]\nbinaries: [\"/bin/bot\"]\n"
            ),
        ),
    ];
    for (path, body) in files {
        let p = dir.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
    dir
}

/// The canonical tar of [`source_dir`] and its bundle hash.
pub(crate) fn source(comment: &str) -> (Vec<u8>, BundleHash) {
    let dir = source_dir(comment);
    let out =
        fort_warden_policy::canonical_bundle(&fort_warden_policy::BundleSource::Dir(dir.clone()));
    std::fs::remove_dir_all(&dir).unwrap();
    let out = out.unwrap();
    (out.tar, out.hash)
}

/// The canonical tar of [`source_dir`], as `fort apply` sends it.
pub(crate) fn source_tar(comment: &str) -> Vec<u8> {
    let dir = source_dir(comment);
    let out =
        fort_warden_policy::canonical_bundle(&fort_warden_policy::BundleSource::Dir(dir.clone()));
    std::fs::remove_dir_all(&dir).unwrap();
    out.unwrap().tar
}

/// The one-agent bundle `acme/bot`, compiled as the API compiles it.
pub(crate) fn compiled() -> fort_warden_policy::Compiled {
    let dir = source_dir("");
    let env = fort_warden_policy::CompileEnv {
        engine: Arc::new(fort_warden_cedar::CedarEngine),
        provider_hosts: Vec::new(),
        provider_env_names: std::collections::BTreeSet::new(),
        server: None,
        allow_reserved_projects: false,
    };
    let out =
        fort_warden_policy::compile(&fort_warden_policy::BundleSource::Dir(dir.clone()), &env);
    std::fs::remove_dir_all(&dir).unwrap();
    out.unwrap()
}

/// Seeds [`Stopped`] (STP-002): [`deployed`], then a persisted stop of that agent.
pub(crate) async fn deployed_and_stopped(s: &SqliteStore) -> Stopped {
    let d = deployed(s, fort_core::policy_ir::IR_VERSION).await;
    stop_agent(s, d.agent.id).await;
    d
}

/// Seeds the bundle as active, recorded as compiled for `ir_version`, with agent `acme/bot`,
/// its generation begun and its sandbox linked.
#[allow(
    clippy::too_many_lines,
    reason = "one seeded deployment, every row in order"
)]
pub(crate) async fn deployed(s: &SqliteStore, ir_version: u32) -> Stopped {
    use fort_core::runtime::{OpId, SandboxName, WorkspaceRef};
    use fort_store::repos::{AgentRepo, SandboxMapRepo};
    use fort_store::types::{AgentStatus, BeginGeneration, LinkSandbox};
    let mut c = compiled();
    c.ir.ir_version = ir_version;
    let ir = &c.ir;
    let b = StoredBundle {
        hash: ir.bundle_hash,
        ir_hash: ir.ir_hash,
        schema_version: ir.source_schema_version,
        ir_version: ir.ir_version,
        compiler_version: ir.compiler_version.clone(),
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        source_tar: c.tar.clone(),
        ir_json: serde_json::to_string(ir).unwrap(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: TimestampMs::from_millis(T0),
        created_by: ActorRef::system(),
    };
    let hashes = IntentHashes {
        static_hash: [3; 32],
        network_hash: [3; 32],
        intent_hash: [3; 32],
    };
    let key = AgentKey {
        project: ProjectName::new("acme").unwrap(),
        agent: AgentName::new("bot").unwrap(),
    };
    let apply_id = ApplyId::from_ulid(Ulid::from_parts(1_700_000_000_000, 9));
    let now = TimestampMs::from_millis(T0);
    s.stage_apply(StageApply {
        apply_id,
        org_id: OrgId::default(),
        bundle: b.clone(),
        expected_active: None,
        applied_by: ActorRef::system(),
        request_id: None,
        diff_json: "{}".to_owned(),
        diff_version: 1,
        now,
        step_up_use: None,
    })
    .await
    .unwrap();
    let (_, ids) = s
        .commit_apply(CommitApply {
            apply_id,
            org_id: OrgId::default(),
            projects: vec![DesiredProject {
                name: key.project.clone(),
                desired: Desired::Present,
            }],
            agents: vec![DesiredAgent {
                key: key.clone(),
                image: image(),
                spec_json: "{}".to_owned(),
                spec_version: 1,
                hashes,
                change: Some(AgentChange::Added),
                sections: vec![
                    AgentSection::Network,
                    AgentSection::Rules,
                    AgentSection::Static,
                ],
            }],
            tool_servers: Vec::new(),
            labels: Vec::new(),
            record: draft(),
            now,
        })
        .await
        .unwrap();
    let agent = ids.get(&key).unwrap().clone();
    let rec = AgentRepo::get(s, agent.id).await.unwrap().unwrap();
    let op = "00000000-0000-4000-8000-000000000009"
        .parse::<OpId>()
        .unwrap();
    let target = SandboxName::new("a000000000000000009").unwrap();
    let begin = BeginGeneration {
        id: agent.id,
        expected_status: rec.status,
        expected_generation: rec.generation,
        op,
        target: target.clone(),
        payload_digest: [0; 32],
        now,
    };
    let (rec, _) = s.begin_generation(begin).await.unwrap();
    let generation = rec.generation.unwrap();
    let sandbox = fort_core::SandboxId::new(SANDBOX).unwrap();
    s.link(LinkSandbox {
        sandbox_id: sandbox.clone(),
        agent_id: agent.id,
        generation,
        name: target,
        workspace: WorkspaceRef::new("acme").unwrap(),
        bundle_hash: rec.bundle_hash,
        hashes: rec.hashes,
        op,
        adopted: false,
        agent_status: AgentStatus::Running,
        now,
    })
    .await
    .unwrap();
    Stopped {
        agent,
        generation,
        sandbox,
        bundle: b.hash,
    }
}

/// A persisted stop of `agent`, as `StopAgent` records it.
pub(crate) async fn stop_agent(s: &SqliteStore, agent: fort_core::AgentId) {
    use fort_core::approval::{StopRecord, StopScope, StopVia};
    use fort_store::repos::StopRepo;
    use fort_store::types::StopUnit;
    let stop = StopRecord {
        id: fort_core::StopId::from_ulid(Ulid::from_parts(1_700_000_000_000, 10)),
        scope: StopScope::Agent(agent),
        stopped_by: ActorRef::system(),
        via: StopVia::Cli,
        reason: None,
        stopped_at: TimestampMs::from_millis(T0 + 1),
        released_by: None,
        released_at: None,
    };
    s.engage(&StopUnit {
        stop,
        org_id: OrgId::default(),
        outbox: vec![draft()],
    })
    .await
    .unwrap();
}
