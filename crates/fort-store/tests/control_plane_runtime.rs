//! M08f2: the SQLite agent lifecycle, `SandboxMapRepo`, `RuntimeOpRepo` and `ProbeRepo`
//! (design/15 §2.2, §2.5.4; design/06 §3.5.1, §3.11): the shared suites on SQLite, the live
//! sandbox index (RTM-008), the one-transaction units (RTM-006, LED-017) and the store side of
//! TRU-003 (`probe`).
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests inject faults and read what is on disk with plain SQL (ARC-010 governs store \
              code), and their helpers may fail loudly"
)]

#[path = "control_plane_apply/harness.rs"]
mod harness;
#[path = "control_plane_runtime/probe.rs"]
mod probe;

use std::fmt::Write as _;

use fort_core::ledger::payload::{AgentChange, AgentSection, EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::policy_ir::{AgentKey, AgentName, CompilerVersion, IrHash, ProjectName};
use fort_core::runtime::{ApplyId, IntentHashes, OpId, SandboxName, WorkspaceRef};
use fort_core::toolhost::SpecHash;
use fort_core::{ActorRef, AgentRef, BundleHash, EngineId, Generation, OrgId, SandboxId};
use fort_store::StoreError;
use fort_store::repos::{AgentRepo, BundleRepo, ProbeRepo, RuntimeOpRepo, SandboxMapRepo};
use fort_store::types::{
    AgentStatus, BeginGeneration, CommitApply, Desired, DesiredAgent, DesiredProject,
    DesiredToolServer, LinkSandbox, ProbeRows, StageApply, StoredBundle, TimestampMs,
};
use harness::Harness;
use sha2::{Digest, Sha256};
use ulid::Ulid;

const T0: i64 = 1_700_000_000_000;

fn at(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

fn ulid(n: u8) -> Ulid {
    Ulid::from_parts(1_700_000_000_000, n.into())
}

fn op(n: u8) -> OpId {
    format!("00000000-0000-4000-8000-{n:012x}").parse().unwrap()
}

fn bundle(n: u8) -> StoredBundle {
    StoredBundle {
        hash: BundleHash::from_bytes([n; 32]),
        ir_hash: IrHash::from_bytes([n; 32]),
        schema_version: 1,
        ir_version: 1,
        compiler_version: CompilerVersion::new("0.1.0").unwrap(),
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        source_tar: vec![n],
        ir_json: "{}".to_owned(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: at(T0),
        created_by: ActorRef::system(),
    }
}

/// Agent `project/name` with intent hashes `n`, added.
fn agent(project: &str, name: &str, n: u8) -> DesiredAgent {
    let intent = Sha256::new().chain_update([n; 32]).chain_update([n; 32]);
    let image = format!("registry.example/fort/agent@sha256:{}", "ab".repeat(32));
    DesiredAgent {
        key: AgentKey {
            project: ProjectName::new(project).unwrap(),
            agent: AgentName::new(name).unwrap(),
        },
        image: image.parse().unwrap(),
        spec_json: "{}".to_owned(),
        spec_version: 1,
        hashes: IntentHashes {
            static_hash: [n; 32],
            network_hash: [n; 32],
            intent_hash: intent.finalize().into(),
        },
        change: Some(AgentChange::Added),
        sections: vec![
            AgentSection::Network,
            AgentSection::Rules,
            AgentSection::Static,
        ],
    }
}

/// Probe run `n`: agent `fort-probe/probe` and tool server `ops`, on bundle 200.
fn probe_rows(n: u8) -> ProbeRows {
    let a = agent("fort-probe", "probe", 200);
    ProbeRows {
        probe_id: ApplyId::from_ulid(ulid(n)),
        bundle_hash: bundle(200).hash,
        tool_server: DesiredToolServer {
            project: ProjectName::new("fort-probe").unwrap(),
            name: "ops".parse().unwrap(),
            image: a.image.clone(),
            spec_json: "{}".to_owned(),
            spec_version: 1,
            spec_hash: SpecHash::from_bytes([7; 32]),
            desired: Desired::Present,
        },
        agents: vec![a],
    }
}

impl Harness {
    /// Applies bundle 1 with agent `proj/worker` and returns it.
    async fn worker(&self) -> AgentRef {
        let apply_id = ApplyId::from_ulid(ulid(1));
        let stage = StageApply {
            apply_id,
            org_id: OrgId::default(),
            bundle: bundle(1),
            expected_active: None,
            applied_by: ActorRef::system(),
            request_id: None,
            diff_json: "{}".to_owned(),
            diff_version: 1,
            now: at(T0),
            step_up_use: None,
        };
        self.store.stage_apply(stage).await.unwrap();
        let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
        let record = LedgerDraft::new(
            StreamId::new("system").unwrap(),
            at(T0),
            Actor::System {},
            None,
            body,
        );
        let commit = CommitApply {
            apply_id,
            org_id: OrgId::default(),
            projects: vec![DesiredProject {
                name: ProjectName::new("proj").unwrap(),
                desired: Desired::Present,
            }],
            agents: vec![agent("proj", "worker", 1)],
            tool_servers: vec![],
            labels: vec![],
            record: record.unwrap(),
            now: at(T0),
        };
        let ids = self.store.commit_apply(commit).await.unwrap().1;
        ids.into_values().next().unwrap()
    }

    /// Generation `n`'s begin of `a`, against the row as stored.
    async fn begin(&self, a: &AgentRef, n: u8) -> BeginGeneration {
        let rec = AgentRepo::get(&self.store, a.id).await.unwrap().unwrap();
        BeginGeneration {
            id: a.id,
            expected_status: rec.status,
            expected_generation: rec.generation,
            op: op(n),
            target: SandboxName::new(format!("a{n:018}")).unwrap(),
            payload_digest: [n; 32],
            now: at(T0),
        }
    }

    /// The sandbox `sbx-<n>` of `a`'s generation `n`, created by op `n`.
    fn link_of(a: &AgentRef, n: u8) -> LinkSandbox {
        LinkSandbox {
            sandbox_id: SandboxId::new(format!("sbx-{n}")).unwrap(),
            agent_id: a.id,
            generation: Generation::new(n.into()).unwrap(),
            name: SandboxName::new(format!("a{n:018}")).unwrap(),
            workspace: WorkspaceRef::new(a.project_name.as_str()).unwrap(),
            bundle_hash: bundle(1).hash,
            hashes: agent("proj", "worker", 1).hashes,
            op: op(n),
            adopted: false,
            agent_status: AgentStatus::Running,
            now: at(T0 + i64::from(n)),
        }
    }

    async fn count(&self, sql: &str) -> i64 {
        self.scalar(sql.to_owned()).await
    }
}

// contract: ARC-010, RTM-004 (the shared suite: removal completion keeps the row)
#[tokio::test]
async fn conformance_agent_sqlite() {
    let outcome = fort_store::conformance::agents::run(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

// contract: API-007 (the shared suite: reserve, finish, abandon and `request_restart`)
#[tokio::test]
async fn conformance_api_requests_sqlite() {
    let outcome = fort_store::conformance::api_requests::run(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

// contract: RTM-008
#[tokio::test]
async fn conformance_sandbox_sqlite() {
    let outcome = fort_store::conformance::sandboxes::run(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

// contract: RTM-002, RTM-006
#[tokio::test]
async fn conformance_runtime_op_sqlite() {
    let outcome = fort_store::conformance::runtime_ops::run(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

// contract: RTM-011
// contract: ARC-009
// contract: ARC-010
#[tokio::test]
async fn conformance_runtime_stop_sqlite() {
    assert_eq!(
        fort_store::conformance::runtime_stop::run(async || Harness::new().await).await,
        Ok(())
    );
}

// contract: RTM-005 (no secret column), RTM-006 (a rotation's op with the row)
#[tokio::test]
async fn conformance_provider_sqlite() {
    let outcome = fort_store::conformance::providers::run(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

// contract: TRU-003 (store side: the shared probe suite)
#[tokio::test]
async fn conformance_probe_sqlite() {
    let outcome = fort_store::conformance::probe::run(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

/// A raw second live row for `a`, past the repository's check, fails on the index itself.
async fn index_holds_past_the_repository(h: &Harness, a: &AgentRef) {
    let bypass = format!(
        "INSERT INTO sandboxes (sandbox_id, agent_id, generation, sandbox_name, workspace, \
         bundle_hash, intent_static_hash, intent_network_hash, last_op_id, created_at) \
         SELECT 'sbx-raw', agent_id, 9, 'a000000000000000009', workspace, bundle_hash, \
         intent_static_hash, intent_network_hash, last_op_id, created_at FROM sandboxes \
         WHERE agent_id = '{}'",
        a.id
    );
    let err = h.try_exec(bypass).await.unwrap_err();
    let code = err
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .unwrap();
    assert_eq!(code, "2067", "SQLITE_CONSTRAINT_UNIQUE: {err}");
}

// contract: RTM-008
#[tokio::test]
async fn rtm_008_unique_live_sandbox_index() {
    let h = Harness::new().await;
    let index = "SELECT count(*) FROM sqlite_master WHERE type = 'index' \
                 AND name = 'sandboxes_one_live' AND sql LIKE '%UNIQUE INDEX%(agent_id)%' \
                 AND sql LIKE '%WHERE ended_at IS NULL%'";
    assert_eq!(h.count(index).await, 1);
    let a = h.worker().await;
    h.store
        .begin_generation(h.begin(&a, 1).await)
        .await
        .unwrap();
    h.store.link(Harness::link_of(&a, 1)).await.unwrap();
    h.store
        .begin_generation(h.begin(&a, 2).await)
        .await
        .unwrap();

    // Generation 2 cannot link while 1 is live, and the refusal writes nothing.
    let got = h
        .store
        .link(Harness::link_of(&a, 2))
        .await
        .map(|r| r.sandbox_id);
    assert_eq!(got, Err(StoreError::Constraint("sandboxes_one_live")));
    let open: Vec<_> = h
        .store
        .open_ops()
        .await
        .unwrap()
        .iter()
        .map(|o| o.id)
        .collect();
    assert_eq!(open, [op(2)]);
    let rec = AgentRepo::get(&h.store, a.id).await.unwrap().unwrap();
    assert_eq!(rec.status, AgentStatus::Creating);
    assert_eq!(h.count("SELECT count(*) FROM sandboxes").await, 1);

    index_holds_past_the_repository(&h, &a).await;

    // An ended row does not count.
    let first = SandboxId::new("sbx-1").unwrap();
    h.store.end(&first, at(T0 + 5)).await.unwrap();
    h.store.link(Harness::link_of(&a, 2)).await.unwrap();
    let live = h.store.live_all().await.unwrap();
    assert_eq!(
        live.iter()
            .map(|s| s.sandbox_id.as_str())
            .collect::<Vec<_>>(),
        ["sbx-2"]
    );
}

/// After `UPDATE crash_at SET n = k`, the `k`-th row insert or update on one of `tables`
/// aborts its statement, as if the process died there (the `api_006` method).
async fn install_crash(h: &Harness, tables: &[&str]) {
    let mut sql = "CREATE TABLE crash_at (n INTEGER NOT NULL) STRICT; \
                   INSERT INTO crash_at (n) VALUES (0);"
        .to_owned();
    for table in tables {
        for op in ["INSERT", "UPDATE"] {
            write!(
                sql,
                "CREATE TRIGGER crash_{table}_{op} AFTER {op} ON {table} \
                 WHEN (SELECT n FROM crash_at) > 0 BEGIN UPDATE crash_at SET n = n - 1; \
                 SELECT RAISE(ABORT, 'injected crash') WHERE (SELECT n FROM crash_at) = 0; END;"
            )
            .unwrap();
        }
    }
    h.exec(sql).await;
}

async fn arm(h: &Harness, n: i64) {
    h.exec(format!("UPDATE crash_at SET n = {n}")).await;
}

/// What the lifecycle units change, read on the second connection.
async fn lifecycle_on_disk(h: &Harness) -> Vec<i64> {
    let mut out = vec![];
    for sql in [
        "SELECT coalesce(sum(generation), 0) FROM agents",
        "SELECT count(*) FROM agents WHERE status = 'running'",
        "SELECT count(*) FROM runtime_ops",
        "SELECT count(*) FROM runtime_ops WHERE state = 'issued'",
        "SELECT count(*) FROM sandboxes",
    ] {
        out.push(h.count(sql).await);
    }
    out
}

/// Fails `unit` at each of its `writes` row writes: every attempt is an error and leaves the
/// database as it was.
async fn crash_each<F: AsyncFn() -> Result<(), StoreError>>(h: &Harness, writes: i64, unit: F) {
    let before = lifecycle_on_disk(h).await;
    for n in 1..=writes {
        arm(h, n).await;
        let got = unit().await;
        arm(h, 0).await;
        assert!(got.is_err(), "crash at write {n}: got {got:?}");
        assert_eq!(
            lifecycle_on_disk(h).await,
            before,
            "write {n} left a partial unit"
        );
    }
}

// contract: RTM-006
#[tokio::test]
async fn rtm_006_begin_and_link_are_one_tx() {
    let h = Harness::new().await;
    let a = h.worker().await;
    install_crash(&h, &["agents", "runtime_ops", "sandboxes"]).await;
    let begin = h.begin(&a, 1).await;
    // The generation and its op.
    crash_each(&h, 2, async || {
        h.store.begin_generation(begin.clone()).await.map(|_| ())
    })
    .await;
    h.store.begin_generation(begin).await.unwrap();
    // The op's result, the sandbox and the agent's status.
    let link = Harness::link_of(&a, 1);
    crash_each(&h, 3, async || h.store.link(link.clone()).await.map(|_| ())).await;
    h.store.link(link).await.unwrap();
    assert_eq!(lifecycle_on_disk(&h).await, [1, 1, 1, 0, 1]);
}

#[tokio::test]
async fn runtime_rows_corrupt() {
    let h = Harness::new().await;
    let a = h.worker().await;
    h.store
        .begin_generation(h.begin(&a, 1).await)
        .await
        .unwrap();
    h.exec("UPDATE runtime_ops SET kind = 'bogus'".to_owned())
        .await;
    assert_eq!(h.store.open_ops().await, Err(StoreError::Corrupt));
    h.exec("UPDATE runtime_ops SET kind = 'create_sandbox'".to_owned())
        .await;
    h.store.link(Harness::link_of(&a, 1)).await.unwrap();
    h.exec("UPDATE sandboxes SET workspace = 'Not-A-Workspace'".to_owned())
        .await;
    assert_eq!(h.store.live_all().await, Err(StoreError::Corrupt));

    h.store.put_bundle(&bundle(200)).await.unwrap();
    h.store.create_rows(&probe_rows(50), at(T0)).await.unwrap();
    h.exec("UPDATE labels SET value = 'not-a-run' WHERE key = 'fort.io/probe'".to_owned())
        .await;
    assert_eq!(h.store.leftovers().await, Err(StoreError::Corrupt));
}
