//! M08f1b: the SQLite `BundleRepo::commit_apply` (design/15 §2.2, S9): the shared project, label
//! and bundle suites, the crash-injection test (API-006, R53), name reuse (RTM-004, R55) and
//! `policy_apply_id` (APR-003, R73).
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests write probe rows and inject faults with plain SQL (ARC-010 governs store \
              code), and their helpers may fail loudly"
)]

#[path = "control_plane_apply/harness.rs"]
mod harness;

use std::fmt::Write as _;

use AgentChange::{Added, Changed, Removed};
use Desired::{Absent, Present};
use fort_core::gate::AgentIds;
use fort_core::ledger::payload::{AgentChange, AgentSection, EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId, StreamRef};
use fort_core::policy_ir::{AgentKey, AgentName, CompilerVersion, IrHash, LabelKey, ProjectName};
use fort_core::runtime::{ApplyId, IntentHashes, ProjectState};
use fort_core::toolhost::{SpecHash, ToolServerId};
use fort_core::{ActorRef, AgentId, BundleHash, EngineId, OrgId, PrincipalId, ProjectId};
use fort_store::StoreError;
use fort_store::repos::{AgentRepo, BundleRepo, LedgerOutboxRepo, ProjectRepo, ToolServerRepo};
use fort_store::types::{
    ActiveBundle, AgentQuery, AgentRecord, AgentStatus, AgentTransition, ApplyRecord, ApplyState,
    BundleLabel, CommitApply, Desired, DesiredAgent, DesiredProject, DesiredToolServer,
    LabelTarget, Page, StageApply, StoredBundle, TimestampMs,
};
use harness::Harness;
use sha2::{Digest, Sha256};
use ulid::Ulid;

const T0: i64 = 1_700_000_000_000;

const ALL: &[AgentSection] = &[
    AgentSection::Network,
    AgentSection::Rules,
    AgentSection::Static,
];

fn at(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

fn apply_id(n: u8) -> ApplyId {
    ApplyId::from_ulid(Ulid::from_parts(1_700_000_000_000, n.into()))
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

fn key(k: &str) -> AgentKey {
    let (project, agent) = k.split_once('/').unwrap();
    AgentKey {
        project: ProjectName::new(project).unwrap(),
        agent: AgentName::new(agent).unwrap(),
    }
}

/// Agent `proj/a` with intent hashes `n`; an add touches every section, a change only `rules`.
fn agent(n: u8, change: Option<AgentChange>) -> DesiredAgent {
    let intent = Sha256::new().chain_update([n; 32]).chain_update([n; 32]);
    let image = format!("registry.example/fort/agent@sha256:{}", "ab".repeat(32));
    let sections = match change {
        Some(Added) => ALL,
        Some(Changed) => &[AgentSection::Rules],
        _ => &[],
    };
    DesiredAgent {
        key: key("proj/a"),
        image: image.parse().unwrap(),
        spec_json: "{}".to_owned(),
        spec_version: 1,
        hashes: IntentHashes {
            static_hash: [n; 32],
            network_hash: [n; 32],
            intent_hash: intent.finalize().into(),
        },
        change,
        sections: sections.to_vec(),
    }
}

fn server(desired: Desired) -> DesiredToolServer {
    DesiredToolServer {
        project: ProjectName::new("proj").unwrap(),
        name: "ops".parse().unwrap(),
        image: agent(0, None).image,
        spec_json: "{}".to_owned(),
        spec_version: 1,
        spec_hash: SpecHash::from_bytes([7; 32]),
        desired,
    }
}

/// Apply `n` of bundle `n` by principal `n`, staged against active bundle `prev`.
fn stage(n: u8, prev: Option<BundleHash>) -> StageApply {
    let by = PrincipalId::from_ulid(Ulid::from_parts(1, n.into()));
    StageApply {
        apply_id: apply_id(n),
        org_id: OrgId::default(),
        bundle: bundle(n),
        expected_active: prev,
        applied_by: ActorRef::principal(by),
        request_id: None,
        diff_json: "{}".to_owned(),
        diff_version: 1,
        now: at(T0),
        step_up_use: None,
    }
}

/// Commit `n` at `T0 + n` of projects `proj` (present) and `other`, and `agents`.
fn commit(n: u8, other: Desired, agents: Vec<DesiredAgent>) -> CommitApply {
    let projects = [("proj", Present), ("other", other)].map(|(p, desired)| DesiredProject {
        name: ProjectName::new(p).unwrap(),
        desired,
    });
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let stream = StreamId::new("system").unwrap();
    let record = LedgerDraft::new(stream, at(T0), Actor::System {}, None, body);
    CommitApply {
        apply_id: apply_id(n),
        org_id: OrgId::default(),
        projects: projects.to_vec(),
        agents,
        tool_servers: vec![],
        labels: vec![],
        record: record.unwrap(),
        now: at(T0 + i64::from(n)),
    }
}

fn label(target: LabelTarget) -> BundleLabel {
    let (key, value) = (LabelKey::new("team").unwrap(), "sre".to_owned());
    BundleLabel { target, key, value }
}

impl Harness {
    async fn active(&self) -> Option<ActiveBundle> {
        self.store.active(&OrgId::default()).await.unwrap()
    }

    /// Stages apply `c` against the active bundle and commits it.
    async fn apply(&self, c: CommitApply) -> AgentIds {
        let n = u8::try_from(c.apply_id.ulid().random()).unwrap();
        let prev = self.active().await.map(|a| a.bundle_hash);
        self.store.stage_apply(stage(n, prev)).await.unwrap();
        self.store.commit_apply(c).await.unwrap().1
    }

    async fn agent(&self, id: AgentId) -> AgentRecord {
        AgentRepo::get(&self.store, id).await.unwrap().unwrap()
    }

    /// The agent's removal completion write: `transition` to `Deleted` sets `deleted_at`.
    async fn finish_removal(&self, id: AgentId, now: TimestampMs) {
        let rec = self.agent(id).await;
        let done = AgentTransition {
            id,
            expected_status: rec.status,
            expected_generation: rec.generation,
            status: AgentStatus::Deleted,
            status_reason: String::new(),
            failure_count: 0,
            failure_window_start: None,
            next_attempt_at: None,
            restart_request: None,
            last_restart_count: 0,
            stable_restart_count: None,
            stable_since: None,
            read_restart: rec.restart_request.as_ref().map(|r| r.request_id),
            read_deployment: None,
            now,
        };
        let rec = self.store.transition(done).await.unwrap();
        assert_eq!(rec.deleted_at, Some(now));
    }

    async fn staged(&self) -> Vec<ApplyId> {
        let staged = self.store.staged_applies().await.unwrap();
        staged.into_iter().map(|a| a.id).collect()
    }

    async fn live_server(&self) -> ToolServerId {
        let servers = ToolServerRepo::desired_all(&self.store).await.unwrap();
        assert_eq!(servers.len(), 1);
        servers.first().unwrap().id
    }

    async fn project(&self, name: &str) -> ProjectId {
        let p = self.store.resolve(&OrgId::default(), name).await.unwrap();
        p.unwrap().id
    }
}

// contract: ARC-010, RTM-004 (the shared suite: S9 project ids)
#[tokio::test]
async fn conformance_project_sqlite() {
    let outcome = fort_store::conformance::projects::run(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

// contract: ARC-010, LED-017, API-007 (the shared suite: `ProjectRepo::create`, M24a)
#[tokio::test]
async fn conformance_project_create_sqlite() {
    let outcome =
        fort_store::conformance::projects::run_create(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

// contract: ARC-010, APR-003 (the shared suite: R73, fort-probe refused and filtered)
#[tokio::test]
async fn conformance_bundle_sqlite() {
    let outcome = fort_store::conformance::bundles::run(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

// contract: ARC-010 (the shared suite: bundle labels follow the bundle)
#[tokio::test]
async fn conformance_label_sqlite() {
    let outcome = fort_store::conformance::labels::run(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

// contract: ARC-010, RTM-004 (the shared suite: order, the probe filter, the setters, and the
// removal `set_status(Stopped)` completes)
#[tokio::test]
async fn conformance_tool_server_sqlite() {
    let outcome = fort_store::conformance::tool_servers::run(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

// contract: TLH-005 (the shared suite on SQLite: versions and all-or-nothing re-sealing; moved
// here from M12a1, owner 2026-10-29)
#[tokio::test]
async fn conformance_tool_secret_sqlite() {
    let outcome = fort_store::conformance::tool_secrets::run(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

/// The tables `commit_apply` writes besides `applies`.
const TABLES: [&str; 6] = [
    "projects",
    "agents",
    "tool_servers",
    "labels",
    "ledger_outbox",
    "active_bundle",
];

/// After `UPDATE crash_at SET n = k`, the `k`-th row insert or update on a table `commit_apply`
/// writes aborts its statement, as if the process died there (M05c's `apr_006` method; no hook
/// in store code).
async fn install_crash(h: &Harness) {
    let mut sql = "CREATE TABLE crash_at (n INTEGER NOT NULL) STRICT; \
                   INSERT INTO crash_at (n) VALUES (0);"
        .to_owned();
    for table in TABLES.iter().chain(&["applies"]) {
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

/// The row count of each of [`TABLES`] and the staged applies, read on the second connection.
async fn on_disk(h: &Harness) -> Vec<i64> {
    let mut out = vec![];
    for table in TABLES {
        out.push(h.scalar(format!("SELECT count(*) FROM {table}")).await);
    }
    let staged = "SELECT count(*) FROM applies WHERE state = 'staged'";
    out.push(h.scalar(staged.to_owned()).await);
    out
}

// contract: API-006 (store side, R53: the apply and its ledger fact commit together)
#[tokio::test]
async fn api_006_commit_apply_writes_outbox_same_tx() {
    let h = Harness::new().await;
    install_crash(&h).await;
    h.store.stage_apply(stage(1, None)).await.unwrap();
    let mut c = commit(1, Absent, vec![agent(1, Some(Added))]);
    c.tool_servers = vec![server(Present)];
    c.labels = vec![label(LabelTarget::Agent(key("proj/a")))];
    let before = on_disk(&h).await;
    assert_eq!(before, [0, 0, 0, 0, 0, 0, 1]);
    // project, agent, tool server, label, active bundle, apply, bundle_applied, agent_desired
    let writes = 8;
    for n in 1..=writes {
        h.exec(format!("UPDATE crash_at SET n = {n}")).await;
        let got = h.store.commit_apply(c.clone()).await;
        h.exec("UPDATE crash_at SET n = 0".to_owned()).await;
        assert!(got.is_err(), "crash at write {n}: got {got:?}");
        assert_eq!(on_disk(&h).await, before, "write {n} left a partial apply");
    }

    // A restart after staging finds the apply, and one commit writes all of it.
    let h = h.reopen().await;
    assert_eq!(h.staged().await, [apply_id(1)]);
    h.exec(format!("UPDATE crash_at SET n = {}", writes + 1))
        .await;
    let (rec, ids) = h.store.commit_apply(c.clone()).await.unwrap();
    let left = h.scalar("SELECT n FROM crash_at".to_owned()).await;
    assert_eq!(left, 1, "the commit wrote a different number of rows");
    assert_eq!(
        (rec.state, rec.finished_at),
        (ApplyState::Committed, Some(c.now))
    );
    let active = h.active().await.unwrap();
    assert_eq!(
        (active.bundle_hash, active.apply_id),
        (bundle(1).hash, apply_id(1))
    );
    assert_eq!(on_disk(&h).await, [1, 1, 1, 1, 2, 1, 0]);
    let items = h.store.pending(10).await.unwrap();
    assert_eq!(items[0].draft, c.record);
    let stream = StreamRef::Agent(ids[&key("proj/a")].id).id();
    assert_eq!(items[1].draft.stream_id(), &stream);
    let EntryBody::AgentDesired(d) = items[1].draft.body() else {
        panic!("{:?}", items[1]);
    };
    assert_eq!(
        (d.apply_id, d.change, &d.sections[..]),
        (apply_id(1), Added, ALL)
    );
}

// contract: RTM-004 (S9, R55: a re-added name is a new row with a new id, once its removal
// has finished; until then the old row stays live for the reconciler)
#[tokio::test]
async fn soft_delete_name_reuse() {
    let h = Harness::new().await;
    let add = || vec![agent(1, Some(Added))];
    let mut c = commit(1, Present, add());
    c.tool_servers = vec![server(Present)];
    let a1 = h.apply(c).await[&key("proj/a")].id;
    let (s1, other1) = (h.live_server().await, h.project("other").await);

    // Apply 2 removes a, the tool server and project `other`; no removal has finished.
    let mut c = commit(2, Absent, vec![agent(1, Some(Removed))]);
    c.tool_servers = vec![server(Absent)];
    assert_eq!(h.apply(c).await, AgentIds::new());
    assert_eq!(h.agent(a1).await.desired, Absent);

    // Re-adding any of the three now is refused, writes nothing, and keeps the old rows live.
    h.store
        .stage_apply(stage(3, Some(bundle(2).hash)))
        .await
        .unwrap();
    let before = on_disk(&h).await;
    let mut agent_back = commit(3, Absent, add());
    agent_back.tool_servers = vec![server(Absent)];
    let mut server_back = commit(3, Absent, vec![]);
    server_back.tool_servers = vec![server(Present)];
    for c in [agent_back, server_back, commit(3, Present, vec![])] {
        let got = h.store.commit_apply(c).await.map(|r| r.0.id);
        assert_eq!(got, Err(StoreError::Conflict));
    }
    assert_eq!(on_disk(&h).await, before, "a refused re-add wrote rows");
    let desired = AgentRepo::desired_all(&h.store).await.unwrap();
    assert_eq!(desired.iter().map(|r| r.agent.id).collect::<Vec<_>>(), [a1]);
    assert_eq!(h.live_server().await, s1);
    assert_eq!(h.project("other").await, other1);

    // The reconciler finishes the three removals; the same apply then re-adds them. A project's
    // completion write is `set_state(Deleted)`, the agent's `AgentRepo::transition` to
    // `Deleted`. The tool server's (`ToolServerRepo::set_status` reaching `Stopped` on an
    // `absent` row, M12d) is not built yet, so SQL stands in for it.
    h.finish_removal(a1, at(T0 + 2)).await;
    h.exec(format!(
        "UPDATE tool_servers SET deleted_at = {T0} WHERE id = '{s1}'"
    ))
    .await;
    let (deleted, now) = (ProjectState::Deleted, at(T0 + 2));
    h.store.set_state(other1, deleted, "", now).await.unwrap();
    assert_eq!(h.store.resolve(&OrgId::default(), "other").await, Ok(None));
    let mut c = commit(3, Present, add());
    c.tool_servers = vec![server(Present)];
    let a2 = h.store.commit_apply(c).await.unwrap().1[&key("proj/a")].id;
    assert_ne!(a2, a1);
    assert_ne!(h.live_server().await, s1);
    assert_ne!(h.project("other").await, other1);
    for id in [a1, a2] {
        assert_eq!(h.agent(id).await.agent.id, id, "every id resolves");
    }
    let q = AgentQuery {
        org: OrgId::default(),
        project: None,
        status: None,
        include_deleted: false,
        page: Page::default(),
    };
    let live = AgentRepo::list(&h.store, q).await.unwrap().items;
    let live: Vec<_> = live.iter().map(|r| r.agent.id).collect();
    assert_eq!(live, [a2]);
}

// contract: APR-003 (store side, R73: a rules-only change moves `policy_apply_id`)
#[tokio::test]
async fn apr_003_policy_apply_id_moves_on_rules_only_change() {
    let h = Harness::new().await;
    let ids = h
        .apply(commit(1, Present, vec![agent(1, Some(Added))]))
        .await;
    h.apply(commit(2, Present, vec![agent(1, Some(Changed))]))
        .await;
    h.apply(commit(3, Present, vec![agent(1, None)])).await;
    let rec = h.agent(ids[&key("proj/a")].id).await;
    assert_eq!(rec.policy_apply_id, Some(apply_id(2)));
    assert_eq!(
        rec.bundle_hash,
        bundle(1).hash,
        "the runtime bundle stays (R9)"
    );
    let by = h.store.get_apply(apply_id(2)).await.unwrap().unwrap();
    assert_eq!(by.applied_by, stage(2, None).applied_by);
}

// contract: API-006 (store side: a refused commit writes nothing)
#[tokio::test]
async fn conformance_bundle_commit_refusals() {
    let h = Harness::new().await;
    h.apply(commit(2, Present, vec![agent(1, Some(Added))]))
        .await;
    let id = |r: Result<(ApplyRecord, AgentIds), StoreError>| r.map(|r| r.0.id);

    // A finished, unknown or stale apply is the shared `commit_apply_refusals` case. The store
    // and the diff disagree, or the bundle names `fort-probe`: nothing is written.
    h.store
        .stage_apply(stage(3, Some(bundle(2).hash)))
        .await
        .unwrap();
    let before = on_disk(&h).await;
    let readd = commit(3, Present, vec![agent(1, Some(Added))]);
    let refused = id(h.store.commit_apply(readd).await);
    assert_eq!(refused, Err(StoreError::Conflict));
    let mut probe = commit(3, Present, vec![]);
    let name = ProjectName::new(ProjectName::PROBE).unwrap();
    probe.labels = vec![label(LabelTarget::Project(name))];
    let refused = id(h.store.commit_apply(probe).await);
    assert_eq!(refused, Err(StoreError::Constraint("fort_probe_only")));
    let mut ghost = commit(3, Present, vec![]);
    ghost.labels = vec![label(LabelTarget::Agent(key("other/ghost")))];
    let refused = id(h.store.commit_apply(ghost).await);
    assert_eq!(refused, Err(StoreError::Constraint("labels_entity")));
    assert_eq!(on_disk(&h).await, before, "a refused commit wrote rows");
    assert_eq!(h.staged().await, [apply_id(3)]);
    assert_eq!(h.active().await.map(|a| a.apply_id), Some(apply_id(2)));
}
