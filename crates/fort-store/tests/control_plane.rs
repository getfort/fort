//! M08f1a: the SQLite control-plane reads and apply staging (design/15 §2.2, S9) over rows seeded
//! with test-only SQL; the shared suites seed through `commit_apply` and run in M08f1b.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "tests seed rows with plain SQL (ARC-010 governs store code) and may fail loudly"
)]

use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use fort_core::policy_ir::{CompilerVersion, IrHash, ProjectName};
use fort_core::runtime::{ApplyId, OpId, ProjectState};
use fort_core::toolhost::ToolServerId;
use fort_core::{ActorRef, AgentId, BundleHash, EngineId, OrgId, PrincipalId, ProjectId};
use fort_store::StoreError;
use fort_store::repos::{AgentRepo, BundleRepo, LabelRepo, ProjectRepo, ToolServerRepo};
use fort_store::sqlite::{Db, SqliteDb, SqliteOptions, SqliteStore};
use fort_store::types::{
    AgentQuery, AgentStatus, Desired, EntityKind, LabelSelector, Page, PageOf, PageToken, Project,
    ProjectQuery, StageApply, StoredBundle, TimestampMs,
};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use ulid::Ulid;

static STATE: sqlx::migrate::Migrator = sqlx::migrate!("migrations/state");

const T0: i64 = 1_700_000_000_000;

async fn open(db: Db, path: &Path) -> SqliteDb {
    SqliteDb::open(db, path, &SqliteOptions::default())
        .await
        .unwrap()
}

/// A migrated `state.db` in its own directory, the store over it, and a second connection
/// (`raw`) that seeds rows with plain SQL.
struct Harness {
    store: SqliteStore,
    raw: SqlitePool,
    dir: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Harness {
    async fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("fort-m08f1a-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = open(Db::State, &dir.join("state.db")).await;
        let connect = SqliteConnectOptions::new()
            .filename(dir.join("state.db"))
            .foreign_keys(true)
            .pragma("trusted_schema", "OFF");
        let raw = SqlitePoolOptions::new().max_connections(1);
        let raw = raw.connect_with(connect).await.unwrap();
        STATE.run(&raw).await.unwrap();
        let ledger = Arc::new(open(Db::Ledger, &dir.join("ledger.db")).await);
        let store = SqliteStore::new(Arc::new(state), ledger).unwrap();
        Self { store, raw, dir }
    }

    async fn exec(&self, sql: String) {
        let sql = sqlx::raw_sql(sqlx::AssertSqlSafe(sql));
        sql.execute(&self.raw).await.unwrap();
    }

    /// A live `present` row of `projects`, `agents` (on bundle 1) or `tool_servers`, with id `n`
    /// under `parent` (an org, else a project id); `deleted` soft-deletes it at `T0`.
    async fn row(&self, table: &str, n: u8, parent: impl Display, name: &str, del: bool) -> Ulid {
        let (id, h, b, del) = (ulid(n), hex32(n), hex32(1), u8::from(del));
        let img = format!("registry.example/fort/agent@sha256:{}", "ab".repeat(32));
        let (cols, vals) = match table {
            "projects" => (
                "org_id, openshell_workspace, state",
                format!("'{parent}', '{parent}-{name}', 'pending'"),
            ),
            "agents" => (
                "project_id, image_digest, spec_json, spec_version, intent_static_hash, \
                 intent_network_hash, bundle_hash, status",
                format!("'{parent}', '{img}', '{{}}', 1, X'{h}', X'{h}', X'{b}', 'pending'"),
            ),
            _ => (
                "project_id, image_digest, spec_json, spec_version, spec_hash, status",
                format!("'{parent}', '{img}', '{{}}', 1, X'{h}', 'pulling'"),
            ),
        };
        self.exec(format!(
            "INSERT INTO {table} (id, name, desired, created_at, updated_at, deleted_at, {cols}) \
             VALUES ('{id}', '{name}', 'present', {T0}, {T0}, iif({del}, {T0}, NULL), {vals})"
        ))
        .await;
        id
    }

    async fn project(&self, n: u8, name: &str, deleted: bool) -> ProjectId {
        ProjectId::from_ulid(self.row("projects", n, "default", name, deleted).await)
    }

    async fn agent(&self, n: u8, p: ProjectId, name: &str, deleted: bool) -> AgentId {
        AgentId::from_ulid(self.row("agents", n, p, name, deleted).await)
    }

    async fn server(&self, n: u8, p: ProjectId, name: &str, deleted: bool) -> ToolServerId {
        ToolServerId::from_ulid(self.row("tool_servers", n, p, name, deleted).await)
    }

    async fn label(&self, kind: EntityKind, id: &str, key: &str, value: &str) {
        let kind = kind.as_str();
        self.exec(format!(
            "INSERT INTO labels (entity_kind, entity_id, key, value, source, updated_at) \
             VALUES ('{kind}', '{id}', '{key}', '{value}', 'api', {T0})"
        ))
        .await;
    }
}

fn at(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

fn ulid(n: u8) -> Ulid {
    Ulid::from_parts(1_700_000_000_000, n.into())
}

/// `[n; 32]` as SQL hex.
fn hex32(n: u8) -> String {
    format!("{n:02x}").repeat(32)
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
        created_at: at(T0 + i64::from(n)),
        created_by: ActorRef::system(),
    }
}

/// Apply `n` of bundle `n` by principal `n`, staged against active bundle `prev`.
fn stage(n: u8, prev: Option<BundleHash>, request_id: Option<OpId>) -> StageApply {
    StageApply {
        apply_id: ApplyId::from_ulid(ulid(n)),
        org_id: OrgId::default(),
        bundle: bundle(n),
        expected_active: prev,
        applied_by: ActorRef::principal(PrincipalId::from_ulid(Ulid::from_parts(1, n.into()))),
        request_id,
        diff_json: "{}".to_owned(),
        diff_version: 1,
        now: at(T0),
        step_up_use: None,
    }
}

/// Every item `list` returns, one item per page.
async fn every_page<T, F: AsyncFn(Page) -> PageOf<T>>(list: F) -> Vec<T> {
    let (mut out, mut after) = (vec![], None::<PageToken>);
    loop {
        let got = list(Page { limit: 1, after }).await;
        out.extend(got.items);
        let Some(t) = got.next else { return out };
        after = Some(t);
    }
}

fn bad_page() -> Page {
    let after = Some(PageToken::from_wire("not.a.token"));
    Page { limit: 1, after }
}

// contract: ARC-010, RTM-004 (S9: a reused name is its own row; resolve sees only the live one)
#[tokio::test]
async fn sqlite_project_repo() {
    let (h, org) = (Harness::new().await, OrgId::default());
    let beta = h.project(1, "beta", false).await;
    let alpha = h.project(2, "alpha", false).await;
    let old = h.project(3, "alpha", true).await;
    h.row("projects", 4, "other", "gamma", false).await;
    let list = async |include_deleted, page| {
        let org = org.clone();
        let q = ProjectQuery {
            org,
            include_deleted,
            page,
        };
        ProjectRepo::list(&h.store, q).await
    };
    let ids = |ps: Vec<Project>| ps.into_iter().map(|p| p.id).collect::<Vec<_>>();
    let live = list(false, Page::default()).await.unwrap();
    assert_eq!(ids(live.items), [alpha, beta]);
    let paged = every_page(async |p| list(true, p).await.unwrap()).await;
    assert_eq!(ids(paged), [alpha, old, beta], "ordered by (name, id)");
    let refused = list(false, bad_page()).await;
    assert_eq!(refused, Err(StoreError::Constraint("page_token")));

    let resolve = async |s: String| h.store.resolve(&org, &s).await.unwrap().map(|p| p.id);
    assert_eq!(resolve("alpha".into()).await, Some(alpha));
    assert_eq!(resolve(beta.to_string()).await, Some(beta));
    assert_eq!(resolve(old.to_string()).await, None, "a deleted project");
    assert_eq!(resolve("gamma".into()).await, None, "another org's project");

    let set = async |id, s, reason| h.store.set_state(id, s, reason, at(T0 + 1)).await;
    assert_eq!(set(beta, ProjectState::Ready, "up").await, Ok(()));
    let p = h.store.resolve(&org, "beta").await.unwrap().unwrap();
    let got = (p.workspace.as_str(), p.desired, p.state, &*p.state_reason);
    let want = ("default-beta", Desired::Present, ProjectState::Ready, "up");
    assert_eq!(got, want);
    let times = (p.created_at, p.updated_at, p.deleted_at);
    assert_eq!(times, (at(T0), at(T0 + 1), None));
    let unknown = ProjectId::from_ulid(ulid(99));
    let refused = set(unknown, ProjectState::Ready, "").await;
    assert_eq!(refused, Err(StoreError::NotFound));

    // A stored value that does not parse fails closed.
    let bogus = format!("UPDATE projects SET state = 'x' WHERE id = '{alpha}'");
    h.exec(bogus).await;
    let corrupt = h.store.resolve(&org, "alpha").await;
    assert_eq!(corrupt, Err(StoreError::Corrupt));
}

/// `team = sre` on live and deleted projects and agents and a tool server, `env = prod` on agent
/// 1. Returns the live ids: project, agent 1, agent 2, tool server.
async fn seed_labels(h: &Harness) -> [String; 4] {
    use EntityKind::{Agent, Project, ToolServer};
    h.store.stage_apply(stage(1, None, None)).await.unwrap();
    let p = h.project(1, "proj", false).await;
    let gone = h.project(2, "gone", true).await.to_string();
    let a1 = h.agent(3, p, "a1", false).await.to_string();
    let a2 = h.agent(4, p, "a2", false).await.to_string();
    let a3 = h.agent(5, p, "a3", true).await.to_string();
    let s = h.server(6, p, "ops", false).await.to_string();
    let p = p.to_string();
    let kinds = [Project, Project, Agent, Agent, Agent, ToolServer];
    let ids = [&p, &gone, &a1, &a2, &a3, &s];
    for (kind, id) in kinds.into_iter().zip(ids) {
        h.label(kind, id, "team", "sre").await;
    }
    h.label(Agent, &a1, "env", "prod").await;
    [p, a1, a2, s]
}

// contract: ARC-010 (one fixed query per kind and per `key = value`; no SQL from the selector)
#[tokio::test]
async fn sqlite_label_repo() {
    use EntityKind::{Agent, Project, ToolServer};
    let (h, org) = (Harness::new().await, OrgId::default());
    let [p, a1, a2, s] = seed_labels(&h).await;
    let got = h.store.for_entity(&org, Agent, &a1).await.unwrap();
    let pairs: Vec<_> = got.iter().map(|l| (&*l.key, &*l.value)).collect();
    assert_eq!(pairs, [("env", "prod"), ("team", "sre")], "sorted by key");
    let meta: Vec<_> = got.iter().map(|l| (&*l.source, l.updated_at)).collect();
    assert_eq!(meta, [("api", at(T0)); 2]);
    let other_kind = h.store.for_entity(&org, Project, &a1).await;
    assert_eq!(other_kind, Ok(vec![]));

    let items = async |kind, pairs| select(&h, kind, pairs, Page::default()).await.items;
    let sre = &[("team", "sre")];
    let live = [a1.clone(), a2];
    assert_eq!(items(Agent, sre).await, live, "live agents only");
    let both = &[("team", "sre"), ("env", "prod")];
    assert_eq!(items(Agent, both).await, std::slice::from_ref(&a1));
    assert!(items(Agent, &[("team", "ops")]).await.is_empty());
    assert_eq!(items(Agent, &[]).await, live, "empty selector");
    assert_eq!(items(Project, sre).await, [p], "live projects only");
    assert_eq!(items(ToolServer, sre).await, [s]);
    let paged = every_page(async |page| select(&h, Agent, sre, page).await).await;
    assert_eq!(paged, live);
}

/// The ids of `k` whose labels include every pair.
async fn select(h: &Harness, k: EntityKind, pairs: &[(&str, &str)], p: Page) -> PageOf<String> {
    let mut sel = LabelSelector::default();
    sel.equals
        .extend(pairs.iter().map(|&(k, v)| (k.to_owned(), v.to_owned())));
    h.store.select(&OrgId::default(), k, &sel, p).await.unwrap()
}

// contract: ARC-010, design/15 §2.5.2 (`select` reads one snapshot)
//
// Not fully deterministic: nothing can pause `select` between its queries, so a writer races it,
// flipping one project's labels between {env=prod, team=dev} and {env=dev, team=sre} in one write
// transaction each. Separate snapshots sometimes read env=prod before a flip and team=sre after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_label_select_one_snapshot() {
    let h = Harness::new().await;
    let p = h.project(1, "proj", false).await.to_string();
    for (k, v) in [("env", "prod"), ("team", "dev")] {
        h.label(EntityKind::Project, &p, k, v).await;
    }
    let flip = format!(
        "UPDATE labels SET value = iif(key = 'env', iif(value = 'prod', 'dev', 'prod'), \
         iif(value = 'dev', 'sre', 'dev')) WHERE entity_id = '{p}'"
    );
    let raw = h.raw.clone();
    let writer = tokio::spawn(async move {
        for _ in 0..400 {
            let sql = sqlx::raw_sql(sqlx::AssertSqlSafe(flip.clone()));
            sql.execute(&raw).await.unwrap();
            tokio::task::yield_now().await;
        }
    });
    let (both, mut reads) = (&[("env", "prod"), ("team", "sre")], 0);
    while !writer.is_finished() {
        let got = select(&h, EntityKind::Project, both, Page::default()).await;
        assert!(got.items.is_empty(), "read {reads} mixed two label states");
        reads += 1;
    }
    writer.await.unwrap();
    assert!(reads > 0);
    // After an even number of flips: {env=prod, team=dev}; make it really match.
    let sre = format!("UPDATE labels SET value = 'sre' WHERE key = 'team' AND entity_id = '{p}'");
    h.exec(sre).await;
    let got = select(&h, EntityKind::Project, both, Page::default()).await;
    assert_eq!(got.items, [p]);
}

fn agents(p: Option<ProjectId>, s: Option<AgentStatus>, deleted: bool, page: Page) -> AgentQuery {
    AgentQuery {
        org: OrgId::default(),
        project: p,
        status: s,
        include_deleted: deleted,
        page,
    }
}

/// Project `proj` with agents `a`, `b` (running) and a deleted `a`, a live tool server and a
/// deleted one; project `fort-probe` with an agent and a tool server. Returns `proj`,
/// `[a, b, old a, probe agent]` and the live `proj` tool server.
async fn seed_agents(h: &Harness) -> (ProjectId, [AgentId; 4], ToolServerId) {
    h.store.stage_apply(stage(1, None, None)).await.unwrap();
    let proj = h.project(1, "proj", false).await;
    let probe = h.project(2, ProjectName::PROBE, false).await;
    let a = h.agent(3, proj, "a", false).await;
    let b = h.agent(4, proj, "b", false).await;
    let old = h.agent(5, proj, "a", true).await;
    let probe_agent = h.agent(6, probe, "probe", false).await;
    let ops = h.server(7, proj, "ops", false).await;
    h.server(8, proj, "old", true).await;
    h.server(9, probe, "ops", false).await;
    let running = format!("UPDATE agents SET status = 'running' WHERE id = '{b}'");
    h.exec(running).await;
    (proj, [a, b, old, probe_agent], ops)
}

// contract: RTM-004 (S9: deleted rows still resolve)
// R74: both `desired_all` leave out `fort-probe`.
#[tokio::test]
async fn sqlite_agent_reads_get_and_desired() {
    let h = Harness::new().await;
    let (proj, [a, b, old, _], ops) = seed_agents(&h).await;
    let get = async |id| AgentRepo::get(&h.store, id).await;
    let rec = get(a).await.unwrap().unwrap();
    let r = &rec.agent;
    let names = (r.project_name.as_str(), r.name.as_str());
    assert_eq!((r.id, r.project_id, names), (a, proj, ("proj", "a")));
    let intent = Sha256::new().chain_update([3; 32]).chain_update([3; 32]);
    assert_eq!(rec.hashes.intent_hash, <[u8; 32]>::from(intent.finalize()));
    let got = (rec.bundle_hash, rec.generation, rec.desired, rec.status);
    let want = (bundle(1).hash, None, Desired::Present, AgentStatus::Pending);
    assert_eq!(got, want);
    let deleted = get(old).await.unwrap().unwrap().deleted_at;
    assert_eq!(deleted, Some(at(T0)), "a deleted row still resolves");
    assert_eq!(get(AgentId::from_ulid(ulid(99))).await, Ok(None));

    let desired = AgentRepo::desired_all(&h.store).await.unwrap();
    let desired: Vec<_> = desired.into_iter().map(|r| r.agent.id).collect();
    assert_eq!(desired, [a, b], "no fort-probe, no deleted rows");
    let servers = ToolServerRepo::desired_all(&h.store).await.unwrap();
    let servers: Vec<_> = servers.into_iter().map(|s| s.id).collect();
    assert_eq!(servers, [ops], "no fort-probe, no deleted rows");

    // A stored value that does not parse fails closed.
    let bogus = format!("UPDATE agents SET status = 'x' WHERE id = '{b}'");
    h.exec(bogus).await;
    assert_eq!(get(b).await, Err(StoreError::Corrupt));
    let all = AgentRepo::desired_all(&h.store).await;
    assert_eq!(all, Err(StoreError::Corrupt));
}

// contract: RTM-004 (S9: keyset paging returns every row of a reused name once), ARC-010
#[tokio::test]
async fn sqlite_agent_reads_list() {
    let h = Harness::new().await;
    let (proj, [a, b, old, probe], _) = seed_agents(&h).await;
    let list = async |q: AgentQuery| {
        let page = AgentRepo::list(&h.store, q).await;
        page.map(|p| p.items.into_iter().map(|r| r.agent.id).collect::<Vec<_>>())
    };
    let first = Page::default;
    let all = list(agents(None, None, false, first())).await;
    assert_eq!(all, Ok(vec![probe, a, b]), "live rows, fort-probe included");
    let in_proj = list(agents(Some(proj), None, false, first())).await;
    assert_eq!(in_proj, Ok(vec![a, b]));
    let running = agents(None, Some(AgentStatus::Running), false, first());
    assert_eq!(list(running).await, Ok(vec![b]));
    let with_deleted = async |page| AgentRepo::list(&h.store, agents(None, None, true, page)).await;
    let paged = every_page(async |page| with_deleted(page).await.unwrap()).await;
    let paged: Vec<_> = paged.into_iter().map(|r| r.agent.id).collect();
    assert_eq!(paged, [probe, a, old, b], "ordered by (project, name, id)");
    let bad = agents(None, None, false, bad_page());
    assert_eq!(list(bad).await, Err(StoreError::Constraint("page_token")));
}

// contract: API-007 (store side: staging compares the active bundle), ARC-010
#[tokio::test]
async fn conformance_apply_cas_and_bundles_sqlite() {
    let (h, org) = (Harness::new().await, OrgId::default());
    let (one, nine) = (Some(bundle(1).hash), Some(bundle(9).hash));
    let stage_on = async |n, prev| h.store.stage_apply(stage(n, prev, None)).await;
    let none_active = stage_on(1, nine).await;
    assert_eq!(none_active, Err(StoreError::Conflict));
    stage_on(1, None).await.unwrap();
    assert_eq!(h.store.active(&org).await, Ok(None));

    // What `commit_apply` (M08f1b) leaves behind, seeded with SQL.
    let (id1, h1) = (ApplyId::from_ulid(ulid(1)), hex32(1));
    h.exec(format!(
        "UPDATE applies SET state = 'committed', finished_at = {T0} WHERE id = '{id1}'; \
         INSERT INTO active_bundle VALUES ('default', X'{h1}', '{id1}', {T0})"
    ))
    .await;
    let active = h.store.active(&org).await.unwrap().unwrap();
    let got = (active.bundle_hash, active.apply_id, active.activated_at);
    assert_eq!(got, (bundle(1).hash, id1, at(T0)));
    let stale = stage_on(2, None).await;
    assert_eq!(stale, Err(StoreError::Conflict), "someone applied first");
    assert_eq!(stage_on(2, one).await.unwrap().previous_hash, one);
    stage_on(3, one).await.unwrap();

    let get = async |n: u8| BundleRepo::get(&h.store, &bundle(n).hash).await;
    assert_eq!(get(2).await, Ok(Some(bundle(2))));
    assert_eq!(get(9).await, Ok(None));
    let paged = every_page(async |p| BundleRepo::list(&h.store, p).await.unwrap()).await;
    let hashes: Vec<_> = paged.iter().map(|b| b.hash).collect();
    let want = [bundle(3).hash, bundle(2).hash, bundle(1).hash];
    assert_eq!(hashes, want, "newest first");
    let refused = BundleRepo::list(&h.store, bad_page()).await;
    assert_eq!(refused, Err(StoreError::Constraint("page_token")));
}
