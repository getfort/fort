//! The M08f1b and M08f2 test harness: a fresh migrated `state.db` per test and the real
//! `SqliteStore` behind every repository the control-plane suites use.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use async_trait::async_trait;
use fort_core::approval::SlackRef;
use fort_core::approval::{Approval, ApprovalDecisionRecord, Grant, GrantKey, RefusalReason};
use fort_core::gate::AgentIds;
use fort_core::ledger::LedgerDraft;
use fort_core::ledger::ToolsRecord;
use fort_core::provider::{ProviderId, ProviderName, ProviderRecord, ProviderStatus};
use fort_core::runtime::{ApplyId, IntentHashes, OpId, ProjectState, SandboxName, WorkspaceRef};
use fort_core::toolhost::{SecretKind, SecretMeta, SecretName, ToolServerId, ToolServerStatus};
use fort_core::{ActorRef, ProjectId, SandboxId};
use fort_core::{AgentId, ApprovalId, BundleHash, DecisionId, Generation, GrantId, OrgId};
use fort_store::StoreError;
use fort_store::repos::{AgentRepo, ApprovalRepo, BundleRepo, GrantRepo, LabelRepo};
use fort_store::repos::{ApiRequestRepo, SandboxMapRepo, ToolSecretRepo, ToolServerRepo};
use fort_store::repos::{LedgerOutboxRepo, ProbeRepo, ProjectRepo, ProviderRepo, RuntimeOpRepo};
use fort_store::sqlite::{Db, SqliteDb, SqliteOptions, SqliteStore};
use fort_store::types::{
    ActiveBundle, AgentQuery, AgentRecord, AgentTransition, ApiRequest, ApplyRecord,
    ApprovalFilter, BeginGeneration, BeginRotation, BundleSummary, CommitApply, ConsumeRow,
    DecideRow, DecisionUnit, EntityKind, Label, LabelSelector, LinkSandbox, NewProject,
    NewRuntimeOp, OpOutcome, OpenRow, OutboxBacklog, OutboxId, OutboxItem, Page, PageOf, ProbeIds,
    ProbeRows, Project, ProjectQuery, ProviderMeta, ProviderQuery, ProviderRow, RecordPolicy,
    RequestKey, ResealError, Reserve, RestartWrite, RuntimeOp, SandboxRecord, SealedBlob, Settle,
    SpecRefresh, StageApply, StoredBundle, StoredSecret, TimestampMs, ToolServerQuery,
    ToolServerRecord,
};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

static STATE: sqlx::migrate::Migrator = sqlx::migrate!("migrations/state");

async fn open(db: Db, path: &Path) -> SqliteDb {
    SqliteDb::open(db, path, &SqliteOptions::default())
        .await
        .unwrap()
}

/// A migrated `state.db` in its own directory, the store over it, and a second connection
/// (`raw`) for fault injection and reading what is on disk.
pub struct Harness {
    pub store: SqliteStore,
    raw: SqlitePool,
    dir: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Harness {
    pub async fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("fort-m08f1b-{}-{n}", std::process::id()));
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
        Self::with(dir, raw, state).await
    }

    async fn with(dir: PathBuf, raw: SqlitePool, state: SqliteDb) -> Self {
        let ledger = Arc::new(open(Db::Ledger, &dir.join("ledger.db")).await);
        let store = SqliteStore::new(Arc::new(state), ledger).unwrap();
        Self { store, raw, dir }
    }

    /// Drops the store and opens a new one over the same files: what a restart finds.
    pub async fn reopen(mut self) -> Self {
        let (dir, raw) = (std::mem::take(&mut self.dir), self.raw.clone());
        drop(self);
        let state = open(Db::State, &dir.join("state.db")).await;
        Self::with(dir, raw, state).await
    }

    pub async fn exec(&self, sql: String) {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&self.raw)
            .await
            .unwrap();
    }

    /// Runs `sql` on the second connection and returns the driver's result.
    #[allow(
        dead_code,
        reason = "used by control_plane_runtime.rs, not control_plane_apply.rs"
    )]
    pub async fn try_exec(&self, sql: String) -> Result<(), sqlx::Error> {
        let done = sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&self.raw)
            .await;
        done.map(|_| ())
    }

    pub async fn scalar(&self, sql: String) -> i64 {
        let sql = sqlx::query_scalar(sqlx::AssertSqlSafe(sql));
        sql.fetch_one(&self.raw).await.unwrap()
    }
}

/// Implements a trait for [`Harness`] by calling the real SQLite repository.
macro_rules! delegated {
    ($tr:ident { $(fn $name:ident(&self $(, $arg:ident: $argty:ty)*) -> $ret:ty;)* }) => {
        #[async_trait]
        impl $tr for Harness {
            $(async fn $name(&self $(, $arg: $argty)*) -> Result<$ret, StoreError> {
                <SqliteStore as $tr>::$name(&self.store $(, $arg)*).await
            })*
        }
    };
}

delegated!(ProjectRepo {
    fn list(&self, q: ProjectQuery) -> PageOf<Project>;
    fn resolve(&self, org: &OrgId, id_or_name: &str) -> Option<Project>;
    fn create(&self, p: NewProject, rec: LedgerDraft, req: Option<&RequestKey>) -> Project;
    fn set_state(&self, id: ProjectId, s: ProjectState, reason: &str, now: TimestampMs) -> ();
});
delegated!(BundleRepo {
    fn get(&self, h: &BundleHash) -> Option<StoredBundle>;
    fn get_apply(&self, id: ApplyId) -> Option<ApplyRecord>;
    fn legacy_wideners(&self, agent: fort_core::AgentId) -> Vec<ApplyId>;
    fn active(&self, org: &OrgId) -> Option<ActiveBundle>;
    fn list(&self, page: Page) -> PageOf<BundleSummary>;
    fn find_apply_by_request(&self, org: &OrgId, r: &OpId) -> Option<ApplyRecord>;
    fn stage_apply(&self, s: StageApply) -> ApplyRecord;
    fn commit_apply(&self, c: CommitApply) -> (ApplyRecord, AgentIds);
    fn abort_apply(&self, id: ApplyId, reason: &str, now: TimestampMs) -> ();
    fn staged_applies(&self) -> Vec<ApplyRecord>;
});
delegated!(LabelRepo {
    fn for_entity(&self, org: &OrgId, kind: EntityKind, id: &str) -> Vec<Label>;
    fn select(&self, org: &OrgId, kind: EntityKind, sel: &LabelSelector, page: Page) -> PageOf<String>;
});
delegated!(AgentRepo {
    fn list(&self, q: AgentQuery) -> PageOf<AgentRecord>;
    fn get(&self, id: AgentId) -> Option<AgentRecord>;
    fn desired_all(&self) -> Vec<AgentRecord>;
    fn transition(&self, t: AgentTransition) -> AgentRecord;
    fn begin_generation(&self, b: BeginGeneration) -> (AgentRecord, RuntimeOp);
    fn refresh_intent_hashes(&self, updates: &[(AgentId, IntentHashes)]) -> u32;
    fn request_restart(&self, r: RestartWrite) -> ();
});
delegated!(ToolServerRepo {
    fn list(&self, q: ToolServerQuery) -> PageOf<ToolServerRecord>;
    fn desired_all(&self) -> Vec<ToolServerRecord>;
    fn set_status(&self, id: &ToolServerId, s: &ToolServerStatus, now: TimestampMs) -> ();
    fn set_rev(&self, id: &ToolServerId, rev: u32, container: &str, now: TimestampMs) -> ();
    fn set_relay_token(&self, id: &ToolServerId, t: &SealedBlob, now: TimestampMs) -> ();
    fn refresh_spec_hashes(&self, rows: &[SpecRefresh]) -> u32;
});
delegated!(ApiRequestRepo {
    fn get(&self, id: &OpId, since: TimestampMs) -> Option<ApiRequest>;
    fn purge_before(&self, before: TimestampMs, limit: u32) -> u64;
    fn reserve(&self, key: &RequestKey, at: TimestampMs, since: TimestampMs) -> Reserve;
    fn finish(&self, key: &RequestKey, result_json: &str, at: TimestampMs, since: TimestampMs) -> ();
    fn abandon(&self, key: &RequestKey) -> ();
});
delegated!(ProviderRepo {
    fn insert(&self, p: &ProviderRecord, rec: LedgerDraft) -> ();
    fn set_status(&self, id: &ProviderId, s: ProviderStatus, rec: Option<LedgerDraft>) -> ();
    fn mark_rotated(&self, id: &ProviderId, by: &ActorRef, rec: LedgerDraft) -> ();
    fn delete(&self, id: &ProviderId, rec: LedgerDraft) -> ();
    fn list(&self, q: ProviderQuery) -> Vec<ProviderRecord>;
    fn get_by_name(&self, p: &ProjectId, name: &ProviderName) -> Option<ProviderRow>;
    fn rows(&self, q: ProviderQuery) -> Vec<ProviderRow>;
    fn register(&self, p: &ProviderRecord, m: &ProviderMeta, rec: Option<LedgerDraft>) -> ();
    fn set_op(&self, id: &ProviderId, op: OpId, at: TimestampMs) -> ();
    fn begin_rotation(&self, b: BeginRotation) -> ();
    fn settle(&self, d: Settle) -> ();
});
delegated!(LedgerOutboxRepo {
    fn pending(&self, limit: u32) -> Vec<OutboxItem>;
    fn delete(&self, ids: &[OutboxId]) -> ();
    fn backlog(&self) -> OutboxBacklog;
});

delegated!(ProbeRepo {
    fn put_bundle(&self, b: &StoredBundle) -> ();
    fn create_rows(&self, r: &ProbeRows, now: TimestampMs) -> ProbeIds;
    fn remove_rows(&self, probe: &ProbeIds, now: TimestampMs) -> ();
    fn leftovers(&self) -> Vec<ProbeIds>;
});
delegated!(SandboxMapRepo {
    fn live_for_agent(&self, a: AgentId) -> Option<SandboxRecord>;
    fn by_sandbox_id(&self, id: &SandboxId) -> Option<SandboxRecord>;
    fn by_name(&self, ws: &WorkspaceRef, n: &SandboxName) -> Option<SandboxRecord>;
    fn live_all(&self) -> Vec<SandboxRecord>;
    fn link(&self, l: LinkSandbox) -> SandboxRecord;
    fn link_expecting(&self, l: LinkSandbox, expected: fort_store::types::AgentStatus) -> SandboxRecord;
    fn record_policy(&self, p: RecordPolicy) -> ();
    fn end(&self, id: &SandboxId, at: TimestampMs) -> ();
});
delegated!(RuntimeOpRepo {
    fn observe_legacy_stop(&self, expected: RuntimeOp, o: fort_store::types::LegacyStopObservationV1, now: TimestampMs) -> fort_store::types::StopJournal;
    fn issue(&self, op: NewRuntimeOp) -> RuntimeOp;
    fn issue_stop(&self, op: NewRuntimeOp, c: fort_store::types::StopContextV1) -> RuntimeOp;
    fn issue_unnamed_stop(&self, op: NewRuntimeOp, c: fort_store::types::StopContextV2) -> RuntimeOp;
    fn stop_journal(&self, id: OpId) -> Option<fort_store::types::StopJournal>;
    fn finish_stop(&self, id: OpId, expected: Option<fort_store::types::StopSettlementV1>, next: fort_store::types::StopSettlementV1, now: TimestampMs) -> fort_store::types::StopJournal;
    fn abandon_unsent_stop(&self, expected: RuntimeOp, now: TimestampMs) -> RuntimeOp;
    fn open_ops(&self) -> Vec<RuntimeOp>;
    fn unsettled_writes(&self, since: TimestampMs) -> Vec<RuntimeOp>;
    fn get(&self, id: OpId) -> Option<RuntimeOp>;
    fn attempt(&self, id: OpId) -> RuntimeOp;
    fn finish(&self, id: OpId, o: OpOutcome, now: TimestampMs) -> ();
    fn purge_final_before(&self, before: TimestampMs, limit: u32) -> u64;
});
delegated!(ApprovalRepo {
    fn open(&self, a: &Approval, outbox: &[LedgerDraft]) -> OpenRow;
    fn decide_and_grant(&self, u: &DecisionUnit) -> DecideRow;
    fn expire_due(&self, now: TimestampMs, limit: u32) -> Vec<ApprovalId>;
    fn refuse_for_agent(&self, a: AgentId, before_gen: Option<Generation>, r: RefusalReason, now: TimestampMs) -> Vec<ApprovalId>;
    fn refuse_and_revoke(&self, approvals: &[ApprovalId], grants: &[GrantId], r: RefusalReason, now: TimestampMs) -> (Vec<ApprovalId>, Vec<GrantId>);
    fn set_slack_ref(&self, id: ApprovalId, r: &SlackRef) -> ();
    fn load_pending(&self) -> Vec<Approval>;
    fn load_declined_since(&self, since: TimestampMs) -> Vec<(GrantKey, ApprovalId, TimestampMs)>;
    fn get(&self, id: ApprovalId) -> Option<(Approval, Vec<ApprovalDecisionRecord>)>;
    fn list(&self, f: &ApprovalFilter, page: Page) -> PageOf<Approval>;
    fn purge_terminal_before(&self, before: TimestampMs, limit: u32) -> u64;
});
delegated!(GrantRepo {
    fn consume_many(&self, items: &[(GrantId, u32)], by: DecisionId, now: TimestampMs) -> ConsumeRow;
    fn expire_due(&self, now: TimestampMs, limit: u32) -> Vec<GrantId>;
    fn load_active(&self, now: TimestampMs) -> Vec<Grant>;
    fn for_approval(&self, id: ApprovalId) -> Option<Grant>;
});

// By hand: `put_sealed`'s arity and `reseal_all`'s higher-ranked callback don't fit `delegated!`.
#[async_trait]
impl ToolSecretRepo for Harness {
    #[allow(clippy::too_many_arguments, reason = "the trait's signature")]
    async fn put_sealed(
        &self,
        p: &ProjectId,
        n: &SecretName,
        k: SecretKind,
        s: &SealedBlob,
        version: u32,
        by: &ActorRef,
        rec: ToolsRecord,
        req: Option<&RequestKey>,
    ) -> Result<u32, StoreError> {
        self.store
            .put_sealed(p, n, k, s, version, by, rec, req)
            .await
    }

    async fn get_sealed(
        &self,
        p: &ProjectId,
        n: &SecretName,
    ) -> Result<Option<StoredSecret>, StoreError> {
        self.store.get_sealed(p, n).await
    }

    async fn list_meta(&self, p: &ProjectId) -> Result<Vec<SecretMeta>, StoreError> {
        self.store.list_meta(p).await
    }

    async fn delete(
        &self,
        p: &ProjectId,
        n: &SecretName,
        by: &ActorRef,
        rec: ToolsRecord,
    ) -> Result<(), StoreError> {
        ToolSecretRepo::delete(&self.store, p, n, by, rec).await
    }

    async fn reseal_all(
        &self,
        f: &(dyn for<'a> Fn(&'a StoredSecret) -> Result<SealedBlob, ResealError> + Sync),
    ) -> Result<u64, StoreError> {
        self.store.reseal_all(f).await
    }
}
