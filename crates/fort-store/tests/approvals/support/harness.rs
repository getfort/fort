//! The SQLite store under test, plus the rows its suites need from tables no SQLite repository
//! writes yet.
//!
//! The M01e conformance suites create their agents, sandboxes and users through `BundleRepo`,
//! `ProbeRepo`, `AgentRepo`, `SandboxMapRepo` and `IdentityRepo`, whose SQLite bodies land with
//! M08f and M07e. Until then [`Harness`] implements the methods the suites call by inserting
//! those rows with plain SQL (`seed`), and delegates every M05c repository to the real
//! [`SqliteStore`] unchanged. Once M08f and M07e land, the suites take `SqliteStore` directly.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ChallengeState, Grant, GrantKey, RefusalReason, SlackRef,
    StepUpChallenge, StepUpFailure, StopRecord,
};
use fort_core::ledger::{CheckpointRef, LedgerDraft};
use fort_core::{AgentId, ApprovalId, ChallengeId, DecisionId, Generation, GrantId, OrgId, StopId};
use fort_store::StoreError;
use fort_store::repos::{
    ApprovalRepo, CheckpointHeadRepo, GrantRepo, LedgerOutboxRepo, StepUpRepo, StopRepo,
};
use fort_store::sqlite::{Db, SqliteDb, SqliteOptions, SqliteStore};
use fort_store::types::{
    AgentRecord, ApprovalFilter, ConsumeRow, DecideRow, DecisionUnit, EngageRow, OpenRow,
    OutboxBacklog, OutboxId, OutboxItem, Page, PageOf, ReleaseUnit, StopUnit, TimestampMs,
};
use sqlx::SqlitePool;
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

static STATE: Migrator = sqlx::migrate!("migrations/state");

/// A fresh directory, removed on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A migrated `state.db` in its own directory, the store over it, and a second connection
/// (`raw`) for seeding, fault injection and reading what is on disk.
pub struct Harness {
    pub store: SqliteStore,
    pub state: Arc<SqliteDb>,
    pub raw: SqlitePool,
    /// What `AgentRepo::get` returns: the seeded agents (the suites read only their ids,
    /// generation, bundle, hashes and policy apply).
    pub(crate) agents: Mutex<BTreeMap<AgentId, AgentRecord>>,
    _dir: Scratch,
}

impl Harness {
    /// A store over empty, migrated databases.
    pub async fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("fort-m05c-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let options = SqliteOptions::default();
        let state_path = dir.join("state.db");
        let state = SqliteDb::open(Db::State, &state_path, &options)
            .await
            .expect("open state.db");
        let ledger = SqliteDb::open(Db::Ledger, &dir.join("ledger.db"), &options)
            .await
            .expect("open ledger.db");
        // The connection pragmas that change how statements run, as in production.
        let connect = SqliteConnectOptions::new()
            .filename(&state_path)
            .foreign_keys(true)
            .busy_timeout(std::time::Duration::from_secs(5))
            .pragma("trusted_schema", "OFF")
            .pragma("recursive_triggers", "ON");
        let raw = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(connect)
            .await
            .expect("raw connection");
        STATE.run(&raw).await.expect("migrate state.db");
        let state = Arc::new(state);
        let store = SqliteStore::new(state.clone(), Arc::new(ledger)).expect("store");
        Self {
            store,
            state,
            raw,
            agents: Mutex::new(BTreeMap::new()),
            _dir: Scratch(dir),
        }
    }
}

/// Implements an M05c trait for [`Harness`] by calling the real SQLite repository.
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

delegated!(CheckpointHeadRepo {
    fn all(&self, org: &OrgId) -> Vec<CheckpointRef>;
    fn save(&self, org: &OrgId, heads: &[CheckpointRef], at: TimestampMs) -> ();
    fn saved(&self, org: &OrgId) -> fort_store::types::SavedHeads;
    fn replace_all(&self, org: &OrgId, epoch: u32, heads: &[CheckpointRef], at: TimestampMs) -> ();
    fn accept_heads(&self, org: &OrgId, epoch: u32, heads: &[CheckpointRef], at: TimestampMs) -> ();
    fn mark_rollback_suspected(&self, at: TimestampMs) -> ();
    fn rollback_suspected(&self) -> Option<TimestampMs>;
});
delegated!(LedgerOutboxRepo {
    fn enqueue(&self, draft: fort_core::ledger::LedgerDraft) -> ();
    fn pending(&self, limit: u32) -> Vec<OutboxItem>;
    fn delete(&self, ids: &[OutboxId]) -> ();
    fn backlog(&self) -> OutboxBacklog;
});
delegated!(StepUpRepo {
    fn create(&self, c: &StepUpChallenge, max_open: u32) -> ();
    fn get(&self, id: ChallengeId) -> Option<StepUpChallenge>;
    fn fail(&self, id: ChallengeId, f: StepUpFailure, now: TimestampMs) -> ();
    fn cancel(&self, id: ChallengeId, now: TimestampMs) -> ChallengeState;
    fn abandon_waiting(&self, now: TimestampMs) -> u32;
    fn expire_due(&self, now: TimestampMs, limit: u32) -> Vec<ChallengeId>;
    fn purge_finished_before(&self, before: TimestampMs, limit: u32) -> u64;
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
    fn project_of(&self, id: ApprovalId) -> Option<fort_core::ProjectId>;
    fn list(&self, f: &ApprovalFilter, page: Page) -> PageOf<Approval>;
    fn purge_terminal_before(&self, before: TimestampMs, limit: u32) -> u64;
});
delegated!(GrantRepo {
    fn consume_many(&self, items: &[(GrantId, u32)], by: DecisionId, now: TimestampMs) -> ConsumeRow;
    fn expire_due(&self, now: TimestampMs, limit: u32) -> Vec<GrantId>;
    fn load_active(&self, now: TimestampMs) -> Vec<Grant>;
    fn for_approval(&self, id: ApprovalId) -> Option<Grant>;
});
delegated!(StopRepo {
    fn engage(&self, u: &StopUnit) -> EngageRow;
    fn release(&self, u: &ReleaseUnit) -> ();
    fn load_active(&self) -> Vec<StopRecord>;
    fn exists(&self, id: StopId) -> bool;
});
