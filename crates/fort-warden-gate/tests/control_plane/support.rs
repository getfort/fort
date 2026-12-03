//! A guard over fakes: `TestClock`, `FakeLedger`, `FakeStore` (ops) and a sandbox map.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_core::control_plane::{
    CommittedOp, ConfigWriteShape, ConfigWriteView, ControlPlaneGuard, ControlPlaneOp,
    GuardDecision, GuardReason, PolicyShape, RuntimePrincipal, SandboxCreateView,
};
use fort_core::ledger::StreamRef;
use fort_core::ledger_payload::EntryBody;
use fort_core::runtime::{IntentHashes, OpId, SandboxName, WorkspaceRef};
use fort_core::write_intent::{WriteIntent, WriteIntents, WriteKind};
use fort_core::{AgentId, BundleHash, Generation, OrgId, SandboxId};
use fort_store::StoreError;
use fort_store::repos::{RuntimeOpRepo, SandboxMapRepo};
use fort_store::types::{
    LinkSandbox, NewRuntimeOp, OpKind, OpOutcome, RecordPolicy, SandboxRecord, TimestampMs,
};
use fort_testkit::{FakeLedger, FakeStore, TestClock};
use fort_warden_gate::control_plane::{GuardBuildError, GuardLimits};
use fort_warden_gate::{ControlPlaneGuardImpl, GuardDeps};

/// fortd's pinned operator fingerprint.
pub const PINNED: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
/// The workspace of every write.
pub const WS: &str = "sre";
/// The sandbox name of every write.
pub const NAME: &str = "aabc";
/// The `fort.io/intent-hash` annotation.
pub const HASH: &str = "sha256:00";

/// A guard and the fakes behind it.
pub struct Env {
    pub guard: ControlPlaneGuardImpl,
    pub intents: Arc<WriteIntents>,
    pub ledger: FakeLedger,
    pub clock: TestClock,
    pub ops: Arc<FakeStore>,
    pub sandboxes: Arc<Sandboxes>,
}

/// Default limits, pinned to [`PINNED`].
pub fn env() -> Env {
    try_env(GuardLimits::default(), &[PINNED]).unwrap()
}

/// A guard with `limits` and `pinned`, or the build error.
pub fn try_env(limits: GuardLimits, pinned: &[&str]) -> Result<Env, GuardBuildError> {
    let clock = TestClock::new(TimestampMs::from_millis(1_700_000_000_000));
    let intents = Arc::new(WriteIntents::new(
        limits.intent_ttl,
        WriteIntents::DEFAULT_CAPACITY,
        Arc::new(clock.clone()),
    ));
    let (ledger, ops, sandboxes) = (
        FakeLedger::new(),
        Arc::new(FakeStore::new()),
        Arc::new(Sandboxes::default()),
    );
    let guard = ControlPlaneGuardImpl::new(GuardDeps {
        pinned: pinned
            .iter()
            .map(|p| (*p).to_owned())
            .collect::<BTreeSet<_>>(),
        intents: Arc::clone(&intents),
        middleware_name: "fort-mcp".into(),
        ledger: Arc::new(ledger.clone()),
        sandboxes: sandboxes.clone(),
        ops: ops.clone(),
        clock: Arc::new(clock.clone()),
        limits,
    })?;
    Ok(Env {
        guard,
        intents,
        ledger,
        clock,
        ops,
        sandboxes,
    })
}

impl Env {
    /// Registers the intent fortd would register before the write.
    pub fn intent(&self, kind: WriteKind, id: OpId, workspace: &str, target: &str, fp: &str) {
        self.intents
            .register(WriteIntent {
                kind,
                request_id: id,
                workspace: workspace.into(),
                target: target.into(),
                fingerprint: fp.into(),
                sandbox_id: String::new(),
                registered_at: fort_core::time::MonotonicInstant(0),
            })
            .unwrap();
    }

    /// [`intent`](Self::intent) for a delete whose sandbox the adapter knows by id.
    pub fn delete_intent_for(&self, id: OpId, workspace: &str, target: &str, sandbox_id: &str) {
        self.intents
            .register(WriteIntent {
                kind: WriteKind::DeleteSandbox,
                request_id: id,
                workspace: workspace.into(),
                target: target.into(),
                fingerprint: String::new(),
                sandbox_id: sandbox_id.into(),
                registered_at: fort_core::time::MonotonicInstant(0),
            })
            .unwrap();
    }

    /// The guard's verdict.
    pub async fn check(&self, op: ControlPlaneOp, caller: RuntimePrincipal) -> GuardDecision {
        self.guard.check(op, caller).await
    }

    /// A post-commit observation.
    pub async fn committed(&self, op: CommittedOp, caller: RuntimePrincipal) {
        self.guard.committed(op, caller).await;
    }

    /// Issues op `id` of `kind` on sandbox `target` in the journal, finished as `succeeded`
    /// when `done`.
    pub async fn issue(&self, id: OpId, kind: OpKind, target: &str, done: bool) {
        let now = TimestampMs::from_millis(1);
        self.ops
            .issue(NewRuntimeOp {
                id,
                kind,
                agent_id: None,
                project_id: None,
                generation: None,
                target: target.into(),
                payload_digest: [0; 32],
                now,
            })
            .await
            .unwrap();
        if done {
            self.ops
                .finish(id, OpOutcome::Succeeded, now)
                .await
                .unwrap();
        }
    }

    /// Ends op `id` as failed: the write never happened.
    pub async fn fail(&self, id: OpId) {
        let failed = OpOutcome::Failed("runtime_unavailable".into());
        let now = TimestampMs::from_millis(2);
        self.ops.finish(id, failed, now).await.unwrap();
    }

    /// Every recorded entry, in order.
    pub fn entries(&self) -> Vec<(StreamRef, EntryBody)> {
        let records = self.ledger.records();
        records
            .into_iter()
            .map(|r| (*r.stream(), r.body().clone()))
            .collect()
    }
}

/// Op id `n`.
pub fn op_id(n: u8) -> OpId {
    OpId::from_random([n; 16])
}

/// An agent.
pub fn agent(n: u8) -> AgentId {
    format!("01ARZ3NDEKTSV4RRFFQ69G5F{n:02}").parse().unwrap()
}

/// fortd, pinned.
pub fn operator() -> RuntimePrincipal {
    operator_with(PINNED)
}

/// An operator certificate with fingerprint `fp`.
pub fn operator_with(fp: &str) -> RuntimePrincipal {
    RuntimePrincipal::Operator {
        subject: "fortd".into(),
        certificate_sha256: fp.into(),
    }
}

/// A sandbox supervisor.
pub fn sandbox() -> RuntimePrincipal {
    RuntimePrincipal::Sandbox {
        sandbox_id: "sb-1".into(),
    }
}

/// A gateway user who signed in with `provider`.
pub fn user(provider: &str) -> RuntimePrincipal {
    RuntimePrincipal::User {
        subject: "alice".into(),
        provider: provider.into(),
    }
}

/// The policy shape Fort compiles: one fail-closed `fort-mcp` entry.
pub const fn shape() -> PolicyShape {
    PolicyShape {
        fort_middleware_entries: 1,
        other_middleware_entries: 0,
        fort_entry_fail_open: false,
    }
}

fn annotations(id: Option<OpId>) -> BTreeMap<String, String> {
    let mut a = BTreeMap::from([("fort.io/intent-hash".to_owned(), HASH.to_owned())]);
    if let Some(id) = id {
        a.insert("fort.io/op-id".into(), id.to_string());
    }
    a
}

/// A well-formed `CreateSandbox` view.
pub fn create(id: Option<OpId>) -> SandboxCreateView {
    SandboxCreateView {
        request_id: id,
        workspace: WS.into(),
        name: NAME.into(),
        labels: BTreeMap::from([("fort.io/managed-by".to_owned(), "fortd".to_owned())]),
        annotations: annotations(None),
        policy: Some(shape()),
        uses_workload_template: false,
        service_exposures: 0,
        await_main_process_attachment: false,
    }
}

/// An `UpdateConfig` of sandbox [`NAME`] writing `shape`.
pub fn config(id: Option<OpId>, shape: ConfigWriteShape) -> ControlPlaneOp {
    ControlPlaneOp::UpdateConfig(ConfigWriteView {
        request_id: id,
        workspace: WS.into(),
        sandbox: NAME.into(),
        annotations: annotations(None),
        shape,
    })
}

/// A `DeleteSandbox` of `name`.
pub fn delete(id: OpId, name: &str) -> ControlPlaneOp {
    ControlPlaneOp::DeleteSandbox {
        request_id: Some(id),
        workspace: WS.into(),
        name: name.into(),
    }
}

/// A refusal for `r`.
pub const fn deny(r: GuardReason) -> GuardDecision {
    GuardDecision::Deny { reason: r }
}

/// A `PolicyCommitted` for op `id` of `agent`, as the gateway reports an `UpdateConfig`.
pub fn policy_committed(id: OpId, agent: AgentId) -> CommittedOp {
    CommittedOp::PolicyCommitted {
        version: 3,
        policy_hash: "sha256:policy".into(),
        settings_revision: 7,
        annotations: BTreeMap::from([
            ("fort.io/agent-id".to_owned(), agent.to_string()),
            ("fort.io/op-id".to_owned(), id.to_string()),
        ]),
    }
}

/// The sandbox map: `by_sandbox_id` and `by_name` over records the test adds.
#[derive(Default)]
pub struct Sandboxes(Mutex<HashMap<SandboxId, SandboxRecord>>);

impl Sandboxes {
    /// Adds sandbox `id` named `name` of `agent`, ended when `ended`.
    pub fn add(&self, id: &str, name: &str, agent: AgentId, ended: bool) {
        let rec = SandboxRecord {
            sandbox_id: SandboxId::new(id).unwrap(),
            org_id: OrgId::default(),
            agent_id: agent,
            generation: Generation::FIRST,
            name: SandboxName::new(name).unwrap(),
            workspace: WorkspaceRef::new(WS).unwrap(),
            policy_version: 0,
            policy_hash: String::new(),
            bundle_hash: BundleHash::NONE,
            hashes: IntentHashes {
                static_hash: [0; 32],
                network_hash: [0; 32],
                intent_hash: [0; 32],
            },
            last_op_id: op_id(0),
            adopted: false,
            created_at: TimestampMs::from_millis(1),
            ended_at: ended.then(|| TimestampMs::from_millis(2)),
        };
        self.0.lock().unwrap().insert(rec.sandbox_id.clone(), rec);
    }
}

#[async_trait]
impl SandboxMapRepo for Sandboxes {
    async fn live_for_agent(&self, _: AgentId) -> Result<Option<SandboxRecord>, StoreError> {
        Err(StoreError::Io)
    }

    async fn by_sandbox_id(&self, id: &SandboxId) -> Result<Option<SandboxRecord>, StoreError> {
        Ok(self.0.lock().unwrap().get(id).cloned())
    }

    async fn by_name(
        &self,
        ws: &WorkspaceRef,
        n: &SandboxName,
    ) -> Result<Option<SandboxRecord>, StoreError> {
        let map = self.0.lock().unwrap();
        Ok(map
            .values()
            .find(|r| &r.workspace == ws && &r.name == n)
            .cloned())
    }

    async fn live_all(&self) -> Result<Vec<SandboxRecord>, StoreError> {
        Err(StoreError::Io)
    }

    async fn link(&self, _: LinkSandbox) -> Result<SandboxRecord, StoreError> {
        Err(StoreError::Io)
    }

    async fn record_policy(&self, _: RecordPolicy) -> Result<(), StoreError> {
        Err(StoreError::Io)
    }

    async fn end(&self, _: &SandboxId, _: TimestampMs) -> Result<(), StoreError> {
        Err(StoreError::Io)
    }
}
