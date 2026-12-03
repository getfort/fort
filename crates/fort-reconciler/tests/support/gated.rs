//! `GatedRuntime`: `FakeRuntime` with per-method gates that hold calls, the revision provenance
//! and sandbox annotations the OpenShell adapter writes (`fort.io/op-id`, `fort.io/intent-hash`,
//! `fort.io/bundle-hash`, `fort.io/apply-id`), and every call in one event [`Log`] with its
//! `request_id`, shared with the recording gate and book. Annotations and provenance are kept
//! when a call's answer is lost (`fail_after_apply`), as OpenShell keeps them. A delete can be
//! scripted to answer `Accepted` ([`GatedRuntime::accept_deletes`]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_core::provider::{
    ProviderName, ProviderRef, ProviderRegistration, ProviderRotation, ProviderRuntimeStatus,
    RotationReport,
};
use fort_core::runtime::{
    AdoptedSandbox, AgentDeployment, BoxStream, DeleteOutcome, OpId, PolicyObservation,
    PolicyRevision, ProjectRuntimeSpec, Runtime, RuntimeError, RuntimeEvent, RuntimeInfo,
    SandboxObservation, SandboxRef, WorkspaceRef,
};
use fort_core::{AgentId, BundleHash, Generation, SandboxId};
use fort_testkit::{FakeRuntime, RuntimeMethod as M};
use tokio::sync::watch;

use super::sha256_annotation;

/// One thing that happened, in order, across the runtime, the gate and the approvals book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A runtime call: method, target and `request_id`.
    Runtime {
        method: M,
        target: String,
        op: Option<OpId>,
    },
    Stage {
        generation: Generation,
        bundle: BundleHash,
        sandbox: Option<SandboxId>,
    },
    Bind {
        sandbox: SandboxId,
        generation: Generation,
        bundle: BundleHash,
    },
    Commit {
        generation: Generation,
        bundle: BundleHash,
    },
    End(SandboxId),
    Remove(AgentId),
    Superseded(AgentId, Generation),
}

/// The shared event log.
#[derive(Clone, Default)]
pub struct Log(Arc<Mutex<Vec<Event>>>);

impl Log {
    pub fn push(&self, e: Event) {
        self.0.lock().unwrap().push(e);
    }

    pub fn all(&self) -> Vec<Event> {
        self.0.lock().unwrap().clone()
    }

    /// The runtime writes, as (method, `request_id`).
    pub fn writes(&self) -> Vec<(M, OpId)> {
        self.all()
            .into_iter()
            .filter_map(|e| match e {
                Event::Runtime {
                    method,
                    op: Some(op),
                    ..
                } => Some((method, op)),
                _ => None,
            })
            .collect()
    }

    /// The `request_id` of the first runtime write of `m`.
    pub fn op_of(&self, m: M) -> OpId {
        let first = self.writes().into_iter().find(|w| w.0 == m);
        first.unwrap_or_else(|| panic!("no {m:?} write")).1
    }

    /// The methods of the runtime writes, in order.
    pub fn write_methods(&self) -> Vec<M> {
        self.writes().into_iter().map(|w| w.0).collect()
    }

    /// Every gate and approvals event, without the runtime calls.
    pub fn registry(&self) -> Vec<Event> {
        let all = self.all().into_iter();
        all.filter(|e| !matches!(e, Event::Runtime { .. }))
            .collect()
    }
}

/// An update revision's version and provenance.
type Revision = (u32, BTreeMap<String, String>);

/// What is held: a method on every target (`None`) or on one (`Some`, `workspace/name`).
type Blocks = HashSet<(M, Option<String>)>;

/// `FakeRuntime` with gates, provenance and the event log.
pub struct GatedRuntime {
    pub inner: FakeRuntime,
    log: Log,
    blocked: watch::Sender<Blocks>,
    stop_answers: watch::Sender<bool>,
    /// Every call as it arrives, before any gate holds it: (method, target).
    entered: Mutex<Vec<(M, String)>>,
    /// Calls held at a gate right now, per method.
    waiting: Arc<Mutex<HashMap<M, usize>>>,
    /// Per sandbox: the update revision's version and provenance.
    provenance: Mutex<HashMap<String, Revision>>,
    /// Sandboxes whose deletes answer `Accepted`, and those `Deleting` since.
    accepting: Mutex<HashSet<String>>,
    deleting: Mutex<HashMap<String, SandboxRef>>,
    /// Sandboxes whose deletes answer `Accepted` and then never progress (no `Deleting`).
    stalled: Mutex<HashSet<String>>,
    /// Workspaces whose deletes answer `Accepted`.
    accepting_workspaces: Mutex<HashSet<String>>,
}

/// One call held at a gate; dropped when it goes on or is cancelled.
struct Waiting(Arc<Mutex<HashMap<M, usize>>>, M);

impl Waiting {
    fn new(counts: &Arc<Mutex<HashMap<M, usize>>>, m: M) -> Self {
        *counts.lock().unwrap().entry(m).or_insert(0) += 1;
        Self(Arc::clone(counts), m)
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        if let Some(n) = self.0.lock().unwrap().get_mut(&self.1) {
            *n = n.saturating_sub(1);
        }
    }
}

fn key(s: &SandboxRef) -> String {
    format!("{}/{}", s.workspace.as_str(), s.name.as_str())
}

fn deployment_annotations(d: &AgentDeployment, op: OpId) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("fort.io/op-id".to_owned(), op.to_string()),
        (
            "fort.io/bundle-hash".to_owned(),
            sha256_annotation(d.bundle_hash.as_bytes()),
        ),
        (
            "fort.io/intent-hash".to_owned(),
            sha256_annotation(&d.hashes.intent_hash),
        ),
        ("fort.io/apply-id".to_owned(), d.apply_id.to_string()),
    ])
}

impl GatedRuntime {
    pub fn new(inner: FakeRuntime, log: Log) -> Self {
        Self {
            inner,
            log,
            blocked: watch::Sender::new(HashSet::new()),
            stop_answers: watch::channel(false).0,
            entered: Mutex::new(Vec::new()),
            waiting: Arc::new(Mutex::new(HashMap::new())),
            provenance: Mutex::new(HashMap::new()),
            accepting: Mutex::new(HashSet::new()),
            deleting: Mutex::new(HashMap::new()),
            stalled: Mutex::new(HashSet::new()),
            accepting_workspaces: Mutex::new(HashSet::new()),
        }
    }

    /// From now on a delete of `target` (`workspace/name`) answers `Accepted`, a replay of the
    /// same id too, and the sandbox shows `Deleting` until [`GatedRuntime::finish_deletes`].
    pub fn accept_deletes(&self, target: &str) {
        self.accepting.lock().unwrap().insert(target.to_owned());
    }

    /// From now on a delete of `target` answers `Accepted` and the sandbox stays as it is: an
    /// accepted delete that never progresses.
    pub fn stall_deletes(&self, target: &str) {
        self.stalled.lock().unwrap().insert(target.to_owned());
    }

    /// The accepted delete of `target` completes: the sandbox goes, and other accepted deletes
    /// go on.
    pub fn finish_delete_of(&self, target: &str) {
        let gone = self.deleting.lock().unwrap().remove(target);
        if let Some(s) = gone {
            let _ = self.inner.oob_delete(&s);
        }
    }

    /// The accepted deletes complete: the sandboxes go, and deletes complete again.
    pub fn finish_deletes(&self) {
        self.accepting.lock().unwrap().clear();
        let gone: Vec<SandboxRef> = self
            .deleting
            .lock()
            .unwrap()
            .drain()
            .map(|(_, s)| s)
            .collect();
        for s in gone {
            let _ = self.inner.oob_delete(&s);
        }
    }

    /// A workspace delete of `ws` answers `Accepted` (and changes nothing) while `on`.
    pub fn accept_project_deletes(&self, ws: &str, on: bool) {
        let mut set = self.accepting_workspaces.lock().unwrap();
        if on {
            set.insert(ws.to_owned());
        } else {
            set.remove(ws);
        }
    }

    /// The sandbox's policy version in force, read without a recorded call.
    fn policy_version(&self, k: &str) -> Option<u32> {
        let all = self.inner.sandboxes();
        let found = all.iter().find(|o| key(&o.sandbox) == k);
        found.map(|o| o.current_policy_version)
    }

    /// Calls of `m` on `target` (`workspace/name`), or on every target, wait from now on,
    /// until [`GatedRuntime::release`].
    pub fn block(&self, m: M, target: Option<&str>) {
        let gate = (m, target.map(str::to_owned));
        self.blocked.send_modify(|s| {
            s.insert(gate);
        });
    }

    pub fn release(&self, m: M, target: Option<&str>) {
        let gate = (m, target.map(str::to_owned));
        self.blocked.send_modify(|s| {
            s.remove(&gate);
        });
    }

    /// Whether the configured gate still blocks this method/target, independently
    /// of whether a timed-out held future has already been dropped.
    pub fn is_blocked(&self, m: M, target: Option<&str>) -> bool {
        let gates = self.blocked.borrow();
        gates.contains(&(m, None))
            || target.is_some_and(|target| gates.contains(&(m, Some(target.to_owned()))))
    }

    /// Hold responses after Stop takes effect, independently of call issuance.
    pub fn hold_stop_answers(&self, held: bool) {
        self.stop_answers.send_replace(held);
    }

    /// The targets of every call of `m` so far, held or not.
    pub fn entered(&self, m: M) -> Vec<String> {
        let all = self.entered.lock().unwrap();
        all.iter()
            .filter(|(method, _)| *method == m)
            .map(|(_, t)| t.clone())
            .collect()
    }

    /// Calls of `m` held at a gate right now.
    pub fn waiting(&self, m: M) -> usize {
        self.waiting.lock().unwrap().get(&m).copied().unwrap_or(0)
    }

    async fn enter(&self, method: M, target: String, op: Option<OpId>) {
        self.entered.lock().unwrap().push((method, target.clone()));
        let held =
            |s: &Blocks| s.contains(&(method, None)) || s.contains(&(method, Some(target.clone())));
        let mut rx = self.blocked.subscribe();
        if held(&rx.borrow()) {
            let _waiting = Waiting::new(&self.waiting, method);
            let _ = rx.wait_for(|s| !held(s)).await;
        }
        self.log.push(Event::Runtime { method, target, op });
    }

    fn annotate(&self, mut obs: SandboxObservation) -> SandboxObservation {
        let k = key(&obs.sandbox);
        if self.deleting.lock().unwrap().contains_key(&k) {
            obs.phase = fort_core::runtime::SandboxPhase::Deleting;
        }
        obs
    }
}

#[async_trait]
impl Runtime for GatedRuntime {
    async fn info(&self) -> Result<RuntimeInfo, RuntimeError> {
        self.enter(M::Info, String::new(), None).await;
        self.inner.info().await
    }
    async fn global_policy_active(&self) -> Result<bool, RuntimeError> {
        self.enter(M::GlobalPolicyActive, String::new(), None).await;
        self.inner.global_policy_active().await
    }
    async fn ensure_project(
        &self,
        p: &ProjectRuntimeSpec,
        op: OpId,
    ) -> Result<WorkspaceRef, RuntimeError> {
        self.enter(M::EnsureProject, p.name.as_str().to_owned(), Some(op))
            .await;
        self.inner.ensure_project(p, op).await
    }
    async fn delete_project(
        &self,
        w: &WorkspaceRef,
        op: OpId,
    ) -> Result<DeleteOutcome, RuntimeError> {
        self.enter(M::DeleteProject, w.as_str().to_owned(), Some(op))
            .await;
        if self
            .accepting_workspaces
            .lock()
            .unwrap()
            .contains(w.as_str())
        {
            return Ok(DeleteOutcome::Accepted);
        }
        self.inner.delete_project(w, op).await
    }
    async fn create_agent(
        &self,
        d: &AgentDeployment,
        w: &WorkspaceRef,
        op: OpId,
    ) -> Result<SandboxObservation, RuntimeError> {
        self.enter(M::CreateAgent, w.as_str().to_owned(), Some(op))
            .await;
        let obs = self.inner.create_agent(d, w, op).await?;
        Ok(self.annotate(obs))
    }
    async fn get_agent(&self, s: &SandboxRef) -> Result<Option<SandboxObservation>, RuntimeError> {
        self.enter(M::GetAgent, key(s), None).await;
        Ok(self.inner.get_agent(s).await?.map(|o| self.annotate(o)))
    }
    async fn update_policy(
        &self,
        s: &SandboxRef,
        d: &AgentDeployment,
        rv: u64,
        op: OpId,
    ) -> Result<PolicyRevision, RuntimeError> {
        self.enter(M::UpdatePolicy, key(s), Some(op)).await;
        let before = self.policy_version(&key(s));
        let r = self.inner.update_policy(s, d, rv, op).await;
        // A lost answer of an applied update still stored its revision with our provenance.
        let version = match &r {
            Ok(rev) => Some(rev.version),
            Err(_) => self.policy_version(&key(s)).filter(|v| Some(*v) != before),
        };
        if let Some(v) = version {
            let prov = deployment_annotations(d, op);
            self.provenance.lock().unwrap().insert(key(s), (v, prov));
        }
        r
    }
    async fn policy_status(&self, s: &SandboxRef) -> Result<PolicyObservation, RuntimeError> {
        self.enter(M::PolicyStatus, key(s), None).await;
        let mut p = self.inner.policy_status(s).await?;
        if let Some((v, prov)) = self.provenance.lock().unwrap().get(&key(s))
            && *v == p.latest.version
        {
            p.provenance.extend(prov.clone());
        }
        Ok(p)
    }
    async fn stop(&self, s: &SandboxRef, op: OpId) -> Result<(), RuntimeError> {
        self.enter(M::Stop, key(s), Some(op)).await;
        let result = self.inner.stop(s, op).await;
        let mut held = self.stop_answers.subscribe();
        if *held.borrow() {
            let _waiting = Waiting::new(&self.waiting, M::Stop);
            held.wait_for(|held| !held).await.unwrap();
        }
        result
    }
    async fn start(&self, s: &SandboxRef, op: OpId) -> Result<(), RuntimeError> {
        self.enter(M::Start, key(s), Some(op)).await;
        self.inner.start(s, op).await
    }
    async fn delete(&self, s: &SandboxRef, op: OpId) -> Result<DeleteOutcome, RuntimeError> {
        self.enter(M::Delete, key(s), Some(op)).await;
        let k = key(s);
        if self.stalled.lock().unwrap().contains(&k) {
            return Ok(DeleteOutcome::Accepted);
        }
        if self.accepting.lock().unwrap().contains(&k) {
            let present = self.inner.sandboxes().iter().any(|o| key(&o.sandbox) == k);
            if present {
                self.deleting.lock().unwrap().insert(k, s.clone());
            }
            return Ok(DeleteOutcome::Accepted);
        }
        self.inner.delete(s, op).await
    }
    async fn register_provider(
        &self,
        w: &WorkspaceRef,
        p: ProviderRegistration,
        op: OpId,
    ) -> Result<ProviderRef, RuntimeError> {
        self.enter(M::RegisterProvider, w.as_str().to_owned(), Some(op))
            .await;
        self.inner.register_provider(w, p, op).await
    }
    async fn rotate_provider(
        &self,
        w: &WorkspaceRef,
        p: ProviderRotation,
        op: OpId,
    ) -> Result<RotationReport, RuntimeError> {
        self.enter(M::RotateProvider, w.as_str().to_owned(), Some(op))
            .await;
        self.inner.rotate_provider(w, p, op).await
    }
    async fn delete_provider(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
        op: OpId,
    ) -> Result<DeleteOutcome, RuntimeError> {
        let target = format!("{}/{}", w.as_str(), name.as_str());
        self.enter(M::DeleteProvider, target, Some(op)).await;
        self.inner.delete_provider(w, name, op).await
    }
    async fn provider_labels(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
    ) -> Result<Option<BTreeMap<String, String>>, RuntimeError> {
        self.inner.provider_labels(w, name).await
    }
    async fn provider_status(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
    ) -> Result<ProviderRuntimeStatus, RuntimeError> {
        self.enter(M::ProviderStatus, w.as_str().to_owned(), None)
            .await;
        self.inner.provider_status(w, name).await
    }
    fn watch(&self, s: &SandboxRef) -> BoxStream<'static, RuntimeEvent> {
        self.inner.watch(s)
    }
    async fn adopt(&self) -> Result<Vec<AdoptedSandbox>, RuntimeError> {
        self.enter(M::Adopt, String::new(), None).await;
        self.inner.adopt().await
    }
}
