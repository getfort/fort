//! The gate's in-memory state (design/02 §4.1): sandbox bindings, agent views, the single active
//! bundle and the probe slot, each read as one lock-free snapshot, and step 1's sandbox identity
//! check (ENF-001). The registry (`registry.rs`) writes it.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use arc_swap::{ArcSwap, ArcSwapOption};
use fort_core::approval::StopSwitch;
use fort_core::attest::AttestKeys;
use fort_core::gate::{AgentIds, EntryConfig, GateError, ProbeTap, check_agent_ids};
use fort_core::ledger::DecisionSink;
use fort_core::limiter::Limiter;
use fort_core::policy_ir::{AgentKey, AgentName, McpMethod, PolicyIr, ProjectName, ServerName};
use fort_core::reason::{ReasonCode, codes};
use fort_core::runtime::ApplyId;
use fort_core::signal::Signal;
use fort_core::{
    AgentId, AgentRef, BundleHash, Clock, EngineId, Generation, Heartbeat, ProjectId, SandboxId,
};
use fort_warden_approvals::ApprovalBook;
use fort_warden_inspect::ParseLimits;
use fort_warden_policy::{LoadedPolicy, PolicyEngine};

use crate::pipeline::Admission;

/// The project whose agents are evaluated against the probe slot, never the active bundle
/// (R60, R74).
pub const PROBE_PROJECT: &str = "fort-probe";

/// The gate's runtime settings, mapped by fortd from `fortd.toml` `[gate]` and `[relay]`
/// (design/02 §9; the file schema is `fort-config`'s).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateConfig {
    /// `gate.deadline`: the decision deadline (default 400 ms).
    pub deadline: Duration,
    /// `gate.store_timeout`: the store request of each hot-path write, an approval open or a
    /// grant consume (default 250 ms). For an open it starts once the agent's open lock is held;
    /// the lock wait is bounded by the decision deadline.
    pub store_timeout: Duration,
    /// `gate.signal_budget`: all signals together (default 50 ms).
    pub signal_budget: Duration,
    /// `gate.max_inflight_per_sandbox` (default 32).
    pub max_inflight_per_sandbox: u32,
    /// `gate.max_inflight_total` (default 1024).
    pub max_inflight_total: u32,
    /// `gate.limits.*` and the fixed parser limits.
    pub limits: ParseLimits,
    /// `relay.advertised_host`: the host of every governed tool endpoint.
    pub relay_host: String,
    /// `relay.port`.
    pub relay_port: u16,
    /// `ledger.store_tool_arguments`: decision records carry each call (design/04 §3.3).
    pub store_tool_arguments: bool,
    /// `ledger.max_call_bytes`: a longer call is recorded as `call_omitted: too_large`.
    pub max_call_bytes: u32,
    /// `ledger.gate_wait_durable` with `ledger.gate_durable_timeout_ms`: how long a decision
    /// waits for its record to be durable before it answers (LED-005, ENF-011). `None`, the
    /// default, answers as soon as the record is queued. fortd maps it with
    /// `LedgerConfig::gate_durable_wait`.
    pub durable_wait: Option<Duration>,
}

/// What [`Gate::new`] is built from; fortd injects every trait object (R78).
#[derive(Clone)]
pub struct GateDeps {
    /// Settings.
    pub config: GateConfig,
    /// The policy engine (Cedar in fortd).
    pub engine: Arc<dyn PolicyEngine>,
    /// Pending approvals, grants and declined cooldowns.
    pub book: Arc<ApprovalBook>,
    /// The stop switch the gate checks before anything else (ENF-003); fortd passes
    /// `fort_warden_approvals::Stops`.
    pub stops: Arc<dyn StopSwitch>,
    /// The ledger (design/04 §2.7).
    pub ledger: Arc<dyn DecisionSink>,
    /// Signals; empty in v0. They can only raise risk (ENF-004).
    pub signals: Vec<Arc<dyn Signal>>,
    /// `NoopLimiter` in v0.
    pub limiter: Arc<dyn Limiter>,
    /// The relay attestation keys (design/02 §7).
    pub attest: Arc<AttestKeys>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
}

/// Warden's tool-call gate: implements `ToolCallGate` (the pipeline) and `GateRegistry`. Cheap
/// to clone: every clone is the same gate, so a decision can run as its own task and finish
/// even when its caller is dropped.
#[derive(Clone)]
pub struct Gate {
    inner: Arc<GateInner>,
}

/// What every clone of a [`Gate`] shares.
pub struct GateInner {
    deps: GateDeps,
    pub(crate) state: GateState,
    /// In-flight counts and unrecorded refusals (design/02 §6.2).
    pub(crate) admission: Admission,
    /// Progress of the decision tasks, for the watchdog (OPS-012): see [`Gate::heartbeat`].
    pub(crate) beat: Heartbeat,
}

impl Gate {
    /// A gate with no bundle loaded: it denies every call until `load_bundle`.
    pub fn new(deps: GateDeps) -> Self {
        let beat = Heartbeat::with_clock(Arc::clone(&deps.clock), true);
        Self {
            inner: Arc::new(GateInner {
                deps,
                state: GateState::default(),
                admission: Admission::default(),
                beat,
            }),
        }
    }

    /// The gate executor's progress for the watchdog (OPS-012). Every decision runs as its own
    /// task, which holds a unit of work for its whole life, so a decision wedged past the
    /// shell's deadline (the shell answers `arc_fail_timeout` and moves on while the task lives
    /// on) keeps work in flight with none finishing, and the beat's age grows. An idle gate, and
    /// one whose `ask` verdicts wait for people (an `ask` returns at once; the approval is not a
    /// decision in flight), read as fresh.
    pub fn heartbeat(&self) -> Heartbeat {
        self.beat.clone()
    }

    /// Waits for every decision record still waiting on a late grant consume (design/02 §6.3).
    /// fortd calls it at shutdown after the middleware shell has drained and before the ledger
    /// writer stops, so a late consume is recorded before exit.
    pub async fn drain_late(&self) {
        self.state.late.close();
        self.state.late.wait().await;
    }
}

impl std::ops::Deref for Gate {
    type Target = GateInner;

    fn deref(&self) -> &GateInner {
        &self.inner
    }
}

impl GateInner {
    pub(crate) fn deps(&self) -> &GateDeps {
        &self.deps
    }
}

/// The maps every request reads as snapshots. Each write installs a new map (`rcu` or `store`);
/// `writer` serialises the registry's writes that touch more than one of them, and a sandbox's
/// first bind with them; it is never held across an `.await`. `swap` is held for reading by
/// every decision from its snapshot to its last approval open, and for writing by each bundle
/// swap, so a call evaluated under the old bundle never opens an approval after the new one's
/// rebase (design/03 §3.10.1, ENF-023). `late` runs the decisions and their late records.
#[derive(Default)]
pub(crate) struct GateState {
    pub(crate) swap: tokio::sync::RwLock<()>,
    pub(crate) late: tokio_util::task::TaskTracker,
    pub(crate) sandboxes: ArcSwap<HashMap<SandboxId, SandboxBinding>>,
    pub(crate) agents: ArcSwap<HashMap<AgentId, AgentView>>,
    /// The ACTIVE bundle; every non-probe decision evaluates it (R58, ENF-023).
    pub(crate) active: ArcSwapOption<LoadedBundle>,
    /// The `doctor --probe` slot, only for agents of its project (R60, R70).
    pub(crate) probe: ArcSwapOption<ProbeSlot>,
    writer: Mutex<Ended>,
    /// Tests only: every decision waits here between its grant lookup and its consume
    /// (`enf_007_lost_race_opens_approval`).
    #[cfg(test)]
    pub(crate) before_consume: Mutex<Option<Arc<tokio::sync::Barrier>>>,
    /// Tests only: a bundle load tells the first notify once it has swapped, then waits for the
    /// second before its rebase (`enf_023_swap_window_filters_grants`).
    #[cfg(test)]
    pub(crate) swap_window: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    /// Tests only: what each full record build does, one entry per build, in call order
    /// (`record::BuildFault`); an empty queue builds normally.
    #[cfg(test)]
    pub(crate) build_faults: Mutex<VecDeque<crate::record::BuildFault>>,
    /// Tests only: what the next bundle load gets wrong (`test_faults::Faults`).
    #[cfg(test)]
    pub(crate) faults: crate::test_faults::Faults,
}

impl GateState {
    /// The registry's write lock, with the ended sandboxes it guards. A poisoned lock is still
    /// usable: a write cut short by a panic leaves maps that only deny more (each swap removes
    /// or narrows, or adds a binding that is itself complete).
    pub(crate) fn write(&self) -> MutexGuard<'_, Ended> {
        self.writer.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Sandboxes that ended, so a late bind of one (a delayed post-commit, a stale first request)
/// is refused. Sandbox ids are never reused; the most recent [`Ended::CAP`] are kept.
#[derive(Default)]
pub(crate) struct Ended {
    order: VecDeque<SandboxId>,
    ids: HashSet<SandboxId>,
}

impl Ended {
    /// How many ended ids are remembered.
    pub(crate) const CAP: usize = 4096;

    /// Remembers `id` as ended.
    pub(crate) fn insert(&mut self, id: SandboxId) {
        if self.ids.insert(id.clone()) {
            self.order.push_back(id);
        }
        while self.order.len() > Self::CAP {
            if let Some(old) = self.order.pop_front() {
                self.ids.remove(&old);
            }
        }
    }

    /// Whether `id` ended.
    pub(crate) fn contains(&self, id: &SandboxId) -> bool {
        self.ids.contains(id)
    }
}

/// One sandbox's deployment identity (POL-006): compared with the entry config, never used to
/// pick rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxBinding {
    /// The agent it runs.
    pub agent_id: AgentId,
    /// The generation it runs.
    pub generation: Generation,
    /// The bundle it was deployed with.
    pub bundle_hash: BundleHash,
    /// An `UpdateConfig` in progress (design/06 §3.11).
    pub staged: Option<(Generation, BundleHash)>,
}

impl SandboxBinding {
    /// The entry names this binding's agent and its live or staged deployment.
    pub(crate) fn accepts(&self, e: &EntryConfig) -> bool {
        let named = (e.generation, e.bundle_hash);
        e.agent_id == self.agent_id
            && (named == (self.generation, self.bundle_hash) || self.staged == Some(named))
    }

    /// It runs, or is being updated to, `generation` of `agent`.
    pub(crate) fn holds(&self, agent: AgentId, generation: Generation) -> bool {
        self.agent_id == agent
            && (self.generation == generation || self.staged.map(|s| s.0) == Some(generation))
    }
}

/// What the gate knows of one agent (R80): from `stage_deployment`'s `AgentRef`, or from the
/// `AgentIds` of a load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentView {
    /// Its project's id.
    pub project_id: ProjectId,
    /// Its project's name; `fort-probe` selects the probe slot (R74).
    pub project_name: ProjectName,
    /// Its name within the project.
    pub name: AgentName,
    /// The committed generation; `None` until the first create commits.
    pub current_generation: Option<Generation>,
    /// A `CreateSandbox` in progress.
    pub staged: Option<(Generation, BundleHash)>,
    /// Calling agents, outermost first; empty in v0 (design/13).
    pub ancestors: Vec<AgentId>,
}

impl AgentView {
    /// A new view of `r`, nothing deployed yet.
    pub(crate) fn new(r: &AgentRef) -> Self {
        Self {
            project_id: r.project_id,
            project_name: r.project_name.clone(),
            name: r.name.clone(),
            current_generation: None,
            staged: None,
            ancestors: Vec::new(),
        }
    }

    /// Takes `r`'s names, keeping what is deployed.
    pub(crate) fn refresh(&mut self, r: &AgentRef) {
        self.project_id = r.project_id;
        self.project_name.clone_from(&r.project_name);
        self.name.clone_from(&r.name);
    }

    /// The IR key the engine sees (design/02 §4.3).
    pub(crate) fn key(&self) -> AgentKey {
        AgentKey {
            project: self.project_name.clone(),
            agent: self.name.clone(),
        }
    }

    /// An agent of the `fort-probe` project (R60, R84).
    pub(crate) fn is_probe(&self) -> bool {
        self.project_name.as_str() == PROBE_PROJECT
    }
}

/// One tool server an agent of the bundle may reach (design/02 §4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerBinding {
    /// The server, in the agent's project.
    pub server: ServerName,
    /// Its MCP methods other than `tools/call` (ENF-006); the compiler adds the defaults (R16).
    pub methods: BTreeSet<McpMethod>,
    /// Its transport rules.
    pub transport: McpTransportRules,
}

/// The transport operations a server accepts (design/02 §4.3); the IR has none in v0, so all
/// take the defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McpTransportRules {
    /// The GET receive stream (default `true`).
    pub allow_receive_stream: bool,
    /// DELETE of the session (default `true`).
    pub allow_session_delete: bool,
    /// JSON-RPC responses from the client (default `true`).
    pub allow_client_responses: bool,
}

impl Default for McpTransportRules {
    fn default() -> Self {
        Self {
            allow_receive_stream: true,
            allow_session_delete: true,
            allow_client_responses: true,
        }
    }
}

/// One loaded bundle: the single active one, or the probe slot's (R58, R60).
#[derive(Clone, Debug)]
pub struct LoadedBundle {
    /// Its hash.
    pub hash: BundleHash,
    /// The apply that made it active; `None` for the probe slot, which has no apply
    /// (APR-003 rule b).
    pub apply_id: Option<ApplyId>,
    /// The engine that loaded it.
    pub engine_id: EngineId,
    /// `PolicyEngine::load` output.
    pub policy: LoadedPolicy,
    /// The agents of this bundle, from the `AgentIds` of the load (R80).
    pub agents: HashSet<AgentId>,
    /// The IR it was loaded from; also serves `ExplainAgent` (TRU-001).
    pub ir: Arc<PolicyIr>,
    /// `(agent, "/tools/<server>/mcp")` → the server, from each agent's `tool_access` (R80).
    pub servers: HashMap<(AgentId, String), ServerBinding>,
}

impl LoadedBundle {
    /// Loads `ir` with `engine` and maps its agents through `ids` (R80): `IdsMismatch` if an IR
    /// agent is missing or `ids` is inconsistent, `Load` if `hash` is not the IR's or the engine
    /// refuses it.
    pub(crate) fn build(
        engine: &dyn PolicyEngine,
        hash: BundleHash,
        apply_id: Option<ApplyId>,
        ir: Arc<PolicyIr>,
        ids: &AgentIds,
    ) -> Result<Self, GateError> {
        check_agent_ids(&ir, ids)?;
        if ir.bundle_hash != hash {
            return Err(GateError::Load {
                detail: "the bundle hash is not the IR's".to_owned(),
            });
        }
        let policy = engine.load(&ir).map_err(|e| GateError::Load {
            detail: e.to_string(),
        })?;
        let mut agents = HashSet::new();
        let mut servers = HashMap::new();
        for agent in ir.projects.values().flat_map(|p| p.agents.values()) {
            let Some(r) = ids.get(&agent.key) else {
                return Err(GateError::IdsMismatch {
                    missing: vec![agent.key.clone()],
                });
            };
            agents.insert(r.id);
            for (name, access) in &agent.tool_access {
                let binding = ServerBinding {
                    server: name.clone(),
                    methods: access.methods.clone(),
                    transport: McpTransportRules::default(),
                };
                servers.insert((r.id, format!("/tools/{name}/mcp")), binding);
            }
        }
        Ok(Self {
            hash,
            apply_id,
            engine_id: engine.id(),
            policy,
            agents,
            ir,
            servers,
        })
    }
}

/// The ephemeral `doctor --probe` slot, only for agents of `project` (R60, R70); one swap
/// replaces all three fields together.
#[derive(Clone)]
pub struct ProbeSlot {
    /// The run's `fort-probe` project.
    pub project: ProjectId,
    /// The generated probe bundle (never the active one).
    pub bundle: LoadedBundle,
    /// Receives allowed `report` calls of probe agents.
    pub tap: Arc<dyn ProbeTap>,
}

/// The one bundle snapshot a request is decided on (design/02 §4.2 step 1).
#[derive(Clone)]
pub(crate) enum Snapshot {
    /// The active bundle (every agent outside `fort-probe`).
    Active(Arc<LoadedBundle>),
    /// The probe slot (agents of its `fort-probe` project only).
    Probe(Arc<ProbeSlot>),
}

impl Snapshot {
    /// The bundle to evaluate.
    pub(crate) fn bundle(&self) -> &LoadedBundle {
        match self {
            Self::Active(b) => b,
            Self::Probe(s) => &s.bundle,
        }
    }

    /// Where allowed probe `report` calls go (design/16 §3.2).
    pub(crate) fn tap(&self) -> Option<&Arc<dyn ProbeTap>> {
        match self {
            Self::Active(_) => None,
            Self::Probe(s) => Some(&s.tap),
        }
    }

    /// The apply approvals opened under this snapshot record (APR-003 rule b): the active
    /// bundle's; `None` for the probe slot.
    pub(crate) fn opening_apply(&self) -> Option<ApplyId> {
        self.bundle().apply_id
    }

    /// The snapshot is still what its kind of agent is decided on: the active bundle for the
    /// active kind, the same probe bundle in the probe slot for the probe kind (R74). A grant is
    /// never used, and no approval opened, across a swap (design/03 §3.10.1).
    pub(crate) fn is_current(&self, state: &GateState) -> bool {
        let hash = self.bundle().hash;
        match self {
            Self::Active(_) => state.active.load().as_ref().is_some_and(|b| b.hash == hash),
            Self::Probe(_) => state
                .probe
                .load()
                .as_ref()
                .is_some_and(|s| s.bundle.hash == hash),
        }
    }
}

/// What step 1 resolved for a request.
#[derive(Clone)]
pub(crate) struct Resolved {
    /// The sandbox's binding.
    pub(crate) binding: SandboxBinding,
    /// Its agent.
    pub(crate) agent: AgentView,
    /// The bundle to evaluate.
    pub(crate) snapshot: Snapshot,
}

impl Gate {
    /// Step 1 (ENF-001; design/02 §4.2, R58, R60, R74): the sandbox's binding must accept the
    /// entry config, or an unbound sandbox binds to its agent's staged create. A `fort-probe`
    /// agent then takes the probe slot of its project, every other agent the active bundle.
    pub(crate) fn resolve(
        &self,
        sandbox: &SandboxId,
        entry: &EntryConfig,
    ) -> Result<Resolved, ReasonCode> {
        let bound = self.state.sandboxes.load().get(sandbox).cloned();
        let binding = match bound {
            Some(b) if b.accepts(entry) => b,
            Some(_) => return Err(codes::DENY_SANDBOX_MISMATCH),
            None => self.bind_staged_create(sandbox, entry)?,
        };
        let agent = self
            .state
            .agents
            .load()
            .get(&binding.agent_id)
            .cloned()
            .ok_or(codes::DENY_SANDBOX_UNKNOWN)?;
        let snapshot = if agent.is_probe() {
            let slot = self.state.probe.load_full();
            let slot = slot.filter(|s| s.project == agent.project_id);
            Snapshot::Probe(slot.ok_or(codes::DENY_SANDBOX_UNKNOWN)?)
        } else {
            let active = self.state.active.load_full();
            Snapshot::Active(active.ok_or(codes::FAIL_POLICY_UNLOADED)?)
        };
        Ok(Resolved {
            binding,
            agent,
            snapshot,
        })
    }

    /// Binds an unknown sandbox on its first request (bind before create returns, L-C7): only if
    /// the entry names exactly its agent's staged create and no sandbox holds that agent and
    /// generation yet. First wins; anything else stays unknown. Under the registry's write lock
    /// (every write to the maps takes it), so a bind, commit, end or removal that lands first is
    /// seen and one that comes later waits: one short lock, on a first request only.
    fn bind_staged_create(
        &self,
        sandbox: &SandboxId,
        e: &EntryConfig,
    ) -> Result<SandboxBinding, ReasonCode> {
        let w = self.state.write();
        if w.contains(sandbox) {
            return Err(codes::DENY_SANDBOX_UNKNOWN);
        }
        let map = self.state.sandboxes.load_full();
        // Bound while this request waited (the reconciler's `bind_sandbox`, or a racing request).
        if let Some(bound) = map.get(sandbox) {
            return if bound.accepts(e) {
                Ok(bound.clone())
            } else {
                Err(codes::DENY_SANDBOX_MISMATCH)
            };
        }
        let staged = self
            .state
            .agents
            .load()
            .get(&e.agent_id)
            .and_then(|a| a.staged);
        if staged != Some((e.generation, e.bundle_hash))
            || map.values().any(|b| b.holds(e.agent_id, e.generation))
        {
            return Err(codes::DENY_SANDBOX_UNKNOWN);
        }
        let new = SandboxBinding {
            agent_id: e.agent_id,
            generation: e.generation,
            bundle_hash: e.bundle_hash,
            staged: None,
        };
        let mut map = HashMap::clone(&map);
        map.insert(sandbox.clone(), new.clone());
        self.state.sandboxes.store(Arc::new(map));
        Ok(new)
    }
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
