//! The fake runtime's state: workspaces, sandboxes, policy revisions and providers, with
//! OpenShell's `request_id` replay rule (a write whose op id was already admitted changes
//! nothing and answers as the first did, RTM-006).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::time::Duration;

use fort_core::provider::{ProviderName, ProviderRef, RotationReport};
use fort_core::runtime::{
    AgentDeployment, DeleteOutcome, OpId, PolicyLoadStatus, PolicyObservation, PolicyRevision,
    RuntimeError, RuntimeExtension, RuntimeInfo, SandboxName, SandboxObservation, SandboxPhase,
    SandboxRef, WorkspaceRef,
};
use fort_core::{AgentId, Generation, SandboxId};
use sha2::{Digest, Sha256};

use super::watch::Watchers;
use super::{Call, RuntimeMethod};

/// When a scripted fault fires: before the call changes anything, or after it was applied
/// and its answer is lost (a timeout or crash after admission, RTM-006).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Phase {
    Before,
    After,
}

/// The first answer to an admitted write, returned again when its op id is replayed.
#[derive(Clone, Debug)]
pub(super) enum Answer {
    Workspace(WorkspaceRef),
    Deleted(DeleteOutcome),
    Sandbox(SandboxObservation),
    Revision(PolicyRevision),
    Done,
    Provider(ProviderRef),
    Rotation(RotationReport),
}

/// One sandbox and its policy history.
#[derive(Clone, Debug)]
pub(super) struct Sandbox {
    pub obs: SandboxObservation,
    pub revisions: Vec<PolicyRevision>,
    /// Ticks left in `Provisioning`.
    pub ticks_left: u32,
    /// Scripted phases, each after its number of ticks (`FakeRuntime::script_phases`).
    pub script: VecDeque<(SandboxPhase, u32)>,
}

impl Sandbox {
    pub fn policy(&self, global: bool) -> Option<PolicyObservation> {
        let latest = self.revisions.last()?.clone();
        Some(PolicyObservation {
            active_version: self.obs.current_policy_version,
            latest,
            source_global: global,
            provenance: BTreeMap::new(),
        })
    }

    /// Moves to `phase` (a new resource version).
    pub fn set_phase(&mut self, phase: SandboxPhase) {
        self.obs.phase = phase;
        self.obs.resource_version = self.obs.resource_version.saturating_add(1);
    }

    /// A new revision with `hash`, kept `Pending` (not in force) until [`Self::load_pending`].
    pub fn queue(&mut self, hash: String) -> PolicyRevision {
        let active = self.obs.current_policy_version;
        let mut rev = self.load(hash);
        self.obs.current_policy_version = active;
        rev.status = PolicyLoadStatus::Pending;
        if let Some(last) = self.revisions.last_mut() {
            last.status = PolicyLoadStatus::Pending;
        }
        rev
    }

    /// A start's supervisor loads the latest revision if it is still pending.
    pub fn load_pending(&mut self) {
        if let Some(last) = self.revisions.last_mut()
            && last.status == PolicyLoadStatus::Pending
        {
            last.status = PolicyLoadStatus::Loaded;
            self.obs.current_policy_version = last.version;
        }
    }

    /// A new loaded revision with `hash`.
    pub fn load(&mut self, hash: String) -> PolicyRevision {
        // Numbered after the latest revision, not the active one (a failed update stays).
        let latest = self.revisions.last().map_or(0, |r| r.version);
        let version = latest
            .max(self.obs.current_policy_version)
            .saturating_add(1);
        let rev = PolicyRevision {
            version,
            policy_hash: hash,
            status: PolicyLoadStatus::Loaded,
        };
        self.revisions.push(rev.clone());
        self.obs.current_policy_version = version;
        self.obs.resource_version = self.obs.resource_version.saturating_add(1);
        rev
    }
}

/// Everything the runtime holds.
#[derive(Debug)]
pub(super) struct World {
    pub info: RuntimeInfo,
    pub workspaces: BTreeSet<WorkspaceRef>,
    pub sandboxes: BTreeMap<(WorkspaceRef, SandboxName), Sandbox>,
    pub providers: BTreeMap<(WorkspaceRef, ProviderName), ProviderRef>,
    /// The labels each provider was created with.
    pub provider_labels: BTreeMap<(WorkspaceRef, ProviderName), BTreeMap<String, String>>,
    /// Credential variable names each provider received (never values).
    pub credential_names: BTreeMap<(WorkspaceRef, ProviderName), Vec<String>>,
    pub global_policy: bool,
    /// A policy update to a stopped sandbox stays `Pending` until a start loads it, as OpenShell's
    /// supervisor does (`FakeRuntime::defer_loads_while_stopped`).
    pub defer_stopped_loads: bool,
    /// Admitted writes and their first answers (OpenShell's `request_id` replay rule).
    pub answers: BTreeMap<OpId, (RuntimeMethod, String, Answer)>,
    pub faults: BTreeMap<(RuntimeMethod, Phase), (RuntimeError, u32)>,
    /// A failure that takes the place of a `Before` fault once it has run out (`fail_then`).
    pub follow_ups: BTreeMap<RuntimeMethod, RuntimeError>,
    pub calls: Vec<Call>,
    pub ready_after: u32,
    pub latency: Duration,
    pub next_id: u64,
    pub watchers: Watchers,
}

impl Default for World {
    fn default() -> Self {
        Self {
            info: governed_info(),
            workspaces: BTreeSet::new(),
            sandboxes: BTreeMap::new(),
            providers: BTreeMap::new(),
            provider_labels: BTreeMap::new(),
            credential_names: BTreeMap::new(),
            global_policy: false,
            defer_stopped_loads: false,
            answers: BTreeMap::new(),
            faults: BTreeMap::new(),
            follow_ups: BTreeMap::new(),
            calls: Vec::new(),
            ready_after: 0,
            latency: Duration::ZERO,
            next_id: 0,
            watchers: Watchers::default(),
        }
    }
}

/// A runtime with every extension Fort needs (RTM-007).
pub(super) fn governed_info() -> RuntimeInfo {
    RuntimeInfo {
        runtime: "openshell",
        version: "0.1.9".to_owned(),
        compute_driver: "docker".to_owned(),
        extensions: vec![RuntimeExtension {
            name: "fort-audit".to_owned(),
            version: "1".to_owned(),
        }],
        governed: true,
        missing: vec![],
    }
}

/// The D19 sandbox name: `a` + 18 base32 characters of
/// `sha256("fort/sandbox-name/v1" ‖ agent_id ‖ u64be(generation))`.
pub fn sandbox_name(agent: AgentId, generation: Generation) -> Option<SandboxName> {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let digest: [u8; 32] = Sha256::new()
        .chain_update(b"fort/sandbox-name/v1")
        .chain_update(agent.to_string())
        .chain_update(generation.get().to_be_bytes())
        .finalize()
        .into();
    // 18 characters are the first 90 bits of the digest, 5 bits each, most significant first.
    let head = u128::from_be_bytes(*digest.first_chunk::<16>()?);
    let mut out = String::from("a");
    for i in 1..=18u32 {
        let idx = usize::try_from((head >> (128 - 5 * i)) & 31).ok()?;
        out.push(char::from(*ALPHABET.get(idx)?));
    }
    SandboxName::new(out).ok()
}

impl World {
    /// Tells watchers about every change since the last call.
    pub fn publish(&mut self) {
        let Self {
            watchers,
            sandboxes,
            ..
        } = self;
        watchers.publish(sandboxes);
    }

    /// Records the call, then fails it if a `Before` fault is queued for its method.
    pub fn enter(&mut self, call: Call) -> Result<(), RuntimeError> {
        let method = call.method;
        self.calls.push(call);
        self.fault(method, Phase::Before)
    }

    /// Consumes one queued fault of `method` at `phase`.
    pub fn fault(&mut self, method: RuntimeMethod, phase: Phase) -> Result<(), RuntimeError> {
        let key = (method, phase);
        let Some((err, left)) = self.faults.get_mut(&key) else {
            return Ok(());
        };
        let err = err.clone();
        *left = left.saturating_sub(1);
        if *left == 0 {
            self.faults.remove(&key);
            if phase == Phase::Before
                && let Some(next) = self.follow_ups.remove(&method)
            {
                self.faults.insert(key, (next, 1));
            }
        }
        Err(err)
    }

    pub fn sandbox(&mut self, s: &SandboxRef) -> Result<&mut Sandbox, RuntimeError> {
        self.sandboxes
            .get_mut(&(s.workspace.clone(), s.name.clone()))
            .ok_or(RuntimeError::NotFound)
    }

    /// A new sandbox for `d` in `w`, labelled as the adapter labels it (design/06 §3.12.1).
    pub fn create(
        &mut self,
        d: &AgentDeployment,
        w: &WorkspaceRef,
        op: OpId,
    ) -> Result<SandboxObservation, RuntimeError> {
        let name = sandbox_name(d.agent.id, d.generation).ok_or(RuntimeError::Protocol {
            detail: "sandbox name".to_owned(),
        })?;
        self.next_id = self.next_id.saturating_add(1);
        let id = SandboxId::new(format!("fake-sbx-{}", self.next_id)).map_err(|_| {
            RuntimeError::Protocol {
                detail: "sandbox id".to_owned(),
            }
        })?;
        let mut labels = BTreeMap::from([
            ("fort.io/managed-by".to_owned(), "fortd".to_owned()),
            ("fort.io/agent".to_owned(), d.agent.id.to_string()),
            (
                "fort.io/generation".to_owned(),
                d.generation.get().to_string(),
            ),
        ]);
        // The OpenShell version the sandbox is created under, as the adapter labels it.
        let version = fort_core::runtime::OPENSHELL_VERSION_LABEL.to_owned();
        labels.insert(version, self.info.version.clone());
        // A probe deployment's sandbox names its run (the canonical `ApplyId` text), as the
        // adapter labels it.
        if d.agent.project_name.as_str() == "fort-probe" {
            labels.insert("fort.io/probe".to_owned(), d.apply_id.to_string());
        }
        let annotations = create_annotations(d, op);
        let phase = if self.ready_after == 0 {
            SandboxPhase::Ready
        } else {
            SandboxPhase::Provisioning
        };
        let obs = SandboxObservation {
            sandbox: SandboxRef {
                workspace: w.clone(),
                name: name.clone(),
                id: Some(id),
            },
            phase,
            labels,
            annotations,
            image: d.intent.image.to_string(),
            providers: d
                .intent
                .providers
                .iter()
                .map(|p| p.as_str().to_owned())
                .collect(),
            current_policy_version: 0,
            restart_count: 0,
            exit_code: None,
            conditions: vec![],
            resource_version: 0,
        };
        let mut sbx = Sandbox {
            obs,
            revisions: vec![],
            ticks_left: self.ready_after,
            script: VecDeque::new(),
        };
        sbx.load(policy_hash(d));
        let obs = sbx.obs.clone();
        self.sandboxes.insert((w.clone(), name), sbx);
        Ok(obs)
    }
}

/// The policy hash the fake reports for a deployment: its network hash, hex.
pub(super) fn policy_hash(d: &AgentDeployment) -> String {
    d.hashes
        .network_hash
        .iter()
        .fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

fn create_annotations(d: &AgentDeployment, op: OpId) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("fort.io/op-id".to_owned(), op.to_string()),
        ("fort.io/bundle-hash".to_owned(), d.bundle_hash.prefixed()),
        (
            "fort.io/intent-hash".to_owned(),
            format!(
                "sha256:{}",
                fort_core::ledger::Hash32::from_bytes(d.hashes.intent_hash)
            ),
        ),
        ("fort.io/apply-id".to_owned(), d.apply_id.to_string()),
        ("fort.io/applied-by".to_owned(), d.applied_by.to_string()),
    ])
}
