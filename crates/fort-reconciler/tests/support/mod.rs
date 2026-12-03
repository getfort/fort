//! Builders for planner tests: an agent row with a real `AgentIr` spec, its live sandbox row,
//! the runtime's and the policy's view, and the config.
#![allow(dead_code, reason = "each test binary uses a subset")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    reason = "test helpers fail loudly; the no-panic rule covers production paths"
)]

pub mod adopt_world;
pub mod edges;
pub mod enforcer;
pub mod exec;
pub mod faults;
pub mod gated;
pub mod harness;
pub mod ledger_fault;
pub mod probe_cleanup;
pub mod probe_label;
pub mod probe_replace;
pub mod probe_world;
pub mod probes;
pub mod reads;

use std::collections::{BTreeMap, BTreeSet};

use fort_core::policy_ir::{
    AgentIr, AgentKey, AgentName, AgentResources, ProjectName, ProviderName, RepoPath,
    RestartPolicy, RuntimeIntent, SourceRef,
};
use fort_core::runtime::{
    Condition, IntentHashes, OpId, PolicyLoadStatus, PolicyObservation, PolicyRevision,
    SandboxName, SandboxObservation, SandboxPhase, SandboxRef, WorkspaceRef,
};
use fort_core::{
    AgentId, AgentRef, BundleHash, Generation, OrgId, ProjectId, SandboxId, TimestampMs,
};
use fort_reconciler::ReconcilerConfig;
use fort_reconciler::model::{DesiredAgent, Governance, ObservedAgent, Readiness};
use fort_reconciler::plan::PlanConfig;
use fort_store::types::{AgentRecord, AgentStatus, Desired, SandboxRecord};
use ulid::Ulid;

pub const T0: i64 = 1_700_000_000_000;
pub const POLICY_HASH: &str = "loaded-policy";
pub const DIGEST: &str = "ab";

pub fn at(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(T0 + ms)
}

pub fn hashes(s: u8, n: u8) -> IntentHashes {
    IntentHashes {
        static_hash: [s; 32],
        network_hash: [n; 32],
        intent_hash: [s ^ n; 32],
    }
}

pub fn agent_ref(n: u128, project: &str) -> AgentRef {
    AgentRef {
        id: AgentId::from_ulid(Ulid::from_parts(1, n)),
        project_id: ProjectId::from_ulid(Ulid::from_parts(2, 1)),
        project_name: ProjectName::new(project).unwrap(),
        name: AgentName::new(format!("agent{n}")).unwrap(),
    }
}

pub fn image() -> String {
    format!("registry.example/fort/agent@sha256:{}", DIGEST.repeat(32))
}

pub fn intent(project: &str, name: &str) -> RuntimeIntent {
    RuntimeIntent {
        agent: AgentKey {
            project: ProjectName::new(project).unwrap(),
            agent: AgentName::new(name).unwrap(),
        },
        image: image().parse().unwrap(),
        argv: vec!["/app/run".to_owned()],
        env: BTreeMap::new(),
        resources: AgentResources {
            cpus_milli: 1000,
            memory_mb: 512,
        },
        restart: RestartPolicy::OnFailure,
        binaries: vec![],
        providers: BTreeSet::from([ProviderName::new("anthropic").unwrap()]),
        egress: vec![],
        tool_endpoints: vec![],
    }
}

pub fn spec_json(project: &str, name: &str) -> String {
    let ir = AgentIr {
        key: AgentKey {
            project: ProjectName::new(project).unwrap(),
            agent: AgentName::new(name).unwrap(),
        },
        description: String::new(),
        labels: BTreeMap::new(),
        runtime: intent(project, name),
        tool_access: BTreeMap::new(),
        source: SourceRef {
            file: RepoPath::new("agents.yaml").unwrap(),
            line: 1,
            column: 1,
        },
    };
    serde_json::to_string(&ir).unwrap()
}

/// An agent row in `status` at `generation` (0 = none) with intent hashes `h`.
pub fn record(status: AgentStatus, generation: u64, h: IntentHashes) -> AgentRecord {
    let agent = agent_ref(1, "proj");
    AgentRecord {
        spec_json: spec_json("proj", agent.name.as_str()),
        agent,
        org_id: OrgId::default(),
        image: image().parse().unwrap(),
        spec_version: 1,
        hashes: h,
        bundle_hash: BundleHash::from_bytes([1; 32]),
        policy_apply_id: None,
        widening_apply_id: None,
        generation: Generation::new(generation).ok(),
        desired: Desired::Present,
        status,
        status_reason: String::new(),
        stopped: false,
        restart_request: None,
        last_restart_count: 0,
        stable_restart_count: None,
        stable_since: None,
        failure_count: 0,
        failure_window_start: None,
        next_attempt_at: None,
        created_at: at(0),
        updated_at: at(0),
        deleted_at: None,
    }
}

pub fn sandbox_row(r: &AgentRecord, h: IntentHashes) -> SandboxRecord {
    SandboxRecord {
        sandbox_id: SandboxId::new("sbx-1").unwrap(),
        org_id: OrgId::default(),
        agent_id: r.agent.id,
        generation: r.generation.unwrap_or(Generation::FIRST),
        name: SandboxName::new("a1").unwrap(),
        workspace: WorkspaceRef::new("proj").unwrap(),
        policy_version: 1,
        policy_hash: POLICY_HASH.to_owned(),
        bundle_hash: r.bundle_hash,
        hashes: h,
        last_op_id: OpId::from_random([1; 16]),
        adopted: false,
        created_at: at(0),
        ended_at: None,
    }
}

pub fn runtime(phase: SandboxPhase) -> SandboxObservation {
    SandboxObservation {
        sandbox: SandboxRef {
            workspace: WorkspaceRef::new("proj").unwrap(),
            name: SandboxName::new("a1").unwrap(),
            id: Some(SandboxId::new("sbx-1").unwrap()),
        },
        phase,
        // Created under the OpenShell this build pins (M26a), as the fake runtime labels it.
        labels: BTreeMap::from([(
            fort_core::runtime::OPENSHELL_VERSION_LABEL.to_owned(),
            "0.1.9".to_owned(),
        )]),
        annotations: BTreeMap::new(),
        image: image(),
        providers: vec!["anthropic".to_owned()],
        current_policy_version: 1,
        restart_count: 0,
        exit_code: None,
        conditions: vec![],
        resource_version: 7,
    }
}

pub fn policy(status: PolicyLoadStatus) -> PolicyObservation {
    PolicyObservation {
        latest: PolicyRevision {
            version: 1,
            policy_hash: POLICY_HASH.to_owned(),
            status,
        },
        active_version: 1,
        source_global: false,
        provenance: BTreeMap::new(),
    }
}

/// `sha256:<hex>`, as the annotations carry a hash.
pub fn sha256_annotation(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let hex = bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    });
    format!("sha256:{hex}")
}

/// A revision stored by an `UpdateConfig` for intent `h` from the `record()` bundle (its
/// provenance names both hashes).
pub fn for_intent(mut p: PolicyObservation, h: IntentHashes) -> PolicyObservation {
    p.provenance.insert(
        "fort.io/intent-hash".to_owned(),
        sha256_annotation(&h.intent_hash),
    );
    p.provenance.insert(
        "fort.io/bundle-hash".to_owned(),
        sha256_annotation(&[1; 32]),
    );
    p
}

pub fn condition(kind: &str, reason: &str) -> Condition {
    Condition {
        kind: kind.to_owned(),
        status: "False".to_owned(),
        reason: reason.to_owned(),
        message: String::new(),
    }
}

pub fn desired(r: AgentRecord) -> DesiredAgent {
    DesiredAgent::new(r, None, |_| None)
}

/// Everything ready, no sandbox.
pub fn ready() -> ObservedAgent {
    ObservedAgent {
        tools_ready: true,
        providers_present: true,
        project_ready: true,
        governance: Governance::Governed,
        readiness: Readiness::Known,
        journal: Readiness::Known,
        ..ObservedAgent::default()
    }
}

/// A converged running agent: live row, Ready, policy loaded with the recorded hash.
pub fn converged(h: IntentHashes) -> (DesiredAgent, ObservedAgent) {
    let r = record(AgentStatus::Running, 1, h);
    let o = ObservedAgent {
        sandbox: Some(sandbox_row(&r, h)),
        runtime: Some(runtime(SandboxPhase::Ready)),
        policy: Some(policy(PolicyLoadStatus::Loaded)),
        ..ready()
    };
    (desired(r), o)
}

pub fn cfg() -> PlanConfig {
    PlanConfig::from_config(&ReconcilerConfig::default(), 0.5)
}
