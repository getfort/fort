//! Seeding for the SPA-664 Slack test: one apply declaring two running agents, and the
//! approval request a gate makes, as `fort-console`'s approval world seeds them.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use fort_core::approval::ApprovalOrigin;
use fort_core::ledger::payload::{AgentChange, AgentSection, EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, Hash32, LedgerDraft, StreamId};
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::policy_ir::{
    AgentKey, AgentName, CompilerVersion, ImageRef, IrHash, ProjectName, StepUpRequirement,
};
use fort_core::runtime::{ApplyId, IntentHashes, OpId, ReconcileTrigger, SandboxName};
use fort_core::{
    ActorRef, AgentId, AgentRef, BundleHash, DecisionId, EngineId, Generation, OrgId, SandboxId,
    TimestampMs,
};
use fort_store::repos::{AgentRepo, BundleRepo as _, SandboxMapRepo as _};
use fort_store::types::{
    AgentStatus, BeginGeneration, CommitApply, Desired, DesiredAgent, DesiredProject, LinkSandbox,
    StageApply, StoredBundle,
};
use fort_testkit::FakeStore;
use fort_warden_approvals::OpenApproval;
use ulid::Ulid;

pub(super) fn draft(now: TimestampMs) -> LedgerDraft {
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let system = StreamId::new("system").unwrap();
    LedgerDraft::new(system, now, Actor::System {}, None, body).unwrap()
}

pub(super) struct NoKick;

impl ReconcileTrigger for NoKick {
    fn enqueue(&self, _: AgentId) {}
}

fn worker(project: &str) -> DesiredAgent {
    DesiredAgent {
        key: AgentKey {
            project: ProjectName::new(project).unwrap(),
            agent: AgentName::new("worker").unwrap(),
        },
        image: format!("registry.example/fort/agent@sha256:{}", "ab".repeat(32))
            .parse::<ImageRef>()
            .unwrap(),
        spec_json: "{}".to_owned(),
        spec_version: 1,
        hashes: IntentHashes {
            static_hash: [1; 32],
            network_hash: [1; 32],
            intent_hash: [1; 32],
        },
        change: Some(AgentChange::Added),
        sections: vec![
            AgentSection::Network,
            AgentSection::Rules,
            AgentSection::Static,
        ],
    }
}

/// Apply 1 by `system` declaring `alpha/worker` and `beta/worker`, each running generation 1
/// (seeded as `fort-console`'s approval world does).
pub(super) async fn seed(store: &FakeStore, now: TimestampMs) -> (ApplyId, Vec<AgentRef>) {
    let apply_id = ApplyId::from_ulid(Ulid::from_parts(6, 1));
    let by = ActorRef::system();
    let bundle = StoredBundle {
        hash: BundleHash::from_bytes([1; 32]),
        ir_hash: IrHash::from_bytes([1; 32]),
        schema_version: 1,
        ir_version: 1,
        compiler_version: CompilerVersion::new("0.1.0").unwrap(),
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        source_tar: vec![1],
        ir_json: "{}".to_owned(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: now,
        created_by: by.clone(),
    };
    let stage = StageApply {
        apply_id,
        org_id: OrgId::default(),
        bundle,
        expected_active: None,
        applied_by: by,
        request_id: None,
        diff_json: "{}".to_owned(),
        diff_version: 1,
        now,
        step_up_use: None,
    };
    store.stage_apply(stage).await.unwrap();
    let projects = ["alpha", "beta"].map(|p| DesiredProject {
        name: ProjectName::new(p).unwrap(),
        desired: Desired::Present,
    });
    let commit = CommitApply {
        apply_id,
        org_id: OrgId::default(),
        projects: projects.to_vec(),
        agents: vec![worker("alpha"), worker("beta")],
        tool_servers: Vec::new(),
        labels: Vec::new(),
        record: draft(now),
        now,
    };
    let (_, ids) = store.commit_apply(commit).await.unwrap();
    let mut refs: Vec<AgentRef> = ids.into_values().collect();
    refs.sort_by(|a, b| a.project_name.as_str().cmp(b.project_name.as_str()));
    for (n, agent) in (1_u64..).zip(&refs) {
        live(store, agent, n, now).await;
    }
    (apply_id, refs)
}

async fn live(store: &FakeStore, agent: &AgentRef, n: u64, now: TimestampMs) {
    let rec = AgentRepo::get(store, agent.id).await.unwrap().unwrap();
    let op: OpId = format!("00000000-0000-4000-8000-{n:012x}").parse().unwrap();
    let target = SandboxName::new(format!("a{n:018}")).unwrap();
    let begin = BeginGeneration {
        id: agent.id,
        expected_status: rec.status,
        expected_generation: rec.generation,
        op,
        target: target.clone(),
        payload_digest: [0; 32],
        now,
    };
    let (rec, _) = store.begin_generation(begin).await.unwrap();
    let link = LinkSandbox {
        sandbox_id: SandboxId::new(format!("sbx-{n}")).unwrap(),
        agent_id: agent.id,
        generation: rec.generation.unwrap(),
        name: target,
        workspace: fort_core::runtime::WorkspaceRef::new(agent.project_name.as_str()).unwrap(),
        bundle_hash: rec.bundle_hash,
        hashes: rec.hashes,
        op,
        adopted: false,
        agent_status: AgentStatus::Running,
        now,
    };
    store.link(link).await.unwrap();
}

/// The request a gate makes for a `restart` call on `agent` (the `a`-th agent).
pub(super) fn open_request(agent: &AgentRef, apply: ApplyId, a: usize) -> OpenApproval {
    let k = u8::try_from(a + 1).unwrap();
    let args = format!(r#"{{"arguments":{{"n":{k}}},"server":"ops","tool":"restart"}}"#);
    OpenApproval {
        project_id: agent.project_id,
        agent_id: agent.id,
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([1; 32]),
        opening_apply: Some(apply),
        server: ServerRef {
            scheme: "http".to_owned(),
            host: "host.openshell.internal".to_owned(),
            port: 7450,
            path: "/tools/ops/mcp".to_owned(),
        },
        tool: "restart".to_owned(),
        canonical_call: CanonicalCall::from_jcs(args.into_bytes()).unwrap(),
        grant_hash: GrantHash::from_bytes([k; 32]),
        rule_ids: Vec::new(),
        ttl: None,
        widen_allowed: false,
        step_up: StepUpRequirement::Any,
        required_approvals: 1,
        origin: ApprovalOrigin {
            sandbox_id: SandboxId::new(format!("sbx-{}", a + 1)).unwrap(),
            decision_id: DecisionId::from_ulid(Ulid::from_parts(2, u128::from(k))),
            request_id: format!("req-{k}"),
        },
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        call_hash: Hash32::from_bytes([7; 32]),
    }
}
