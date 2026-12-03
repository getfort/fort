//! The store rows a world starts from: one apply by `system` declaring `alpha/worker` and
//! `beta/worker`, each with a running first generation; and later applies that change a
//! worker's rules (the anti-self-approval rules read who made them).

use fort_core::ledger::payload::AgentSection::{self, Network, Rules, Static};
use fort_core::ledger::payload::{AgentChange, EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::policy_ir::{AgentKey, AgentName, CompilerVersion, ImageRef, IrHash, ProjectName};
use fort_core::runtime::{ApplyId, IntentHashes, OpId, SandboxName, WorkspaceRef};
use fort_core::{ActorRef, AgentRef, BundleHash, EngineId, OrgId, SandboxId, TimestampMs};
use fort_store::repos::{AgentRepo, BundleRepo, SandboxMapRepo};
use fort_store::types::{
    AgentStatus, BeginGeneration, CommitApply, Desired, DesiredAgent, DesiredProject, LinkSandbox,
    StageApply, StoredBundle,
};
use fort_testkit::repos::FakeStore;
use ulid::Ulid;

const PROJECTS: [&str; 2] = ["alpha", "beta"];

pub(crate) fn draft(now: TimestampMs) -> LedgerDraft {
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let stream = StreamId::new("system").unwrap();
    LedgerDraft::new(stream, now, Actor::System {}, None, body).unwrap()
}

/// The first apply's bundle.
pub(crate) fn bundle_hash() -> BundleHash {
    BundleHash::from_bytes([1; 32])
}

fn worker(project: &str, change: Option<AgentChange>, sections: &[AgentSection]) -> DesiredAgent {
    let digest = "ab".repeat(32);
    DesiredAgent {
        key: AgentKey {
            project: ProjectName::new(project).unwrap(),
            agent: AgentName::new("worker").unwrap(),
        },
        image: format!("registry.example/fort/agent@sha256:{digest}")
            .parse::<ImageRef>()
            .unwrap(),
        spec_json: "{}".to_owned(),
        spec_version: 1,
        hashes: IntentHashes {
            static_hash: [1; 32],
            network_hash: [1; 32],
            intent_hash: [1; 32],
        },
        change,
        sections: sections.to_vec(),
    }
}

/// Stages and commits apply `n` of bundle `n` by `by`, declaring both workers.
async fn commit(
    store: &FakeStore,
    n: u8,
    by: &ActorRef,
    agents: Vec<DesiredAgent>,
    now: TimestampMs,
) -> (ApplyId, Vec<AgentRef>) {
    let apply_id = ApplyId::from_ulid(Ulid::from_parts(6, u128::from(n)));
    let expected = BundleRepo::active(store, &OrgId::default())
        .await
        .unwrap()
        .map(|a| a.bundle_hash);
    let stage = StageApply {
        apply_id,
        org_id: OrgId::default(),
        bundle: StoredBundle {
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
            created_at: now,
            created_by: by.clone(),
        },
        expected_active: expected,
        applied_by: by.clone(),
        request_id: None,
        diff_json: "{}".to_owned(),
        diff_version: 1,
        now,
        step_up_use: None,
    };
    store.stage_apply(stage).await.unwrap();
    let commit = CommitApply {
        apply_id,
        org_id: OrgId::default(),
        projects: PROJECTS
            .iter()
            .map(|p| DesiredProject {
                name: ProjectName::new(*p).unwrap(),
                desired: Desired::Present,
            })
            .collect(),
        agents,
        tool_servers: Vec::new(),
        labels: Vec::new(),
        record: draft(now),
        now,
    };
    let (_, ids) = store.commit_apply(commit).await.unwrap();
    let mut refs: Vec<AgentRef> = ids.into_values().collect();
    refs.sort_by(|a, b| a.project_name.as_str().cmp(b.project_name.as_str()));
    (apply_id, refs)
}

/// Apply 1 by `system`: both workers, each running generation 1. Returns the apply and the
/// agents, `alpha` first.
pub(crate) async fn agents(store: &FakeStore, now: TimestampMs) -> (ApplyId, Vec<AgentRef>) {
    let all = [Network, Rules, Static];
    let added = PROJECTS
        .iter()
        .map(|p| worker(p, Some(AgentChange::Added), &all))
        .collect();
    let (apply, refs) = commit(store, 1, &ActorRef::system(), added, now).await;
    for (i, agent) in refs.iter().enumerate() {
        live(store, agent, u64::try_from(i).unwrap() + 1, now).await;
    }
    (apply, refs)
}

/// Apply `n` by `by` that changes `alpha/worker`'s rules (its `policy_apply_id` moves to it).
pub(crate) async fn change_alpha_rules(store: &FakeStore, n: u8, by: &ActorRef, now: TimestampMs) {
    let agents = vec![
        worker("alpha", Some(AgentChange::Changed), &[Rules]),
        worker("beta", None, &[]),
    ];
    commit(store, n, by, agents, now).await;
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
        workspace: WorkspaceRef::new(agent.project_name.as_str()).unwrap(),
        bundle_hash: rec.bundle_hash,
        hashes: rec.hashes,
        op,
        adopted: false,
        agent_status: AgentStatus::Running,
        now,
    };
    store.link(link).await.unwrap();
}
