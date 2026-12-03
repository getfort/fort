//! The bench's store rows, written through the `fort_store` repo traits as the pipeline tests'
//! `book.rs` does: the bundle applied with `n` agents, each at generation 1 in its own sandbox,
//! a user who decides, and that user's approvals.

use std::time::Duration;

use fort_core::approval::{Decision, Grant, GrantScope, GrantState, StepUpVia};
use fort_core::identity::IssuerUrl;
use fort_core::ledger::payload::{AgentChange, AgentSection, EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::policy_ir::{AgentKey, AgentName, CompilerVersion, ImageRef, IrHash, ProjectName};
use fort_core::runtime::{ApplyId, IntentHashes, OpId, SandboxName, WorkspaceRef};
use fort_core::{
    ActorRef, AgentRef, ApprovalId, BundleHash, Clock, EngineId, GrantId, OrgId, PrincipalId,
    SandboxId, SystemClock, TimestampMs,
};
use fort_store::repos::{AgentRepo, ApprovalRepo, BundleRepo, IdentityRepo, SandboxMapRepo};
use fort_store::types::{
    AgentStatus, BeginGeneration, CommitApply, DecideRow, DecisionUnit, Desired, DesiredAgent,
    DesiredProject, LinkSandbox, NewUser, StageApply, StoredBundle,
};
use fort_testkit::repos::FakeStore;
use ulid::Ulid;

use super::Ctx;
use super::ir::agent_name;

/// The user who decides every approval.
fn decider() -> PrincipalId {
    PrincipalId::from_ulid(Ulid::from_parts(5, 1))
}

fn draft(now: TimestampMs) -> Result<LedgerDraft, String> {
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let stream = StreamId::new("system").ctx("stream")?;
    LedgerDraft::new(stream, now, Actor::System {}, None, body).ctx("draft")
}

fn desired(name: &str) -> Result<DesiredAgent, String> {
    let digest = "ab".repeat(32);
    let image: ImageRef = format!("registry.example/fort/agent@sha256:{digest}")
        .parse()
        .ctx("image")?;
    let key = AgentKey {
        project: ProjectName::new("sre").ctx("project")?,
        agent: AgentName::new(name).ctx("agent name")?,
    };
    Ok(DesiredAgent {
        key,
        image,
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
    })
}

/// Stages and commits the bundle `hash` with `n` agents; returns its apply and the agents, in
/// name order.
async fn apply(
    store: &FakeStore,
    hash: BundleHash,
    n: usize,
    now: TimestampMs,
) -> Result<(ApplyId, Vec<AgentRef>), String> {
    let id = ApplyId::from_ulid(Ulid::from_parts(6, 1));
    let bundle = StoredBundle {
        hash,
        ir_hash: IrHash::from_bytes(*hash.as_bytes()),
        schema_version: 1,
        ir_version: 1,
        compiler_version: CompilerVersion::new("0.1.0").ctx("compiler")?,
        engine_id: EngineId::new("cedar@4.14.0").ctx("engine")?,
        source_tar: vec![1],
        ir_json: "{}".to_owned(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: now,
        created_by: ActorRef::system(),
    };
    let stage = StageApply {
        apply_id: id,
        org_id: OrgId::default(),
        bundle,
        expected_active: None,
        applied_by: ActorRef::system(),
        request_id: None,
        diff_json: "{}".to_owned(),
        diff_version: 1,
        now,
        step_up_use: None,
    };
    BundleRepo::stage_apply(store, stage)
        .await
        .ctx("stage_apply")?;
    let agents = (1..=n)
        .map(|i| desired(&agent_name(i)))
        .collect::<Result<_, _>>()?;
    let commit = CommitApply {
        apply_id: id,
        org_id: OrgId::default(),
        projects: vec![DesiredProject {
            name: ProjectName::new("sre").ctx("project")?,
            desired: Desired::Present,
        }],
        agents,
        tool_servers: Vec::new(),
        labels: Vec::new(),
        record: draft(now)?,
        now,
    };
    let (_, ids) = BundleRepo::commit_apply(store, commit)
        .await
        .ctx("commit_apply")?;
    Ok((id, ids.into_values().collect()))
}

/// Starts `agent`'s first generation in `sandbox` (the `i`th).
async fn live(
    store: &FakeStore,
    agent: &AgentRef,
    sandbox: SandboxId,
    i: usize,
    now: TimestampMs,
) -> Result<(), String> {
    let rec = AgentRepo::get(store, agent.id)
        .await
        .ctx("agent")?
        .ok_or("no agent")?;
    let op: OpId = format!("00000000-0000-4000-8000-{i:012x}")
        .parse()
        .ctx("op")?;
    let target = SandboxName::new(format!("a{i:018}")).ctx("sandbox name")?;
    let begin = BeginGeneration {
        id: agent.id,
        expected_status: rec.status,
        expected_generation: rec.generation,
        op,
        target: target.clone(),
        payload_digest: [0; 32],
        now,
    };
    let (rec, _) = AgentRepo::begin_generation(store, begin)
        .await
        .ctx("begin_generation")?;
    let link = LinkSandbox {
        sandbox_id: sandbox,
        agent_id: agent.id,
        generation: rec.generation.ok_or("no generation")?,
        name: target,
        workspace: WorkspaceRef::new(agent.project_name.as_str()).ctx("workspace")?,
        bundle_hash: rec.bundle_hash,
        hashes: rec.hashes,
        op,
        adopted: false,
        agent_status: AgentStatus::Running,
        now,
    };
    SandboxMapRepo::link(store, link).await.ctx("link")?;
    Ok(())
}

/// The bundle applied with `n` agents, agent `i` live in `sandboxes[i]`, and the deciding user.
pub async fn seed(
    store: &FakeStore,
    hash: BundleHash,
    sandboxes: &[SandboxId],
    now: TimestampMs,
) -> Result<(ApplyId, Vec<AgentRef>), String> {
    let (apply_id, agents) = apply(store, hash, sandboxes.len(), now).await?;
    for (i, (agent, sandbox)) in agents.iter().zip(sandboxes).enumerate() {
        live(store, agent, sandbox.clone(), i + 1, now).await?;
    }
    let user = NewUser {
        id: decider(),
        org_id: OrgId::default(),
        iss: IssuerUrl::new("https://idp.example.com").ctx("issuer")?,
        sub: "approver".to_owned(),
        display: "Approver".to_owned(),
        placeholder: false,
        created_by: ActorRef::system(),
        now,
    };
    IdentityRepo::create_user(store, &user, draft(now)?)
        .await
        .ctx("create_user")?;
    Ok((apply_id, agents))
}

/// Approves `id` as the book's decide would, with a `run` grant good for the whole bench.
pub async fn approve(store: &FakeStore, id: ApprovalId) -> Result<(), String> {
    let (a, _) = ApprovalRepo::get(store, id)
        .await
        .ctx("approval")?
        .ok_or("no approval")?;
    let rec = AgentRepo::get(store, a.agent_id)
        .await
        .ctx("agent")?
        .ok_or("no agent")?;
    let now = SystemClock.now();
    let uses = 10_000_000;
    let grant = Grant {
        id: GrantId::from_ulid(id.ulid()),
        approval_id: id,
        agent_id: a.agent_id,
        generation: a.generation,
        grant_hash: a.grant_hash,
        scope: GrantScope::Run,
        max_uses: uses,
        remaining_uses: uses,
        state: GrantState::Active,
        created_at: now,
        expires_at: now.saturating_add(Duration::from_hours(24)),
        last_used_at: None,
        revoked_reason: None,
    };
    let unit = DecisionUnit {
        local_credential_epoch: None,
        approval_id: id,
        decided_by: ActorRef::principal(decider()),
        principal_id: Some(decider()),
        via: StepUpVia::Slack,
        step_up_ref: format!("slack:{id}"),
        decision: Decision::Approve,
        scope: GrantScope::Run,
        comment: None,
        challenge_id: None,
        binding_digest: None,
        grant: Some(grant),
        expected_policy_apply: rec.policy_apply_id,
        void: vec![],
        outbox: Vec::new(),
        now,
    };
    match ApprovalRepo::decide_and_grant(store, &unit)
        .await
        .ctx("decide")?
    {
        DecideRow::Approved { .. } => Ok(()),
        row => Err(format!("decide: {row:?}")),
    }
}
