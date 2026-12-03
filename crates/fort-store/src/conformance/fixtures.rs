//! Valid rows for the suites, created only through the public traits.

use fort_core::approval::{
    Approval, ApprovalOrigin, ApprovalState, BindingDigest, ChallengeState, Decision, Grant,
    GrantScope, GrantState, StepUpChallenge, StepUpMethod, StepUpVia,
};
use fort_core::gate::AgentIds;
use fort_core::identity::{IssuerName, IssuerUrl};
use fort_core::ledger::payload::{AgentChange, AgentSection, EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::policy_ir::{
    AgentKey, AgentName, CompilerVersion, ImageRef, IrHash, ProjectName, ServerName,
    StepUpRequirement,
};
use fort_core::runtime::{ApplyId, IntentHashes, OpId, SandboxName, WorkspaceRef};
use fort_core::toolhost::SpecHash;
use fort_core::{
    ActorRef, AgentRef, ApprovalId, BundleHash, ChallengeId, DecisionId, EngineId, Generation,
    GrantId, OrgId, PrincipalId, SandboxId,
};
use sha2::{Digest, Sha256};
use ulid::Ulid;

use super::{Ctx, Failure};
use crate::error::StoreError;
use crate::repos::{AgentRepo, BundleRepo, IdentityRepo, ProbeRepo, SandboxMapRepo};
use crate::types::{
    AgentStatus, ApplyRecord, BeginGeneration, BundleLabel, CommitApply, DecisionUnit, Desired,
    DesiredAgent, DesiredProject, DesiredToolServer, LinkSandbox, NewUser, ProbeIds, ProbeRows,
    StageApply, StoredBundle, TimestampMs,
};

/// The suites' clock: every fixture is created at `T0`.
pub(super) const T0: i64 = 1_700_000_000_000;
/// Approvals expire a minute after `T0`.
pub(super) const EXPIRY: i64 = T0 + 60_000;

pub(super) const fn at(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

/// A distinct, valid ULID per `n`.
pub(super) fn ulid(n: u128) -> Ulid {
    Ulid::from_parts(1_700_000_000_000, n)
}

/// A checked system-stream draft (`global_policy_cleared`) for any ✉ argument.
pub(super) fn draft(case: &'static str) -> Result<LedgerDraft, Failure> {
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let stream = StreamId::new("system").ctx(case)?;
    LedgerDraft::new(stream, at(T0), Actor::System {}, None, body).ctx(case)
}

/// A version-4 UUID per `n`.
pub(super) fn op(n: u64, case: &'static str) -> Result<OpId, Failure> {
    format!("00000000-0000-4000-8000-{n:012x}")
        .parse()
        .ctx(case)
}

pub(super) fn bundle(n: u8, case: &'static str) -> Result<StoredBundle, Failure> {
    Ok(StoredBundle {
        hash: BundleHash::from_bytes([n; 32]),
        ir_hash: IrHash::from_bytes([n; 32]),
        schema_version: 1,
        ir_version: 1,
        compiler_version: CompilerVersion::new("0.1.0").ctx(case)?,
        engine_id: EngineId::new("cedar@4.14.0").ctx(case)?,
        source_tar: vec![n],
        ir_json: "{}".to_owned(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: at(T0),
        created_by: ActorRef::system(),
    })
}

/// Hashes with `static = network = [n; 32]` and `intent = sha256(static ‖ network)`.
pub(super) fn hashes(n: u8) -> IntentHashes {
    let intent_hash: [u8; 32] = Sha256::new()
        .chain_update([n; 32])
        .chain_update([n; 32])
        .finalize()
        .into();
    IntentHashes {
        static_hash: [n; 32],
        network_hash: [n; 32],
        intent_hash,
    }
}

pub(super) fn image(case: &'static str) -> Result<ImageRef, Failure> {
    let digest = "ab".repeat(32);
    format!("registry.example/fort/agent@sha256:{digest}")
        .parse()
        .ctx(case)
}

/// Every section, sorted: what an added agent reports.
pub(super) const ALL_SECTIONS: &[AgentSection] = &[
    AgentSection::Network,
    AgentSection::Rules,
    AgentSection::Static,
];

/// Agent `key` with hashes `h`, changed by the apply as `change` in `sections`.
pub(super) fn agent(
    key: (&str, &str),
    h: IntentHashes,
    change: Option<AgentChange>,
    sections: &[AgentSection],
    case: &'static str,
) -> Result<DesiredAgent, Failure> {
    Ok(DesiredAgent {
        key: AgentKey {
            project: ProjectName::new(key.0).ctx(case)?,
            agent: AgentName::new(key.1).ctx(case)?,
        },
        image: image(case)?,
        spec_json: "{}".to_owned(),
        spec_version: 1,
        hashes: h,
        change,
        sections: sections.to_vec(),
    })
}

/// Agent `key`, added by the apply.
pub(super) fn added(
    key: (&str, &str),
    h: IntentHashes,
    case: &'static str,
) -> Result<DesiredAgent, Failure> {
    agent(key, h, Some(AgentChange::Added), ALL_SECTIONS, case)
}

pub(super) fn tool_server(project: &str, case: &'static str) -> Result<DesiredToolServer, Failure> {
    Ok(DesiredToolServer {
        project: ProjectName::new(project).ctx(case)?,
        name: ServerName::new("ops").ctx(case)?,
        image: image(case)?,
        spec_json: "{}".to_owned(),
        spec_version: 1,
        spec_hash: SpecHash::from_bytes([7; 32]),
        desired: Desired::Present,
    })
}

/// Stages and commits apply `n` of `bundle`, declaring `agents` and their projects.
pub(super) async fn apply(
    s: &impl BundleRepo,
    n: u128,
    bundle: StoredBundle,
    expected_active: Option<BundleHash>,
    agents: Vec<DesiredAgent>,
    case: &'static str,
) -> Result<AgentIds, Failure> {
    let committed = try_apply(s, n, bundle, expected_active, agents.into(), case).await?;
    Ok(committed.ctx(case)?.1)
}

/// What a bundle declares; the projects are `projects` plus, present, those its rows name.
#[derive(Default)]
pub(super) struct Declared {
    pub projects: Vec<DesiredProject>,
    pub agents: Vec<DesiredAgent>,
    pub tool_servers: Vec<DesiredToolServer>,
    pub labels: Vec<BundleLabel>,
}

impl From<Vec<DesiredAgent>> for Declared {
    fn from(agents: Vec<DesiredAgent>) -> Self {
        Self {
            agents,
            ..Self::default()
        }
    }
}

/// Stages apply `n` and returns what `commit_apply` returned.
pub(super) async fn try_apply(
    s: &impl BundleRepo,
    n: u128,
    bundle: StoredBundle,
    expected_active: Option<BundleHash>,
    declared: Declared,
    case: &'static str,
) -> Result<Result<(ApplyRecord, AgentIds), StoreError>, Failure> {
    let apply_id = ApplyId::from_ulid(ulid(n));
    let stage = StageApply {
        apply_id,
        org_id: OrgId::default(),
        bundle,
        expected_active,
        applied_by: ActorRef::system(),
        request_id: None,
        diff_json: "{}".to_owned(),
        diff_version: 1,
        now: at(T0),
        step_up_use: None,
    };
    s.stage_apply(stage).await.ctx(case)?;
    let names = declared.agents.iter().map(|a| &a.key.project);
    let mut projects = declared.projects;
    for name in names.chain(declared.tool_servers.iter().map(|t| &t.project)) {
        if !projects.iter().any(|p| &p.name == name) {
            projects.push(DesiredProject {
                name: name.clone(),
                desired: Desired::Present,
            });
        }
    }
    let commit = CommitApply {
        apply_id,
        org_id: OrgId::default(),
        projects,
        agents: declared.agents,
        tool_servers: declared.tool_servers,
        labels: declared.labels,
        record: draft(case)?,
        now: at(T0),
    };
    Ok(s.commit_apply(commit).await)
}

/// The probe run `n`'s rows in project `fort-probe`: one agent `fort-probe/probe` and its
/// tool server.
pub(super) async fn probe_rows(
    s: &impl ProbeRepo,
    n: u128,
    case: &'static str,
) -> Result<ProbeIds, Failure> {
    let b = bundle(200, case)?;
    s.put_bundle(&b).await.ctx(case)?;
    let rows = ProbeRows {
        probe_id: ApplyId::from_ulid(ulid(n)),
        bundle_hash: b.hash,
        tool_server: tool_server("fort-probe", case)?,
        agents: vec![added(("fort-probe", "probe"), hashes(200), case)?],
    };
    s.create_rows(&rows, at(T0)).await.ctx(case)
}

/// Starts the agent's next generation and links a live sandbox for it.
pub(super) async fn live_sandbox<S: AgentRepo + SandboxMapRepo>(
    s: &S,
    agent: &AgentRef,
    n: u64,
    case: &'static str,
) -> Result<(Generation, SandboxId), Failure> {
    let rec = AgentRepo::get(s, agent.id).await.ctx(case)?.ctx(case)?;
    let target = SandboxName::new(format!("a{n:018}")).ctx(case)?;
    let begin = BeginGeneration {
        id: agent.id,
        expected_status: rec.status,
        expected_generation: rec.generation,
        op: op(n, case)?,
        target: target.clone(),
        payload_digest: [0; 32],
        now: at(T0),
    };
    let (rec, _) = s.begin_generation(begin).await.ctx(case)?;
    let generation = rec.generation.ctx(case)?;
    let sandbox_id = SandboxId::new(format!("sbx-{n}")).ctx(case)?;
    let link = LinkSandbox {
        sandbox_id: sandbox_id.clone(),
        agent_id: agent.id,
        generation,
        name: target,
        workspace: WorkspaceRef::new(agent.project_name.as_str()).ctx(case)?,
        bundle_hash: rec.bundle_hash,
        hashes: rec.hashes,
        op: op(n, case)?,
        adopted: false,
        agent_status: AgentStatus::Running,
        now: at(T0),
    };
    s.link(link).await.ctx(case)?;
    Ok((generation, sandbox_id))
}

/// A running agent with a live sandbox, and a user who may decide its approvals.
pub(super) struct World {
    pub agent: AgentRef,
    pub generation: Generation,
    pub sandbox: SandboxId,
    pub bundle: BundleHash,
    pub principal: PrincipalId,
    /// The agent's `policy_apply_id`.
    pub policy_apply: Option<ApplyId>,
}

/// A world in project `proj` (`probe = false`) or `fort-probe` (`probe = true`).
pub(super) async fn world<S>(s: &S, probe: bool, case: &'static str) -> Result<World, Failure>
where
    S: BundleRepo + ProbeRepo + AgentRepo + SandboxMapRepo + IdentityRepo,
{
    let agent = if probe {
        let ids = probe_rows(s, 300, case).await?;
        ids.agents.into_values().next().ctx(case)?
    } else {
        let a = added(("proj", "worker"), hashes(1), case)?;
        let ids = apply(s, 100, bundle(1, case)?, None, vec![a], case).await?;
        ids.into_values().next().ctx(case)?
    };
    let (generation, sandbox) = live_sandbox(s, &agent, 1, case).await?;
    let rec = AgentRepo::get(s, agent.id).await.ctx(case)?.ctx(case)?;
    let principal = PrincipalId::from_ulid(ulid(900));
    let user = NewUser {
        id: principal,
        org_id: OrgId::default(),
        iss: IssuerUrl::new("https://idp.example.com").ctx(case)?,
        sub: "alice".to_owned(),
        display: "Alice".to_owned(),
        placeholder: false,
        created_by: ActorRef::system(),
        now: at(T0),
    };
    s.create_user(&user, draft(case)?).await.ctx(case)?;
    Ok(World {
        agent,
        generation,
        sandbox,
        bundle: rec.bundle_hash,
        principal,
        policy_apply: rec.policy_apply_id,
    })
}

/// A pending approval `n` for the world's agent on the call `grant`.
pub(super) fn approval(
    w: &World,
    n: u128,
    grant: u8,
    case: &'static str,
) -> Result<Approval, Failure> {
    Ok(Approval {
        id: ApprovalId::from_ulid(ulid(n)),
        org_id: OrgId::default(),
        project_id: w.agent.project_id,
        agent_id: w.agent.id,
        generation: w.generation,
        bundle_hash: w.bundle,
        opening_apply: w.policy_apply,
        grant_hash: GrantHash::from_bytes([grant; 32]),
        server: ServerRef {
            scheme: "http".to_owned(),
            host: "host.openshell.internal".to_owned(),
            port: 7450,
            path: "/tools/ops/mcp".to_owned(),
        },
        tool: "restart_deployment".to_owned(),
        canonical_call: CanonicalCall::from_jcs(br#"{"arguments":{}}"#.to_vec()).ctx(case)?,
        rule_ids: vec![],
        required_approvals: 1,
        widen_allowed: true,
        step_up: StepUpRequirement::Any,
        state: ApprovalState::Pending,
        refusal_reason: None,
        requested_at: at(T0),
        expires_at: at(EXPIRY),
        decided_at: None,
        origin: ApprovalOrigin {
            sandbox_id: w.sandbox.clone(),
            decision_id: DecisionId::from_ulid(ulid(n)),
            request_id: format!("r-{n}"),
        },
        slack: None,
        caller_chain: vec![],
    })
}

/// A waiting OIDC challenge `n` of `principal` on `a`, bound to `digest`.
pub(super) fn challenge(
    a: &Approval,
    principal: PrincipalId,
    n: u128,
    digest: u8,
    expires_at: i64,
    case: &'static str,
) -> Result<StepUpChallenge, Failure> {
    Ok(StepUpChallenge {
        local_credential_epoch: None,
        id: ChallengeId::from_ulid(ulid(n)),
        approval_id: a.id,
        principal_id: principal,
        decision: Decision::Approve,
        scope: GrantScope::Once,
        grant_hash: a.grant_hash,
        nonce: "n".repeat(43),
        method: StepUpMethod::OidcDevice {
            issuer: IssuerName::new("corp").ctx(case)?,
        },
        binding_digest: BindingDigest::from_bytes([digest; 32]),
        state: ChallengeState::Waiting,
        failure: None,
        created_at: at(T0),
        expires_at: at(expires_at),
        consumed_at: None,
    })
}

/// The grant an approval of `a` creates.
pub(super) fn grant(a: &Approval, n: u128, scope: GrantScope) -> Grant {
    Grant {
        id: GrantId::from_ulid(ulid(n)),
        approval_id: a.id,
        agent_id: a.agent_id,
        generation: a.generation,
        grant_hash: a.grant_hash,
        scope,
        max_uses: 1,
        remaining_uses: 1,
        state: GrantState::Active,
        created_at: at(T0 + 10),
        expires_at: at(EXPIRY),
        last_used_at: None,
        revoked_reason: None,
    }
}

/// `principal` approves `a` (of world `w`) once: through `challenge` (OIDC, its id and digest)
/// or Slack.
pub(super) fn human_unit(
    a: &Approval,
    w: &World,
    principal: PrincipalId,
    challenge: Option<(ChallengeId, Option<u8>)>,
    n: u128,
    case: &'static str,
) -> Result<DecisionUnit, Failure> {
    let (via, step_up_ref) = match challenge {
        Some((id, _)) => (StepUpVia::Oidc, format!("oidc:{id}:{n:016x}")),
        None => (StepUpVia::Slack, format!("slack:env-{n}")),
    };
    Ok(DecisionUnit {
        local_credential_epoch: None,
        approval_id: a.id,
        decided_by: ActorRef::principal(principal),
        principal_id: Some(principal),
        via,
        step_up_ref,
        decision: Decision::Approve,
        scope: GrantScope::Once,
        comment: None,
        challenge_id: challenge.map(|c| c.0),
        binding_digest: challenge
            .and_then(|c| c.1)
            .map(|d| BindingDigest::from_bytes([d; 32])),
        grant: Some(grant(a, n, GrantScope::Once)),
        expected_policy_apply: w.policy_apply,
        void: vec![],
        outbox: vec![draft(case)?],
        now: at(T0 + 10),
    })
}

/// The probe's own decision on `a` (R71).
pub(super) fn probe_unit(
    a: &Approval,
    n: u128,
    case: &'static str,
) -> Result<DecisionUnit, Failure> {
    Ok(DecisionUnit {
        local_credential_epoch: None,
        approval_id: a.id,
        decided_by: ActorRef::system(),
        principal_id: None,
        via: StepUpVia::Probe,
        step_up_ref: format!("probe:run-{n}:{}", a.id),
        decision: Decision::Approve,
        scope: GrantScope::Run,
        comment: None,
        challenge_id: None,
        binding_digest: None,
        grant: Some(grant(a, n, GrantScope::Run)),
        expected_policy_apply: None,
        void: vec![],
        outbox: vec![draft(case)?],
        now: at(T0 + 10),
    })
}
