//! Valid rows for the M05c tests, mirroring the M01e conformance fixtures (which are private to
//! the crate): a running agent with a live sandbox, users, approvals, challenges and units.

use fort_core::approval::{
    Approval, ApprovalOrigin, ApprovalState, BindingDigest, ChallengeState, Decision, Grant,
    GrantScope, GrantState, StepUpChallenge, StepUpMethod, StepUpVia, StopRecord, StopScope,
    StopVia,
};
use fort_core::identity::{IssuerName, IssuerUrl};
use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::policy_ir::ServerName;
use fort_core::policy_ir::{
    AgentKey, AgentName, CompilerVersion, ImageRef, IrHash, ProjectName, StepUpRequirement,
};
use fort_core::runtime::{ApplyId, IntentHashes, SandboxName, WorkspaceRef};
use fort_core::toolhost::SpecHash;
use fort_core::{
    ActorRef, AgentRef, ApprovalId, BundleHash, ChallengeId, DecisionId, EngineId, Generation,
    GrantId, OrgId, PrincipalId, SandboxId, StopId,
};
use fort_store::repos::{AgentRepo, BundleRepo, IdentityRepo, ProbeRepo, SandboxMapRepo};
use fort_store::types::{
    AgentStatus, BeginGeneration, CommitApply, DecisionUnit, Desired, DesiredAgent, DesiredProject,
    DesiredToolServer, LinkSandbox, NewUser, ProbeRows, StageApply, StopUnit, StoredBundle,
    TimestampMs,
};
use ulid::Ulid;

use super::Harness;

/// Every fixture is created at `T0`.
pub const T0: i64 = 1_700_000_000_000;
/// Approvals expire a minute after `T0`.
pub const EXPIRY: i64 = T0 + 60_000;

pub const fn at(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

/// A distinct, valid ULID per `n`.
pub fn ulid(n: u128) -> Ulid {
    Ulid::from_parts(1_700_000_000_000, n)
}

/// A checked system-stream draft at `ts`.
pub fn draft_at(ts: i64) -> LedgerDraft {
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    LedgerDraft::new(
        StreamId::new("system").unwrap(),
        at(ts),
        Actor::System {},
        None,
        body,
    )
    .unwrap()
}

pub fn draft() -> LedgerDraft {
    draft_at(T0)
}

fn bundle(n: u8) -> StoredBundle {
    StoredBundle {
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
        created_at: at(T0),
        created_by: ActorRef::system(),
    }
}

fn desired_agent(project: &str, name: &str) -> DesiredAgent {
    let digest = "ab".repeat(32);
    let image: ImageRef = format!("registry.example/fort/agent@sha256:{digest}")
        .parse()
        .unwrap();
    DesiredAgent {
        key: AgentKey {
            project: ProjectName::new(project).unwrap(),
            agent: AgentName::new(name).unwrap(),
        },
        image,
        spec_json: "{}".to_owned(),
        spec_version: 1,
        hashes: IntentHashes {
            static_hash: [1; 32],
            network_hash: [1; 32],
            intent_hash: [1; 32],
        },
        change: None,
        sections: vec![],
    }
}

/// A running agent with a live sandbox and a user who may decide its approvals.
pub struct World {
    pub agent: AgentRef,
    pub generation: Generation,
    pub sandbox: SandboxId,
    pub bundle: BundleHash,
    pub principal: PrincipalId,
    pub policy_apply: Option<ApplyId>,
}

/// Agent `name` in project `proj` (`probe = false`) or `fort-probe/probe`, with its sandbox.
pub async fn agent_in(
    h: &Harness,
    probe: bool,
    name: &str,
    n: u128,
) -> (AgentRef, Option<ApplyId>) {
    let ids = if probe {
        let b = bundle(200);
        h.put_bundle(&b).await.unwrap();
        let rows = ProbeRows {
            probe_id: ApplyId::from_ulid(ulid(n)),
            bundle_hash: b.hash,
            tool_server: DesiredToolServer {
                project: ProjectName::new("fort-probe").unwrap(),
                name: ServerName::new("ops").unwrap(),
                image: desired_agent("fort-probe", "probe").image,
                spec_json: "{}".to_owned(),
                spec_version: 1,
                spec_hash: SpecHash::from_bytes([7; 32]),
                desired: Desired::Present,
            },
            agents: vec![desired_agent("fort-probe", name)],
        };
        h.create_rows(&rows, at(T0)).await.unwrap().agents
    } else {
        let apply_id = ApplyId::from_ulid(ulid(n));
        let stage = StageApply {
            apply_id,
            org_id: OrgId::default(),
            bundle: bundle(1),
            expected_active: None,
            applied_by: ActorRef::system(),
            request_id: None,
            diff_json: "{}".to_owned(),
            diff_version: 1,
            now: at(T0),
            step_up_use: None,
        };
        h.stage_apply(stage).await.unwrap();
        let commit = CommitApply {
            apply_id,
            org_id: OrgId::default(),
            projects: vec![DesiredProject {
                name: ProjectName::new("proj").unwrap(),
                desired: Desired::Present,
            }],
            agents: vec![desired_agent("proj", name)],
            tool_servers: vec![],
            labels: vec![],
            record: draft(),
            now: at(T0),
        };
        h.commit_apply(commit).await.unwrap().1
    };
    let agent = ids.into_values().next().unwrap();
    let rec = AgentRepo::get(h, agent.id).await.unwrap().unwrap();
    (agent, rec.policy_apply_id)
}

/// Starts the agent's first generation and links a live sandbox `n` for it.
pub async fn sandbox(h: &Harness, agent: &AgentRef, n: u64) -> (Generation, SandboxId) {
    let target = SandboxName::new(format!("a{n:018}")).unwrap();
    let op = format!("00000000-0000-4000-8000-{n:012x}").parse().unwrap();
    let begin = BeginGeneration {
        id: agent.id,
        expected_status: AgentStatus::Pending,
        expected_generation: None,
        op,
        target: target.clone(),
        payload_digest: [0; 32],
        now: at(T0),
    };
    let (rec, _) = h.begin_generation(begin).await.unwrap();
    let generation = rec.generation.unwrap();
    let sandbox_id = SandboxId::new(format!("sbx-{n}")).unwrap();
    let link = LinkSandbox {
        sandbox_id: sandbox_id.clone(),
        agent_id: agent.id,
        generation,
        name: target,
        workspace: WorkspaceRef::new(agent.project_name.as_str()).unwrap(),
        bundle_hash: rec.bundle_hash,
        hashes: rec.hashes,
        op,
        adopted: false,
        agent_status: AgentStatus::Running,
        now: at(T0),
    };
    h.link(link).await.unwrap();
    (generation, sandbox_id)
}

/// User `n` with subject `sub`.
pub async fn user(h: &Harness, n: u128, sub: &str) -> PrincipalId {
    let id = PrincipalId::from_ulid(ulid(n));
    let user = NewUser {
        id,
        org_id: OrgId::default(),
        iss: IssuerUrl::new("https://idp.example.com").unwrap(),
        sub: sub.to_owned(),
        display: String::new(),
        placeholder: false,
        created_by: ActorRef::system(),
        now: at(T0),
    };
    h.create_user(&user, draft()).await.unwrap();
    id
}

/// A world in project `proj`, or `fort-probe` when `probe`.
pub async fn world(h: &Harness, probe: bool) -> World {
    let (agent, policy_apply) =
        agent_in(h, probe, if probe { "probe" } else { "worker" }, 100).await;
    let (generation, sandbox) = sandbox(h, &agent, 1).await;
    let rec = AgentRepo::get(h, agent.id).await.unwrap().unwrap();
    World {
        agent,
        generation,
        sandbox,
        bundle: rec.bundle_hash,
        principal: user(h, 900, "alice").await,
        policy_apply,
    }
}

/// A pending approval `n` for the world's agent on the call `grant`.
pub fn approval(w: &World, n: u128, grant: u8) -> Approval {
    Approval {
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
        canonical_call: CanonicalCall::from_jcs(br#"{"arguments":{}}"#.to_vec()).unwrap(),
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
    }
}

/// A waiting OIDC challenge `n` of `principal` on `a`, bound to digest `[digest; 32]`.
pub fn challenge(a: &Approval, principal: PrincipalId, n: u128, digest: u8) -> StepUpChallenge {
    StepUpChallenge {
        local_credential_epoch: None,
        id: ChallengeId::from_ulid(ulid(n)),
        approval_id: a.id,
        principal_id: principal,
        decision: Decision::Approve,
        scope: GrantScope::Once,
        grant_hash: a.grant_hash,
        nonce: "n".repeat(43),
        method: StepUpMethod::OidcDevice {
            issuer: IssuerName::new("corp").unwrap(),
        },
        binding_digest: BindingDigest::from_bytes([digest; 32]),
        state: ChallengeState::Waiting,
        failure: None,
        created_at: at(T0),
        expires_at: at(T0 + 30_000),
        consumed_at: None,
    }
}

/// The grant an approval of `a` creates.
pub fn grant(a: &Approval, n: u128, scope: GrantScope) -> Grant {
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

/// `principal` approves `a` once, through challenge `(id, digest)` (OIDC) or Slack.
pub fn human_unit(
    a: &Approval,
    w: &World,
    principal: PrincipalId,
    challenge: Option<(ChallengeId, u8)>,
    n: u128,
) -> DecisionUnit {
    let (via, step_up_ref) = match challenge {
        Some((id, _)) => (StepUpVia::Oidc, format!("oidc:{id}:{n:016x}")),
        None => (StepUpVia::Slack, format!("slack:env-{n}")),
    };
    DecisionUnit {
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
        binding_digest: challenge.map(|c| BindingDigest::from_bytes([c.1; 32])),
        grant: Some(grant(a, n, GrantScope::Once)),
        expected_policy_apply: w.policy_apply,
        void: vec![],
        outbox: vec![draft(), draft()],
        now: at(T0 + 10),
    }
}

/// `principal` denies `a` through Slack.
pub fn deny_unit(a: &Approval, w: &World, principal: PrincipalId, n: u128) -> DecisionUnit {
    let mut u = human_unit(a, w, principal, None, n);
    (u.decision, u.grant) = (Decision::Deny, None);
    u
}

/// The probe's own decision on `a` (R71).
pub fn probe_unit(a: &Approval, n: u128) -> DecisionUnit {
    DecisionUnit {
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
        outbox: vec![draft()],
        now: at(T0 + 10),
    }
}

/// Engages stop `n` of `scope` at `T0 + 1`.
pub fn stop_unit(n: u128, scope: StopScope) -> StopUnit {
    StopUnit {
        stop: StopRecord {
            id: StopId::from_ulid(ulid(n)),
            scope,
            stopped_by: ActorRef::system(),
            via: StopVia::Cli,
            reason: None,
            stopped_at: at(T0 + 1),
            released_by: None,
            released_at: None,
        },
        org_id: OrgId::default(),
        outbox: vec![draft()],
    }
}
