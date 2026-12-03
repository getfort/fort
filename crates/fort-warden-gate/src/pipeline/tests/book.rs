//! The approval book's store for the pipeline tests, a `FakeStore`: example-a's rows (project
//! `sre`, agent `sre-agent`, its bundle, apply and sandbox 1), the probe run's (sandbox 5) and a
//! user who decides. Deciding an approval writes what the book's decide writes
//! (`ApprovalRepo::decide_and_grant`), then rebuilds the book from the store.

use std::time::Duration;

use fort_core::approval::{
    Approval, Decision, Grant, GrantScope, GrantState, StepUpMethod, StepUpVia,
};
use fort_core::identity::IssuerUrl;
use fort_core::ledger::payload::{AgentChange, AgentSection, EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::policy_ir::{
    AgentKey, AgentName, CompilerVersion, ImageRef, IrHash, ProjectName, ServerName,
};
use fort_core::runtime::{ApplyId, IntentHashes, OpId, SandboxName, WorkspaceRef};
use fort_core::stepup::{StepUpBinding, StepUpEvidence, StepUpProof};
use fort_core::toolhost::SpecHash;
use fort_core::{
    ActorRef, AgentRef, ApprovalId, BundleHash, Clock, EngineId, GrantId, OrgId, PrincipalId,
    TimestampMs,
};
use fort_store::repos::{
    AgentRepo, ApprovalRepo, BundleRepo, GrantRepo, IdentityRepo, ProbeRepo, SandboxMapRepo,
};
use fort_store::types::{
    AgentStatus, ApprovalFilter, BeginGeneration, CommitApply, DecideRow, DecisionUnit, Desired,
    DesiredAgent, DesiredProject, DesiredToolServer, LinkSandbox, NewUser, Page, ProbeRows,
    StageApply, StoredBundle,
};
use fort_testkit::repos::FakeStore;
use fort_warden_approvals::DecisionInput;
use ulid::Ulid;

use super::support::World;
use crate::test_support::{apply_id, sandbox};

/// The tests' wall clock at start.
pub(super) const T0: i64 = 1_700_000_000_000;

pub(super) const fn at(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

/// The user who decides every approval.
pub(super) fn decider() -> PrincipalId {
    PrincipalId::from_ulid(Ulid::from_parts(5, 1))
}

fn draft() -> LedgerDraft {
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let stream = StreamId::new("system").unwrap();
    LedgerDraft::new(stream, at(T0), Actor::System {}, None, body).unwrap()
}

fn stored_bundle(hash: BundleHash) -> StoredBundle {
    StoredBundle {
        hash,
        ir_hash: IrHash::from_bytes(*hash.as_bytes()),
        schema_version: 1,
        ir_version: 1,
        compiler_version: CompilerVersion::new("0.1.0").unwrap(),
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        source_tar: vec![1],
        ir_json: "{}".to_owned(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: at(T0),
        created_by: ActorRef::system(),
    }
}

fn image() -> ImageRef {
    let digest = "ab".repeat(32);
    format!("registry.example/fort/agent@sha256:{digest}")
        .parse()
        .unwrap()
}

fn desired(project: &str, name: &str, change: Option<AgentChange>) -> DesiredAgent {
    DesiredAgent {
        key: AgentKey {
            project: ProjectName::new(project).unwrap(),
            agent: AgentName::new(name).unwrap(),
        },
        image: image(),
        spec_json: "{}".to_owned(),
        spec_version: 1,
        hashes: IntentHashes {
            static_hash: [1; 32],
            network_hash: [1; 32],
            intent_hash: [1; 32],
        },
        change,
        sections: vec![
            AgentSection::Network,
            AgentSection::Rules,
            AgentSection::Static,
        ],
    }
}

/// Stages and commits apply `id` of bundle `hash`, declaring `sre-agent` with `change`; returns
/// its ref.
pub(super) async fn apply(
    store: &FakeStore,
    id: ApplyId,
    hash: BundleHash,
    change: AgentChange,
) -> AgentRef {
    apply_by(store, id, hash, Some(change), ActorRef::system()).await
}

/// [`apply`] by `by`. `change: None` leaves the agent's rows unchanged, so the store keeps its
/// `policy_apply_id` (an apply that is not about the agent).
pub(super) async fn apply_by(
    store: &FakeStore,
    id: ApplyId,
    hash: BundleHash,
    change: Option<AgentChange>,
    by: ActorRef,
) -> AgentRef {
    let expected = BundleRepo::active(store, &OrgId::default())
        .await
        .unwrap()
        .map(|a| a.bundle_hash);
    let stage = StageApply {
        apply_id: id,
        org_id: OrgId::default(),
        bundle: stored_bundle(hash),
        expected_active: expected,
        applied_by: by,
        request_id: None,
        diff_json: "{}".to_owned(),
        diff_version: 1,
        now: at(T0),
        step_up_use: None,
    };
    store.stage_apply(stage).await.unwrap();
    let commit = CommitApply {
        apply_id: id,
        org_id: OrgId::default(),
        projects: vec![DesiredProject {
            name: ProjectName::new("sre").unwrap(),
            desired: Desired::Present,
        }],
        agents: vec![desired("sre", "sre-agent", change)],
        tool_servers: Vec::new(),
        labels: Vec::new(),
        record: draft(),
        now: at(T0),
    };
    let (_, ids) = store.commit_apply(commit).await.unwrap();
    ids.into_values().next().unwrap()
}

/// Starts `agent`'s first generation in sandbox `n`.
async fn live(store: &FakeStore, agent: &AgentRef, n: u8) {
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
        now: at(T0),
    };
    let (rec, _) = store.begin_generation(begin).await.unwrap();
    let link = LinkSandbox {
        sandbox_id: sandbox(n),
        agent_id: agent.id,
        generation: rec.generation.unwrap(),
        name: target,
        workspace: WorkspaceRef::new(agent.project_name.as_str()).unwrap(),
        bundle_hash: rec.bundle_hash,
        hashes: rec.hashes,
        op,
        adopted: false,
        agent_status: AgentStatus::Running,
        now: at(T0),
    };
    store.link(link).await.unwrap();
}

/// The rows every pipeline test starts from: example-a applied (`apply_id()`) with `sre-agent`
/// in sandbox 1, the probe run's `fort-probe/probe` (bundle `[9; 32]`) in sandbox 5, and the
/// deciding user. Returns the two agents as the store named them.
pub(super) async fn seed(store: &FakeStore, hash: BundleHash) -> (AgentRef, AgentRef) {
    let sre = apply(store, apply_id(), hash, AgentChange::Added).await;
    live(store, &sre, 1).await;
    let probe_hash = BundleHash::from_bytes([9; 32]);
    ProbeRepo::put_bundle(store, &stored_bundle(probe_hash))
        .await
        .unwrap();
    let rows = ProbeRows {
        probe_id: ApplyId::from_ulid(Ulid::from_parts(6, 300)),
        bundle_hash: probe_hash,
        tool_server: DesiredToolServer {
            project: ProjectName::new("fort-probe").unwrap(),
            name: ServerName::new("ops").unwrap(),
            image: image(),
            spec_json: "{}".to_owned(),
            spec_version: 1,
            spec_hash: SpecHash::from_bytes([7; 32]),
            desired: Desired::Present,
        },
        agents: vec![desired("fort-probe", "probe", Some(AgentChange::Added))],
    };
    let ids = ProbeRepo::create_rows(store, &rows, at(T0)).await.unwrap();
    let probe = ids.agents.into_values().next().unwrap();
    live(store, &probe, 5).await;
    let user = NewUser {
        id: decider(),
        org_id: OrgId::default(),
        iss: IssuerUrl::new("https://idp.example.com").unwrap(),
        sub: "approver".to_owned(),
        display: "Approver".to_owned(),
        placeholder: false,
        created_by: ActorRef::system(),
        now: at(T0),
    };
    store.create_user(&user, draft()).await.unwrap();
    (sre, probe)
}

/// An active user: principal `n` (the seeded decider is 1), created like `seed` does.
pub(super) async fn user(store: &FakeStore, n: u128) -> PrincipalId {
    let id = PrincipalId::from_ulid(Ulid::from_parts(5, n));
    let user = NewUser {
        id,
        org_id: OrgId::default(),
        iss: IssuerUrl::new("https://idp.example.com").unwrap(),
        sub: format!("user-{n}"),
        display: format!("User {n}"),
        placeholder: false,
        created_by: ActorRef::system(),
        now: at(T0),
    };
    store.create_user(&user, draft()).await.unwrap();
    id
}

/// A Slack decision by `who` on `approval`, bound to exactly that decision (as the card's
/// claims bind it, design/03 §3.3 check 5).
pub(super) fn slack_input(
    approval: &Approval,
    who: PrincipalId,
    decision: Decision,
    scope: GrantScope,
) -> DecisionInput {
    let digest = StepUpBinding {
        approval_id: approval.id,
        grant_hash: approval.grant_hash,
        decision,
        grant_scope: scope,
        principal: who,
    }
    .digest();
    let proof = StepUpProof {
        challenge: None,
        method: StepUpMethod::Slack,
        principal: who,
        binding_digest: digest,
        verified_at: at(T0),
        auth_time: None,
        groups: Vec::new(),
        evidence: StepUpEvidence::Slack {
            team: "T0123".parse().unwrap(),
            user: "U0123".parse().unwrap(),
            message_ts: format!("m-{}-{who}-{decision}-{scope}", approval.id),
            action_ts: "1.2".to_owned(),
        },
    };
    DecisionInput {
        approval_id: approval.id,
        decision,
        scope,
        comment: None,
        proof,
        expected: digest,
        now: at(T0),
    }
}

impl World {
    /// The stored approval.
    pub(super) async fn approval(&self, id: ApprovalId) -> Approval {
        ApprovalRepo::get(&*self.store, id)
            .await
            .unwrap()
            .unwrap()
            .0
    }

    /// Decides approval `id` as the book's decide would (the user, by Slack), then rebuilds the
    /// book so it indexes the grant or the cooldown. Returns the grant.
    pub(super) async fn decide(
        &self,
        id: ApprovalId,
        decision: Decision,
        scope: GrantScope,
    ) -> Option<GrantId> {
        let a = self.approval(id).await;
        let now = self.clock.now();
        let rec = AgentRepo::get(&*self.store, a.agent_id)
            .await
            .unwrap()
            .unwrap();
        let uses = if scope == GrantScope::Once { 1 } else { 100 };
        let grant = (decision == Decision::Approve).then(|| Grant {
            id: GrantId::from_ulid(id.ulid()),
            approval_id: id,
            agent_id: a.agent_id,
            generation: a.generation,
            grant_hash: a.grant_hash,
            scope,
            max_uses: uses,
            remaining_uses: uses,
            state: GrantState::Active,
            created_at: now,
            expires_at: now.saturating_add(Duration::from_mins(10)),
            last_used_at: None,
            revoked_reason: None,
        });
        let unit = DecisionUnit {
            local_credential_epoch: None,
            approval_id: id,
            decided_by: ActorRef::principal(decider()),
            principal_id: Some(decider()),
            via: StepUpVia::Slack,
            step_up_ref: format!("slack:{id}"),
            decision,
            scope,
            comment: None,
            challenge_id: None,
            binding_digest: None,
            grant: grant.clone(),
            expected_policy_apply: rec.policy_apply_id,
            void: vec![],
            outbox: Vec::new(),
            now,
        };
        let row = self.store.decide_and_grant(&unit).await.unwrap();
        assert!(
            matches!(row, DecideRow::Approved { .. } | DecideRow::Denied),
            "{row:?}"
        );
        self.gate.deps().book.rebuild(now).await.unwrap();
        grant.map(|g| g.id)
    }

    /// The grant approval `approval` created.
    pub(super) async fn grant_of(&self, approval: ApprovalId) -> Grant {
        self.store.for_approval(approval).await.unwrap().unwrap()
    }

    /// Every stored approval, newest first.
    pub(super) async fn approvals(&self) -> Vec<Approval> {
        let all = ApprovalFilter {
            org: OrgId::default(),
            project: None,
            agent: None,
            state: None,
        };
        let page = ApprovalRepo::list(&*self.store, &all, Page::first(500));
        page.await.unwrap().items
    }
}
