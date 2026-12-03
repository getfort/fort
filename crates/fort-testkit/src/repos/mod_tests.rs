//! What the conformance suites do not cover: the seeded roles, fault injection, paging, global
//! stops, expiry, probe-run removal and the ledger's purge, query and integrity check.

use fort_core::approval::{
    Approval, ApprovalOrigin, ApprovalState, RefusalReason, StopRecord, StopScope, StopVia,
};
use fort_core::ledger::payload::{
    AgentChange, AgentSection, EntryBody, EntryKind, GlobalPolicyCleared,
};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::policy_ir::{
    AgentKey, AgentName, CompilerVersion, IrHash, ProjectName, StepUpRequirement,
};
use fort_core::runtime::{ApplyId, IntentHashes};
use fort_core::{
    ActorRef, AgentRef, ApprovalId, BundleHash, DecisionId, EngineId, Generation, OrgId, SandboxId,
    StopId, TimestampMs,
};
use fort_store::StoreError;
use fort_store::repos::{
    AgentRepo, ApprovalRepo, BundleRepo, LedgerOutboxRepo, ProbeRepo, StopRepo,
};
use fort_store::types::{
    AgentQuery, CommitApply, Desired, DesiredAgent, DesiredProject, Page, ProbeRows, StageApply,
    StopUnit, StoredBundle,
};
use ulid::Ulid;

use super::FakeStore;
use super::seed::BUILTIN_ROLES;

const T0: i64 = 1_700_000_000_000;

fn at(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

fn draft() -> LedgerDraft {
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let system = StreamId::new("system").unwrap();
    LedgerDraft::new(system, at(T0), Actor::System {}, None, body).unwrap()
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

fn agent(project: &str, name: &str, change: Option<AgentChange>) -> DesiredAgent {
    DesiredAgent {
        key: AgentKey {
            project: ProjectName::new(project).unwrap(),
            agent: AgentName::new(name).unwrap(),
        },
        image: format!("registry.example/a@sha256:{}", "ab".repeat(32))
            .parse()
            .unwrap(),
        spec_json: "{}".to_owned(),
        spec_version: 1,
        hashes: IntentHashes {
            static_hash: [1; 32],
            network_hash: [1; 32],
            intent_hash: [1; 32],
        },
        change,
        sections: vec![AgentSection::Static],
    }
}

/// Applies bundle `n` declaring `agents`; returns their refs.
async fn apply(s: &FakeStore, n: u8, agents: Vec<DesiredAgent>) -> Vec<AgentRef> {
    let apply_id = ApplyId::from_ulid(Ulid::from_parts(1, u128::from(n)));
    let expected = s
        .active(&OrgId::default())
        .await
        .unwrap()
        .map(|a| a.bundle_hash);
    s.stage_apply(StageApply {
        apply_id,
        org_id: OrgId::default(),
        bundle: bundle(n),
        expected_active: expected,
        applied_by: ActorRef::system(),
        request_id: None,
        diff_json: "{}".to_owned(),
        diff_version: 1,
        now: at(T0),
        step_up_use: None,
    })
    .await
    .unwrap();
    let projects = agents
        .iter()
        .map(|a| DesiredProject {
            name: a.key.project.clone(),
            desired: Desired::Present,
        })
        .collect();
    let commit = CommitApply {
        apply_id,
        org_id: OrgId::default(),
        projects,
        agents,
        tool_servers: vec![],
        labels: vec![],
        record: draft(),
        now: at(T0),
    };
    s.commit_apply(commit)
        .await
        .unwrap()
        .1
        .into_values()
        .collect()
}

/// Starts `a`'s first generation and links sandbox `sbx-1`, the origin of every test approval.
async fn link_sbx1(s: &FakeStore, a: &AgentRef) {
    let op = fort_core::runtime::OpId::from_random([9; 16]);
    let name = fort_core::runtime::SandboxName::new("a1").unwrap();
    let begin = fort_store::types::BeginGeneration {
        id: a.id,
        expected_status: fort_store::types::AgentStatus::Pending,
        expected_generation: None,
        op,
        target: name.clone(),
        payload_digest: [0; 32],
        now: at(T0),
    };
    let (rec, _) = s.begin_generation(begin).await.unwrap();
    let link = fort_store::types::LinkSandbox {
        sandbox_id: SandboxId::new("sbx-1").unwrap(),
        agent_id: a.id,
        generation: Generation::FIRST,
        name,
        workspace: fort_core::runtime::WorkspaceRef::new("proj").unwrap(),
        bundle_hash: rec.bundle_hash,
        hashes: rec.hashes,
        op,
        adopted: false,
        agent_status: fort_store::types::AgentStatus::Running,
        now: at(T0),
    };
    fort_store::repos::SandboxMapRepo::link(s, link)
        .await
        .unwrap();
}

fn approval(a: &AgentRef, n: u128) -> Approval {
    Approval {
        id: ApprovalId::from_ulid(Ulid::from_parts(1, n)),
        org_id: OrgId::default(),
        project_id: a.project_id,
        agent_id: a.id,
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([1; 32]),
        opening_apply: None,
        grant_hash: GrantHash::from_bytes([u8::try_from(n).unwrap(); 32]),
        server: ServerRef {
            scheme: "http".to_owned(),
            host: "host.openshell.internal".to_owned(),
            port: 7450,
            path: "/tools/ops/mcp".to_owned(),
        },
        tool: "restart".to_owned(),
        canonical_call: CanonicalCall::from_jcs(br#"{"arguments":{}}"#.to_vec()).unwrap(),
        rule_ids: vec![],
        required_approvals: 1,
        widen_allowed: true,
        step_up: StepUpRequirement::Any,
        state: ApprovalState::Pending,
        refusal_reason: None,
        requested_at: at(T0),
        expires_at: at(T0 + 60_000),
        decided_at: None,
        origin: ApprovalOrigin {
            sandbox_id: SandboxId::new("sbx-1").unwrap(),
            decision_id: DecisionId::from_ulid(Ulid::from_parts(1, n)),
            request_id: format!("r-{n}"),
        },
        slack: None,
        caller_chain: vec![],
    }
}

#[test]
fn builtin_roles_match_the_migration() {
    // Read at run time: the seed rows of state migration 0001 are the reference.
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fort-store/migrations/state/0001_initial.sql"
    );
    let text = std::fs::read_to_string(path).unwrap();
    for (name, description, perms) in BUILTIN_ROLES {
        let row = text
            .split(&format!("'{name}', '{description}',"))
            .nth(1)
            .unwrap();
        let json = row.split('\'').nth(1).unwrap();
        let listed: Vec<String> = serde_json::from_str(json).unwrap();
        let ours: Vec<&str> = perms.split_whitespace().collect();
        assert_eq!(listed, ours, "{name}");
    }
    let seeded = text.matches("\n  1, 0, 0)").count();
    assert_eq!(seeded, BUILTIN_ROLES.len());
}

#[tokio::test]
async fn a_queued_fault_fails_one_call_and_writes_nothing() {
    let s = FakeStore::new();
    s.fail_next(StoreError::Busy);
    let rows = vec![agent("proj", "a", Some(AgentChange::Added))];
    let stage = s.staged_applies().await;
    assert_eq!(stage, Err(StoreError::Busy));
    apply(&s, 1, rows).await;
    assert_eq!(s.pending(100).await.unwrap().len(), 2);
}

#[tokio::test]
async fn pages_follow_their_tokens() {
    let s = FakeStore::new();
    let added = |n| agent("proj", n, Some(AgentChange::Added));
    apply(&s, 1, vec![added("a"), added("b"), added("c")]).await;
    let q = |page| AgentQuery {
        org: OrgId::default(),
        project: None,
        status: None,
        include_deleted: false,
        page,
    };
    let first = AgentRepo::list(&s, q(Page::first(2))).await.unwrap();
    let names: Vec<_> = first
        .items
        .iter()
        .map(|r| r.agent.name.as_str().to_owned())
        .collect();
    assert_eq!(names, ["a", "b"]);
    let rest = Page {
        limit: 2,
        after: first.next,
    };
    let second = AgentRepo::list(&s, q(rest)).await.unwrap();
    assert_eq!((second.items.len(), second.next), (1, None));
    let forged = Page {
        limit: 2,
        after: Some(fort_store::types::PageToken::from_wire("x")),
    };
    let refused = AgentRepo::list(&s, q(forged)).await.map(|p| p.items.len());
    assert_eq!(refused, Err(StoreError::Constraint("page_token")));
}

#[tokio::test]
async fn a_global_stop_covers_every_agent_until_released() {
    let s = FakeStore::new();
    let added = |n| agent("proj", n, Some(AgentChange::Added));
    let agents = apply(&s, 1, vec![added("a"), added("b")]).await;
    link_sbx1(&s, &agents[0]).await;
    for (n, a) in (1..).zip(&agents) {
        let _ = s.open(&approval(a, n), &[]).await.unwrap();
    }
    let stop = StopRecord {
        id: StopId::from_ulid(Ulid::from_parts(1, 9)),
        scope: StopScope::All,
        stopped_by: ActorRef::system(),
        via: StopVia::Cli,
        reason: None,
        stopped_at: at(T0 + 1),
        released_by: None,
        released_at: None,
    };
    let unit = StopUnit {
        stop,
        org_id: OrgId::default(),
        outbox: vec![draft()],
    };
    let row = s.engage(&unit).await.unwrap();
    assert_eq!(row.refused.len(), 2);
    let a = ApprovalRepo::get(&s, row.refused[0])
        .await
        .unwrap()
        .unwrap()
        .0;
    assert_eq!(a.refusal_reason, Some(RefusalReason::GlobalStop));
    let stopped = AgentRepo::get(&s, agents[0].id)
        .await
        .unwrap()
        .unwrap()
        .stopped;
    assert!(stopped);
    let kinds: Vec<EntryKind> = s
        .pending(100)
        .await
        .unwrap()
        .iter()
        .map(|i| i.draft.kind())
        .collect();
    assert_eq!(
        kinds
            .iter()
            .filter(|k| **k == EntryKind::ApprovalRefused)
            .count(),
        2
    );
    release_clears_the_cache(&s, unit.stop.id, agents[0].id).await;
}

/// Releasing the stop clears `agents.stopped`; a second release is `Conflict`.
async fn release_clears_the_cache(s: &FakeStore, stop: StopId, agent: fort_core::AgentId) {
    let release = fort_store::types::ReleaseUnit {
        stop_id: stop,
        released_by: ActorRef::system(),
        released_at: at(T0 + 2),
        outbox: vec![],
    };
    s.release(&release).await.unwrap();
    assert!(!AgentRepo::get(s, agent).await.unwrap().unwrap().stopped);
    assert_eq!(s.release(&release).await, Err(StoreError::Conflict));
}

#[tokio::test]
async fn expiry_and_removal_refuse_with_their_entries() {
    let s = FakeStore::new();
    let a = apply(&s, 1, vec![agent("proj", "a", Some(AgentChange::Added))]).await;
    let a = &a[0];
    link_sbx1(&s, a).await;
    let _ = s.open(&approval(a, 1), &[]).await.unwrap();
    let _ = s.open(&approval(a, 2), &[]).await.unwrap();
    let expired = ApprovalRepo::expire_due(&s, at(T0 + 60_000), 1)
        .await
        .unwrap();
    assert_eq!(expired.len(), 1);
    let refused = s
        .refuse_for_agent(a.id, None, RefusalReason::AgentRemoved, at(T0))
        .await;
    assert_eq!(refused.unwrap().len(), 1);
    let kinds: Vec<EntryKind> = s
        .pending(100)
        .await
        .unwrap()
        .iter()
        .map(|i| i.draft.kind())
        .collect();
    assert!(kinds.contains(&EntryKind::ApprovalExpired));
    assert!(kinds.contains(&EntryKind::ApprovalRefused));
    assert_eq!(s.load_pending().await.unwrap(), vec![]);
}

#[tokio::test]
async fn removing_a_probe_run_leaves_no_leftovers() {
    let s = FakeStore::new();
    s.put_bundle(&bundle(200)).await.unwrap();
    let tool_server = fort_store::types::DesiredToolServer {
        project: ProjectName::new("fort-probe").unwrap(),
        name: fort_core::policy_ir::ServerName::new("ops").unwrap(),
        image: format!("registry.example/t@sha256:{}", "cd".repeat(32))
            .parse()
            .unwrap(),
        spec_json: "{}".to_owned(),
        spec_version: 1,
        spec_hash: fort_core::toolhost::SpecHash::from_bytes([7; 32]),
        desired: Desired::Present,
    };
    let rows = ProbeRows {
        probe_id: ApplyId::from_ulid(Ulid::from_parts(1, 5)),
        bundle_hash: bundle(200).hash,
        tool_server,
        agents: vec![agent("fort-probe", "probe", None)],
    };
    let ids = s.create_rows(&rows, at(T0)).await.unwrap();
    // Every probe agent gets its `agent_desired` row, whatever its `change`.
    let kinds: Vec<EntryKind> = s
        .pending(9)
        .await
        .unwrap()
        .iter()
        .map(|i| i.draft.kind())
        .collect();
    assert_eq!(kinds, [EntryKind::AgentDesired]);
    let again = s.create_rows(&rows, at(T0)).await.map(|r| r.probe_id);
    assert_eq!(again, Err(StoreError::Constraint("tool_servers_live_name")));
    assert_eq!(s.leftovers().await.unwrap(), vec![ids.clone()]);
    s.remove_rows(&ids, at(T0 + 1)).await.unwrap();
    assert_eq!(s.leftovers().await.unwrap(), vec![]);
}

#[tokio::test]
async fn a_removed_agent_is_no_longer_in_the_bundle_ids() {
    let s = FakeStore::new();
    apply(&s, 1, vec![agent("proj", "a", Some(AgentChange::Added))]).await;
    let removed = apply(&s, 2, vec![agent("proj", "a", Some(AgentChange::Removed))]).await;
    assert_eq!(removed, vec![]);
    let all = AgentRepo::desired_all(&s).await.unwrap();
    assert_eq!(
        all.iter().map(|r| r.desired).collect::<Vec<_>>(),
        [Desired::Absent]
    );
}

#[tokio::test]
async fn a_write_fault_skips_reads() {
    let s = FakeStore::new();
    s.fail_next_write(StoreError::Full);
    assert_eq!(s.staged_applies().await, Ok(vec![]));
    let refused = s
        .abort_apply(ApplyId::from_ulid(Ulid::from_parts(1, 1)), "x", at(T0))
        .await;
    assert_eq!(refused, Err(StoreError::Full));
}

#[tokio::test]
async fn rows_the_schema_refuses_are_refused() {
    let s = FakeStore::new();
    let a = apply(&s, 1, vec![agent("proj", "a", Some(AgentChange::Added))]).await;
    let a = &a[0];
    // No sandbox `sbx-1` yet: the origin key fails.
    let orphan = s.open(&approval(a, 1), &[]).await;
    assert_eq!(
        orphan,
        Err(StoreError::Constraint("approvals_origin_sandbox"))
    );
    link_sbx1(&s, a).await;
    let mut inverted = approval(a, 2);
    inverted.expires_at = inverted.requested_at;
    let inverted = s.open(&inverted, &[]).await;
    assert_eq!(inverted, Err(StoreError::Constraint("approvals_expiry")));
}
