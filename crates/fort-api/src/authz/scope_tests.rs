#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::Arc;

use fort_core::identity::{AuthzTarget, Permission, Scope};
use fort_core::policy_ir::{AgentKey, AgentName, CompilerVersion, IrHash, ProjectName, ServerName};
use fort_core::runtime::{ApplyId, IntentHashes};
use fort_core::toolhost::{SpecHash, ToolServerId};
use fort_core::{ActorRef, AgentId, BundleHash, EngineId, OrgId, TimestampMs};
use fort_proto::rules::{MethodRule, RulePermission, RuleScope};
use fort_proto::v1::ScopeSource;
use fort_store::repos::{ProbeRepo, ProjectRepo as _};
use fort_store::types::{Desired, DesiredAgent, DesiredToolServer, ProbeRows, StoredBundle};
use fort_testkit::repos::FakeStore;
use ulid::Ulid;

use super::super::test_support::{
    BILLING, FakeScopes, SRE, SRE_AGENT, SRE_TOOLS, UNKNOWN_AGENT, project,
};
use super::*;

fn rule(source: ScopeSource, field: &'static str) -> MethodRule {
    MethodRule {
        path: "/fort.v1.Test/Test",
        permission: RulePermission::Perm(Permission::AgentsRead),
        scope: RuleScope { source, field },
        request_type: "fort.v1.GetAgentRequest",
        client_streaming: false,
    }
}

fn target(p: &str) -> Resolution {
    Resolution::Target(AuthzTarget::Project(project(p)))
}

fn is_validation(r: &Result<Resolution, ApiError>) -> bool {
    matches!(r, Err(ApiError::Validation(_)))
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "every scope source, one table")]
async fn scope_sources_resolve() {
    use ScopeSource as S;
    let mut fake = FakeScopes::default();
    let binding: BindingId = "01JB8ZQ4W3V6Y1N2T5R7K9M0PA".parse().unwrap();
    fake.bindings
        .insert(binding, Scope::Project(project(BILLING)));
    let l: &dyn ScopeLookup = &fake;
    let r = |s, f, t: &'static str| async move { resolve(&rule(s, f), t, l).await };
    assert_eq!(
        r(S::Global, "", "").await.unwrap(),
        Resolution::Target(AuthzTarget::System)
    );
    assert_eq!(r(S::Deferred, "", "").await.unwrap(), Resolution::Deferred);
    assert_eq!(
        r(S::List, "project", "").await.unwrap(),
        Resolution::List(None)
    );
    assert_eq!(
        r(S::List, "project", "sre").await.unwrap(),
        Resolution::List(Some(project(SRE)))
    );
    assert_eq!(
        r(S::List, "project", "nowhere").await.unwrap(),
        Resolution::Missing
    );
    assert_eq!(
        r(S::Project, "project", "billing").await.unwrap(),
        target(BILLING)
    );
    assert_eq!(
        r(S::Project, "project", BILLING).await.unwrap(),
        target(BILLING)
    );
    assert_eq!(
        r(S::Project, "project", "nowhere").await.unwrap(),
        Resolution::Missing
    );
    assert!(is_validation(&r(S::Project, "project", "").await));
    assert_eq!(
        r(S::Agent, "agent_id", SRE_AGENT).await.unwrap(),
        target(SRE)
    );
    assert_eq!(
        r(S::Agent, "agent_id", UNKNOWN_AGENT).await.unwrap(),
        Resolution::Missing
    );
    // Lowercase, short or empty ids are refused before any lookup.
    for bad in ["", "01jb8z5q3w4x6y7z8a9bcdef01", "nope"] {
        let leaked = Box::leak(bad.to_owned().into_boxed_str());
        assert!(
            is_validation(&r(S::Agent, "agent_id", leaked).await),
            "{bad}"
        );
    }
    assert_eq!(
        r(S::ToolServer, "tool_server_id", SRE_TOOLS).await.unwrap(),
        target(SRE)
    );
    assert_eq!(
        r(S::Approval, "approval_id", UNKNOWN_AGENT).await.unwrap(),
        Resolution::Missing
    );
    assert_eq!(
        r(S::StepUpChallenge, "challenge_id", UNKNOWN_AGENT)
            .await
            .unwrap(),
        Resolution::Missing
    );
    assert_eq!(
        r(S::Binding, "binding.scope", "global").await.unwrap(),
        Resolution::Target(AuthzTarget::System)
    );
    let p = Box::leak(format!("project:{SRE}").into_boxed_str());
    // `roles:manage` is checked at System, whatever the binding's scope (design/05 §2.11).
    assert_eq!(
        r(S::Binding, "binding.scope", p).await.unwrap(),
        Resolution::Target(AuthzTarget::System)
    );
    assert!(is_validation(
        &r(S::Binding, "binding.scope", "everything").await
    ));
    assert_eq!(
        r(S::RoleBindingId, "binding_id", "01JB8ZQ4W3V6Y1N2T5R7K9M0PA")
            .await
            .unwrap(),
        Resolution::Target(AuthzTarget::System)
    );
    assert_eq!(
        r(S::RoleBindingId, "binding_id", UNKNOWN_AGENT)
            .await
            .unwrap(),
        Resolution::Missing
    );
    // A permission with no scope source is a build defect: closed.
    assert_eq!(r(S::None, "", "").await, Err(ApiError::Internal));
    assert_eq!(r(S::Unspecified, "", "").await, Err(ApiError::Internal));
}

#[tokio::test]
async fn ledger_stream_scopes() {
    let fake = FakeScopes::default();
    let l: &dyn ScopeLookup = &fake;
    let r = |t: String| async move {
        resolve(&rule(ScopeSource::LedgerStream, "stream_id"), &t, l).await
    };
    for global in ["system", "gateway"] {
        assert_eq!(
            r(global.into()).await.unwrap(),
            Resolution::Target(AuthzTarget::System),
            "{global}"
        );
    }
    assert_eq!(r(format!("agent:{SRE_AGENT}")).await.unwrap(), target(SRE));
    assert_eq!(r(format!("tools:{SRE_TOOLS}")).await.unwrap(), target(SRE));
    assert_eq!(
        r(format!("agent:{UNKNOWN_AGENT}")).await.unwrap(),
        Resolution::Missing
    );
    for bad in [
        "",
        "foo",
        "agent:01jb8z5q3w4x6y7z8a9bcdef01",
        "agent:",
        "tools:x",
    ] {
        assert!(is_validation(&r(bad.into()).await), "{bad}");
    }
}

const T0: i64 = 1_700_000_000_000;

fn image() -> fort_core::policy_ir::ImageRef {
    format!("registry.example/fort/agent@sha256:{}", "ab".repeat(32))
        .parse()
        .unwrap()
}

/// A probe run's rows, then their removal: the agent and tool server are soft-deleted.
async fn deleted_probe_rows(store: &FakeStore) -> (AgentId, ToolServerId, ProjectId) {
    let bundle = StoredBundle {
        hash: BundleHash::from_bytes([9; 32]),
        ir_hash: IrHash::from_bytes([9; 32]),
        schema_version: 1,
        ir_version: 1,
        compiler_version: CompilerVersion::new("0.1.0").unwrap(),
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        source_tar: vec![9],
        ir_json: "{}".into(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: TimestampMs::from_millis(T0),
        created_by: ActorRef::system(),
    };
    store.put_bundle(&bundle).await.unwrap();
    let rows = ProbeRows {
        probe_id: ApplyId::from_ulid(Ulid::from_parts(T0 as u64, 1)),
        bundle_hash: bundle.hash,
        tool_server: DesiredToolServer {
            project: ProjectName::new("fort-probe").unwrap(),
            name: ServerName::new("ops").unwrap(),
            image: image(),
            spec_json: "{}".into(),
            spec_version: 1,
            spec_hash: SpecHash::from_bytes([7; 32]),
            desired: Desired::Present,
        },
        agents: vec![DesiredAgent {
            key: AgentKey {
                project: ProjectName::new("fort-probe").unwrap(),
                agent: AgentName::new("probe").unwrap(),
            },
            image: image(),
            spec_json: "{}".into(),
            spec_version: 1,
            hashes: IntentHashes {
                static_hash: [1; 32],
                network_hash: [1; 32],
                intent_hash: [1; 32],
            },
            change: None,
            sections: Vec::new(),
        }],
    };
    let ids = store
        .create_rows(&rows, TimestampMs::from_millis(T0))
        .await
        .unwrap();
    store
        .remove_rows(&ids, TimestampMs::from_millis(T0 + 1))
        .await
        .unwrap();
    let agent = ids.agents.values().next().unwrap().id;
    (agent, ids.tool_server, ids.project)
}

fn repo_lookup(store: &Arc<FakeStore>) -> RepoScopeLookup {
    RepoScopeLookup::new(
        OrgId::default(),
        ScopeRepos {
            projects: store.clone(),
            agents: store.clone(),
            tool_servers: store.clone(),
            approvals: store.clone(),
            step_ups: store.clone(),
            identity: store.clone(),
        },
    )
}

#[tokio::test]
async fn repo_lookup_resolves_soft_deleted_rows_and_caches_hits() {
    let store = Arc::new(FakeStore::new());
    let (agent, tools, probe_project) = deleted_probe_rows(&store).await;
    let l = repo_lookup(&store);
    // design/15 S9: a removed agent's and tool server's streams still resolve.
    assert_eq!(l.agent(agent).await.unwrap(), Some(probe_project));
    assert_eq!(l.tool_server(tools).await.unwrap(), Some(probe_project));
    let streams = rule(ScopeSource::LedgerStream, "stream_id");
    let t = resolve(&streams, &format!("tools:{tools}"), &l)
        .await
        .unwrap();
    assert_eq!(t, Resolution::Target(AuthzTarget::Project(probe_project)));
    assert_eq!(l.agent(UNKNOWN_AGENT.parse().unwrap()).await.unwrap(), None);
    // A hit is cached: the armed store failure is not reached; after `invalidate` it is.
    store.fail_next(fort_store::StoreError::Busy);
    assert_eq!(l.agent(agent).await.unwrap(), Some(probe_project));
    l.invalidate();
    assert_eq!(l.agent(agent).await, Err(ApiError::StoreBusy));
    assert_eq!(l.agent(agent).await.unwrap(), Some(probe_project));
    // A project resolves exactly as the store's own `resolve` (live projects by name or id).
    let by_store = store
        .resolve(&OrgId::default(), "fort-probe")
        .await
        .unwrap()
        .map(|p| p.id);
    assert_eq!(l.project("fort-probe").await.unwrap(), by_store);
}

#[test]
fn a_read_that_straddles_invalidate_is_not_cached() {
    // A lookup takes the generation, reads the store, and only then remembers its answer. If an
    // apply commit invalidated the cache in between, that (possibly stale) answer is dropped.
    let store = Arc::new(FakeStore::new());
    let l = repo_lookup(&store);
    let p: ProjectId = "01JA2M3N4P5Q6R7S8T9V0W1X2Y".parse().unwrap();
    let (_, before) = l.cached("project:billing");
    l.invalidate();
    l.remember("project:billing".into(), Cached::Project(p), before);
    assert!(
        l.cached("project:billing").0.is_none(),
        "stale fill dropped"
    );
    let (_, now) = l.cached("project:billing");
    l.remember("project:billing".into(), Cached::Project(p), now);
    assert!(matches!(
        l.cached("project:billing").0,
        Some(Cached::Project(q)) if q == p
    ));
}

/// How a lookup misbehaves about whether a project is live.
enum Odd {
    /// `project` fails.
    Fails,
    /// `project` answers this project whatever it is asked.
    Answers(ProjectId),
}

/// `FakeScopes` whose `project` is made to fail or to answer another project.
struct OddScopes {
    inner: FakeScopes,
    odd: Odd,
}

#[async_trait::async_trait]
impl ScopeLookup for OddScopes {
    async fn project(&self, id_or_name: &str) -> Result<Option<ProjectId>, ApiError> {
        match &self.odd {
            Odd::Fails => Err(ApiError::Internal),
            Odd::Answers(p) => {
                let _ = id_or_name;
                Ok(Some(*p))
            }
        }
    }
    async fn agent(&self, id: AgentId) -> Result<Option<ProjectId>, ApiError> {
        self.inner.agent(id).await
    }
    async fn tool_server(&self, id: ToolServerId) -> Result<Option<ProjectId>, ApiError> {
        self.inner.tool_server(id).await
    }
    async fn approval(&self, id: ApprovalId) -> Result<Option<ProjectId>, ApiError> {
        self.inner.approval(id).await
    }
    async fn challenge(&self, id: ChallengeId) -> Result<Option<ProjectId>, ApiError> {
        self.inner.challenge(id).await
    }
    async fn binding(&self, id: BindingId) -> Result<Option<Scope>, ApiError> {
        self.inner.binding(id).await
    }
    fn invalidate(&self) {}
}

/// A removed project's agent and tool server: they resolve to a project that is not live.
fn removed_world() -> (FakeScopes, AgentId, ToolServerId, ProjectId) {
    let mut fake = FakeScopes::default();
    let gone = ProjectId::from_ulid(Ulid::generate());
    let agent: AgentId = Ulid::generate().to_string().parse().unwrap();
    let tools: ToolServerId = Ulid::generate().to_string().parse().unwrap();
    fake.agents.insert(agent, gone);
    fake.tools.insert(tools, gone);
    (fake, agent, tools, gone)
}

// contract: RBAC-004
#[tokio::test]
async fn ledger_stream_of_a_removed_project_resolves_to_system() {
    // SPA-491: a global holder's `ledger:read` is checked on System for a stream whose project
    // is no longer live; a project-scoped binding never matches System.
    let (fake, agent, tools, gone) = removed_world();
    let l: &dyn ScopeLookup = &fake;
    let streams = rule(ScopeSource::LedgerStream, "stream_id");
    let system = Resolution::Target(AuthzTarget::System);
    for stream in [format!("agent:{agent}"), format!("tools:{tools}")] {
        assert_eq!(resolve(&streams, &stream, l).await.unwrap(), system);
    }
    // A live project's streams are still checked on the project.
    assert_eq!(
        resolve(&streams, &format!("agent:{SRE_AGENT}"), l)
            .await
            .unwrap(),
        target(SRE)
    );
    // Every other source still resolves the removed objects to their project (reach 2(a)).
    let agent_rule = rule(ScopeSource::Agent, "agent_id");
    let tool_rule = rule(ScopeSource::ToolServer, "tool_server_id");
    let removed = Resolution::Target(AuthzTarget::Project(gone));
    assert_eq!(
        resolve(&agent_rule, &agent.to_string(), l).await.unwrap(),
        removed
    );
    assert_eq!(
        resolve(&tool_rule, &tools.to_string(), l).await.unwrap(),
        removed
    );
}

// contract: API-010
#[tokio::test]
async fn an_unknown_stream_of_a_removed_projects_kind_is_still_missing() {
    let (fake, ..) = removed_world();
    let l: &dyn ScopeLookup = &fake;
    let streams = rule(ScopeSource::LedgerStream, "stream_id");
    let unknown = format!("agent:{UNKNOWN_AGENT}");
    assert_eq!(
        resolve(&streams, &unknown, l).await.unwrap(),
        Resolution::Missing
    );
}

// contract: ENF-011
#[tokio::test]
async fn a_failing_liveness_lookup_fails_the_call() {
    // Nothing is allowed because a check could not be made: not on System, not on the project.
    let (inner, agent, ..) = removed_world();
    let odd = OddScopes {
        inner,
        odd: Odd::Fails,
    };
    let streams = rule(ScopeSource::LedgerStream, "stream_id");
    for stream in [format!("agent:{agent}"), format!("agent:{SRE_AGENT}")] {
        let got = resolve(&streams, &stream, &odd).await;
        assert_eq!(got, Err(ApiError::Internal), "{stream}");
    }
}

// contract: RBAC-004
#[tokio::test]
async fn a_different_project_answering_for_the_id_does_not_make_it_live() {
    // The lookup resolves by id or name; the answer must be the same project.
    let (inner, agent, _, _gone) = removed_world();
    let other = ProjectId::from_ulid(Ulid::generate());
    let odd = OddScopes {
        inner,
        odd: Odd::Answers(other),
    };
    let streams = rule(ScopeSource::LedgerStream, "stream_id");
    let got = resolve(&streams, &format!("agent:{agent}"), &odd).await;
    assert_eq!(got.unwrap(), Resolution::Target(AuthzTarget::System));
}

/// The four `PolicyService` reads (SPA-621): unset is System, exactly as `SCOPE_SOURCE_GLOBAL`;
/// set is that project, or `Missing` when it does not exist.
#[tokio::test]
async fn project_or_global_resolves_unset_to_system() {
    // contract: RBAC-003
    let fake = FakeScopes::default();
    let l: &dyn ScopeLookup = &fake;
    let r = |t: &'static str| async move {
        resolve(&rule(ScopeSource::ProjectOrGlobal, "project"), t, l).await
    };
    assert_eq!(
        r("").await.unwrap(),
        Resolution::Target(AuthzTarget::System)
    );
    assert_eq!(r("sre").await.unwrap(), target(SRE));
    assert_eq!(r("nope").await.unwrap(), Resolution::Missing);
}
