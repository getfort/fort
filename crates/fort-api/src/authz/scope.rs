//! Scope resolution (design/06 §2.6): the RPC's scope field → the target its permission is
//! checked on. Lookups go through [`ScopeLookup`]; [`RepoScopeLookup`] reads the store
//! repositories behind a bounded cache that apply commit invalidates.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_core::identity::{AuthzTarget, BindingId, Scope};
use fort_core::ledger::{StreamId, StreamRef};
use fort_core::toolhost::ToolServerId;
use fort_core::{AgentId, ApprovalId, ChallengeId, OrgId, ProjectId};
use fort_proto::v1::ScopeSource;
use fort_store::repos::{
    AgentRepo, ApprovalRepo, IdentityRepo, ProjectRepo, StepUpRepo, ToolServerRepo,
};
use fort_store::types::{BindingFilter, Page, ToolServerQuery};

use super::types::MethodRule;
use crate::error::ApiError;

/// Finds the project (or binding scope) behind an id. `Ok(None)` is "no such object".
#[async_trait]
pub trait ScopeLookup: Send + Sync {
    /// A live project by ULID text or name.
    async fn project(&self, id_or_name: &str) -> Result<Option<ProjectId>, ApiError>;
    /// An agent's project, soft-deleted agents included (their ledger stays readable).
    async fn agent(&self, id: AgentId) -> Result<Option<ProjectId>, ApiError>;
    /// A tool server's project, soft-deleted ones included (design/15 S9).
    async fn tool_server(&self, id: ToolServerId) -> Result<Option<ProjectId>, ApiError>;
    /// An approval's project.
    async fn approval(&self, id: ApprovalId) -> Result<Option<ProjectId>, ApiError>;
    /// A step-up challenge's project, through its approval.
    async fn challenge(&self, id: ChallengeId) -> Result<Option<ProjectId>, ApiError>;
    /// A role binding's scope.
    async fn binding(&self, id: BindingId) -> Result<Option<Scope>, ApiError>;
    /// Forgets every cached answer (called at apply commit and identity changes).
    fn invalidate(&self);
}

/// Where a request's permission is checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// On this target.
    Target(AuthzTarget),
    /// The target does not exist (API-010 decides `NOT_FOUND` or `PERMISSION_DENIED`).
    Missing,
    /// A list RPC, with its optional project filter.
    List(Option<ProjectId>),
    /// Authorised by the handler (RBAC-005).
    Deferred,
}

fn required(field: &str) -> ApiError {
    ApiError::invalid(field, "is required")
}

fn ulid<T>(
    field: &str,
    s: &str,
    parse: fn(&str) -> Result<T, fort_core::InvalidValue>,
) -> Result<T, ApiError> {
    if s.is_empty() {
        return Err(required(field));
    }
    parse(s).map_err(|_| ApiError::invalid(field, "must be a 26-character uppercase ULID"))
}

/// An id the caller may write in either case: the gate gives agents an approval id in lowercase
/// (`arc_ask_<id>`, ENF-010), and the service's own parse accepts either. `FromStr` takes only
/// the canonical 26 characters, so no other spelling is let in (SPA-614).
fn ulid_any_case<T: std::str::FromStr>(field: &str, s: &str) -> Result<T, ApiError> {
    if s.is_empty() {
        return Err(required(field));
    }
    s.parse()
        .map_err(|_| ApiError::invalid(field, "must be a 26-character ULID"))
}

fn project_target(p: Option<ProjectId>) -> Resolution {
    p.map_or(Resolution::Missing, |p| {
        Resolution::Target(AuthzTarget::Project(p))
    })
}

/// Resolves `rule`'s scope for the request whose scope field holds `target`.
pub async fn resolve(
    rule: &MethodRule,
    target: &str,
    lookup: &dyn ScopeLookup,
) -> Result<Resolution, ApiError> {
    let field = rule.scope.field;
    Ok(match rule.scope.source {
        ScopeSource::Global => Resolution::Target(AuthzTarget::System),
        ScopeSource::Deferred => Resolution::Deferred,
        ScopeSource::List if target.is_empty() => Resolution::List(None),
        ScopeSource::List => match lookup.project(target).await? {
            Some(p) => Resolution::List(Some(p)),
            None => Resolution::Missing,
        },
        // Unset, the read covers every file and is checked on System, as `SCOPE_SOURCE_GLOBAL`:
        // never looser (SPA-621).
        ScopeSource::ProjectOrGlobal if target.is_empty() => {
            Resolution::Target(AuthzTarget::System)
        }
        ScopeSource::Project if target.is_empty() => return Err(required(field)),
        ScopeSource::Project | ScopeSource::ProjectOrGlobal => {
            project_target(lookup.project(target).await?)
        }
        ScopeSource::Agent => project_target(
            lookup
                .agent(ulid(field, target, AgentId::parse_upper)?)
                .await?,
        ),
        ScopeSource::ToolServer => {
            let id = ulid(field, target, ToolServerId::parse_upper)?;
            project_target(lookup.tool_server(id).await?)
        }
        ScopeSource::Approval => {
            let id: ApprovalId = ulid_any_case(field, target)?;
            project_target(lookup.approval(id).await?)
        }
        ScopeSource::StepUpChallenge => {
            let id = ulid(field, target, ChallengeId::parse_upper)?;
            project_target(lookup.challenge(id).await?)
        }
        ScopeSource::LedgerStream => ledger_stream(field, target, lookup).await?,
        // `roles:manage` applies to the System only (design/05 §2.11): both RPCs check it
        // there. The binding's scope is RBAC-008's, checked in the service.
        ScopeSource::Binding => {
            let _: Scope = target
                .parse()
                .map_err(|_| ApiError::invalid(field, "must be global or project:<id>"))?;
            Resolution::Target(AuthzTarget::System)
        }
        ScopeSource::RoleBindingId => {
            let id = ulid(field, target, BindingId::parse_upper)?;
            match lookup.binding(id).await? {
                Some(_) => Resolution::Target(AuthzTarget::System),
                None => Resolution::Missing,
            }
        }
        // A permission with no scope source is a build defect (RBAC-003); fail closed.
        ScopeSource::None | ScopeSource::Unspecified => return Err(ApiError::Internal),
    })
}

/// `system` and `gateway` are global; `agent:<id>` and `tools:<id>` are their project's.
async fn ledger_stream(
    field: &str,
    target: &str,
    lookup: &dyn ScopeLookup,
) -> Result<Resolution, ApiError> {
    if target.is_empty() {
        return Err(required(field));
    }
    let id = StreamId::new(target).map_err(|_| {
        ApiError::invalid(field, "must be system, gateway, agent:<id> or tools:<id>")
    })?;
    Ok(match StreamRef::from(&id) {
        StreamRef::System | StreamRef::Gateway => Resolution::Target(AuthzTarget::System),
        StreamRef::Agent(a) => stream_target(lookup.agent(a).await?, lookup).await?,
        StreamRef::Tools(t) => stream_target(lookup.tool_server(t).await?, lookup).await?,
    })
}

/// Where a ledger stream's read is checked, given the project of its agent or tool server. A
/// removed project's history stays readable to global holders (SPA-491, design/05 §2.12): when
/// the project is no longer live, the permission is checked on System, which a global binding
/// covers and a project-scoped binding never does. "Live" means the lookup answers the same
/// project for its id; an answer that fails fails the call.
async fn stream_target(
    project: Option<ProjectId>,
    lookup: &dyn ScopeLookup,
) -> Result<Resolution, ApiError> {
    let Some(p) = project else {
        return Ok(Resolution::Missing);
    };
    if lookup.project(&p.to_string()).await? == Some(p) {
        Ok(project_target(Some(p)))
    } else {
        Ok(Resolution::Target(AuthzTarget::System))
    }
}

/// Cached answers are dropped wholesale at this size.
const CACHE_MAX: usize = 10_000;

#[derive(Clone, Copy)]
enum Cached {
    Project(ProjectId),
    Scope(Scope),
}

/// [`ScopeLookup`] over the store repositories. Hits are cached; misses never are, so a new
/// object is found as soon as it exists.
pub struct RepoScopeLookup {
    org: OrgId,
    projects: Arc<dyn ProjectRepo>,
    agents: Arc<dyn AgentRepo>,
    tool_servers: Arc<dyn ToolServerRepo>,
    approvals: Arc<dyn ApprovalRepo>,
    step_ups: Arc<dyn StepUpRepo>,
    identity: Arc<dyn IdentityRepo>,
    /// The invalidation generation and the cached hits of that generation.
    cache: Mutex<(u64, HashMap<String, Cached>)>,
}

/// The repositories [`RepoScopeLookup`] reads.
pub struct ScopeRepos {
    /// `projects`.
    pub projects: Arc<dyn ProjectRepo>,
    /// `agents`.
    pub agents: Arc<dyn AgentRepo>,
    /// `tool_servers`.
    pub tool_servers: Arc<dyn ToolServerRepo>,
    /// `approvals`.
    pub approvals: Arc<dyn ApprovalRepo>,
    /// `step_up_challenges`.
    pub step_ups: Arc<dyn StepUpRepo>,
    /// `role_bindings`.
    pub identity: Arc<dyn IdentityRepo>,
}

impl RepoScopeLookup {
    /// A lookup over `repos` for `org`.
    pub fn new(org: OrgId, repos: ScopeRepos) -> Self {
        Self {
            org,
            projects: repos.projects,
            agents: repos.agents,
            tool_servers: repos.tool_servers,
            approvals: repos.approvals,
            step_ups: repos.step_ups,
            identity: repos.identity,
            cache: Mutex::new((0, HashMap::new())),
        }
    }

    /// The cached hit for `key`, and the generation to pass to [`Self::remember`].
    fn cached(&self, key: &str) -> (Option<Cached>, u64) {
        match self.cache.lock() {
            Ok(c) => (c.1.get(key).copied(), c.0),
            Err(_) => (None, u64::MAX),
        }
    }

    /// Caches a hit read in generation `generation`; dropped if `invalidate` ran since, so a
    /// read that straddled an apply commit never puts the old answer back.
    fn remember(&self, key: String, v: Cached, generation: u64) {
        if let Ok(mut c) = self.cache.lock()
            && c.0 == generation
        {
            if c.1.len() >= CACHE_MAX {
                c.1.clear();
            }
            c.1.insert(key, v);
        }
    }

    async fn project_of(
        &self,
        key: String,
        find: impl Future<Output = Result<Option<ProjectId>, ApiError>>,
    ) -> Result<Option<ProjectId>, ApiError> {
        let (hit, generation) = self.cached(&key);
        if let Some(Cached::Project(p)) = hit {
            return Ok(Some(p));
        }
        let found = find.await?;
        if let Some(p) = found {
            self.remember(key, Cached::Project(p), generation);
        }
        Ok(found)
    }

    async fn find_tool_server(&self, id: ToolServerId) -> Result<Option<ProjectId>, ApiError> {
        let mut page = Page::first(500);
        loop {
            let rows = self
                .tool_servers
                .list(ToolServerQuery {
                    org: self.org.clone(),
                    project: None,
                    include_deleted: true,
                    page: page.clone(),
                })
                .await?;
            if let Some(t) = rows.items.iter().find(|t| t.id == id) {
                return Ok(Some(t.project_id));
            }
            match rows.next {
                Some(next) => page.after = Some(next),
                None => return Ok(None),
            }
        }
    }
}

#[async_trait]
impl ScopeLookup for RepoScopeLookup {
    async fn project(&self, id_or_name: &str) -> Result<Option<ProjectId>, ApiError> {
        self.project_of(format!("project:{id_or_name}"), async {
            Ok(self
                .projects
                .resolve(&self.org, id_or_name)
                .await?
                .map(|p| p.id))
        })
        .await
    }

    async fn agent(&self, id: AgentId) -> Result<Option<ProjectId>, ApiError> {
        self.project_of(format!("agent:{id}"), async {
            Ok(self.agents.get(id).await?.map(|a| a.agent.project_id))
        })
        .await
    }

    async fn tool_server(&self, id: ToolServerId) -> Result<Option<ProjectId>, ApiError> {
        self.project_of(format!("tools:{id}"), self.find_tool_server(id))
            .await
    }

    async fn approval(&self, id: ApprovalId) -> Result<Option<ProjectId>, ApiError> {
        self.project_of(format!("approval:{id}"), async {
            // The project alone (M25c, AUTH-017): never the stored call.
            Ok(self.approvals.project_of(id).await?)
        })
        .await
    }

    async fn challenge(&self, id: ChallengeId) -> Result<Option<ProjectId>, ApiError> {
        self.project_of(format!("challenge:{id}"), async {
            match self.step_ups.get(id).await? {
                Some(c) => Ok(self.approvals.project_of(c.approval_id).await?),
                None => Ok(None),
            }
        })
        .await
    }

    async fn binding(&self, id: BindingId) -> Result<Option<Scope>, ApiError> {
        let key = format!("binding:{id}");
        let (hit, generation) = self.cached(&key);
        if let Some(Cached::Scope(s)) = hit {
            return Ok(Some(s));
        }
        let filter = BindingFilter {
            org: self.org.clone(),
            subject: None,
            role: None,
            scope: None,
        };
        let found = self
            .identity
            .list_bindings(&filter)
            .await?
            .into_iter()
            .find(|b| b.id == id)
            .map(|b| b.scope);
        if let Some(s) = found {
            self.remember(key, Cached::Scope(s), generation);
        }
        Ok(found)
    }

    fn invalidate(&self) {
        if let Ok(mut c) = self.cache.lock() {
            c.0 = c.0.wrapping_add(1);
            c.1.clear();
        }
    }
}

#[cfg(test)]
#[path = "scope_tests.rs"]
mod tests;
