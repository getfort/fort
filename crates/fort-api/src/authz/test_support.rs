//! Test fakes: an authenticator, an authoriser, scope lookups and a recording ledger sink.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_authn::{Authenticator, AuthnError, RequestCredentials};
use fort_config::DaemonConfig;
use fort_core::identity::{
    AuthVia, AuthzTarget, BindingId, Caller, CallerPrincipal, IssuerName, Permission,
    PermissionCheck, PrincipalKind, ProjectSet, Scope,
};
use fort_core::ledger::{
    DecisionSink, LedgerError, LedgerRecord, LedgerUnavailable, RecordSlot, RecordTicket,
};
use fort_core::toolhost::ToolServerId;
use fort_core::{AgentId, ApprovalId, ChallengeId, PrincipalId, ProjectId, SystemClock};

use super::scope::ScopeLookup;
use crate::ApiDeps;
use crate::error::ApiError;

pub const BILLING: &str = "01JA2M3N4P5Q6R7S8T9V0W1X2A";
pub const SRE: &str = "01JA2M3N4P5Q6R7S8T9V0W1X2B";
pub const SRE_AGENT: &str = "01JB8Z5Q3W4X6Y7Z8A9BCDEF01";
pub const BILLING_AGENT: &str = "01JB8Z5Q3W4X6Y7Z8A9BCDEF02";
pub const UNKNOWN_AGENT: &str = "01JB8Z5Q3W4X6Y7Z8A9BCDEF99";
pub const SRE_TOOLS: &str = "01JB8Z5Q3W4X6Y7Z8A9BCDEF03";

/// A principal's caller.
pub fn caller(n: u8) -> Caller {
    Caller {
        principal: CallerPrincipal::Principal {
            id: format!("01JB8Z5Q3W4X6Y7Z8A9BCDEFG{n}")
                .parse::<PrincipalId>()
                .unwrap(),
            kind: PrincipalKind::User,
        },
        via: AuthVia::Oidc {
            issuer: "corp".parse::<IssuerName>().unwrap(),
        },
        groups: Vec::new(),
        credential_expires_at: None,
    }
}

/// `Bearer <n>` → `caller(n)` for each known `n`; the socket gives break-glass. Records what it
/// saw.
#[derive(Default)]
pub struct FakeAuthn {
    pub seen: Mutex<Vec<String>>,
    /// `Bearer n` is a `User` unless set here (a service account, a local account).
    pub kinds: Mutex<HashMap<u8, PrincipalKind>>,
}

#[async_trait]
impl Authenticator for FakeAuthn {
    async fn authenticate(&self, req: &RequestCredentials<'_>) -> Result<Caller, AuthnError> {
        self.seen.lock().unwrap().push(format!("{req:?}"));
        match req {
            RequestCredentials::Bearer { header, .. } => match header.strip_prefix("Bearer ") {
                Some(n) if n.len() == 1 => {
                    let n: u8 = n.parse().map_err(|_| AuthnError::Invalid)?;
                    let mut c = caller(n);
                    if let (Some(kind), CallerPrincipal::Principal { id, .. }) =
                        (self.kinds.lock().unwrap().get(&n).copied(), c.principal)
                    {
                        c.principal = CallerPrincipal::Principal { id, kind };
                    }
                    Ok(c)
                }
                _ => Err(AuthnError::Invalid),
            },
            RequestCredentials::UnixPeer { uid, pid, .. } => Ok(Caller {
                principal: CallerPrincipal::BreakGlass,
                via: AuthVia::BreakGlass {
                    uid: *uid,
                    pid: *pid,
                },
                groups: Vec::new(),
                credential_expires_at: None,
            }),
        }
    }
}

/// One grant: `(caller n, permission, scope)`.
pub type Grant = (u8, Permission, Scope);

/// Grants `(caller n, permission, scope)`.
#[derive(Default)]
pub struct FakeAuthz {
    pub grants: Mutex<Vec<Grant>>,
    /// `(n, grant)`: once `allowed_projects` has answered `n` times, the grant is revoked, so a
    /// test can revoke between the layer's read and a handler's.
    pub revoke_after: Mutex<Option<(u32, Grant)>>,
    pub listed: Mutex<u32>,
}

fn n_of(c: &Caller) -> Option<u8> {
    match c.principal {
        CallerPrincipal::Principal { id, .. } => id
            .to_string()
            .chars()
            .last()?
            .to_digit(10)
            .and_then(|d| u8::try_from(d).ok()),
        CallerPrincipal::BreakGlass => None,
    }
}

impl FakeAuthz {
    pub fn grant(&self, n: u8, p: Permission, s: Scope) {
        self.grants.lock().unwrap().push((n, p, s));
    }
}

impl PermissionCheck for FakeAuthz {
    fn check(&self, caller: &Caller, perm: Permission, target: AuthzTarget) -> bool {
        let Some(n) = n_of(caller) else { return false };
        self.grants.lock().unwrap().iter().any(|(g, p, s)| {
            *g == n
                && *p == perm
                && match (s, target) {
                    (Scope::Global, _) | (Scope::Project(_), AuthzTarget::AnyProject) => true,
                    (Scope::Project(a), AuthzTarget::Project(b)) => *a == b,
                    _ => false,
                }
        })
    }

    fn allowed_projects(&self, caller: &Caller, perm: Permission) -> ProjectSet {
        let mut listed = self.listed.lock().unwrap();
        let revoke = self
            .revoke_after
            .lock()
            .unwrap()
            .filter(|(at, _)| *at == *listed);
        if let Some((_, g)) = revoke {
            self.grants.lock().unwrap().retain(|x| *x != g);
        }
        *listed += 1;
        drop(listed);
        let Some(n) = n_of(caller) else {
            return ProjectSet::Some(BTreeSet::new());
        };
        let mut set = BTreeSet::new();
        for (g, p, s) in self.grants.lock().unwrap().iter() {
            if *g == n && *p == perm {
                match s {
                    Scope::Global => return ProjectSet::All,
                    Scope::Project(x) => {
                        set.insert(*x);
                    }
                }
            }
        }
        ProjectSet::Some(set)
    }
}

/// Fixed lookups: projects `billing`/`sre`, an agent in each, a tool server in `sre`.
pub struct FakeScopes {
    pub projects: HashMap<String, ProjectId>,
    pub agents: HashMap<AgentId, ProjectId>,
    pub tools: HashMap<ToolServerId, ProjectId>,
    pub bindings: HashMap<BindingId, Scope>,
}

impl Default for FakeScopes {
    fn default() -> Self {
        let (b, s): (ProjectId, ProjectId) = (BILLING.parse().unwrap(), SRE.parse().unwrap());
        Self {
            projects: [("billing", b), ("sre", s), (BILLING, b), (SRE, s)]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
            agents: [
                (SRE_AGENT.parse().unwrap(), s),
                (BILLING_AGENT.parse().unwrap(), b),
            ]
            .into(),
            tools: [(SRE_TOOLS.parse().unwrap(), s)].into(),
            bindings: HashMap::new(),
        }
    }
}

#[async_trait]
impl ScopeLookup for FakeScopes {
    async fn project(&self, s: &str) -> Result<Option<ProjectId>, ApiError> {
        Ok(self.projects.get(s).copied())
    }
    async fn agent(&self, id: AgentId) -> Result<Option<ProjectId>, ApiError> {
        Ok(self.agents.get(&id).copied())
    }
    async fn tool_server(&self, id: ToolServerId) -> Result<Option<ProjectId>, ApiError> {
        Ok(self.tools.get(&id).copied())
    }
    async fn approval(&self, _: ApprovalId) -> Result<Option<ProjectId>, ApiError> {
        Ok(None)
    }
    async fn challenge(&self, _: ChallengeId) -> Result<Option<ProjectId>, ApiError> {
        Ok(None)
    }
    async fn binding(&self, id: BindingId) -> Result<Option<Scope>, ApiError> {
        Ok(self.bindings.get(&id).copied())
    }
    fn invalidate(&self) {}
}

/// Records every entry; refuses them all when `fail` is set.
#[derive(Default)]
pub struct RecordingSink {
    pub records: Mutex<Vec<LedgerRecord>>,
    pub fail: Mutex<bool>,
}

impl DecisionSink for RecordingSink {
    fn try_reserve(&self) -> Result<RecordSlot, LedgerUnavailable> {
        Err(LedgerUnavailable::QueueFull)
    }

    fn try_record(&self, rec: LedgerRecord) -> Result<RecordTicket, LedgerUnavailable> {
        if *self.fail.lock().unwrap() {
            return Err(LedgerUnavailable::QueueFull);
        }
        self.records.lock().unwrap().push(rec);
        Ok(RecordTicket::new(|_| {
            Box::pin(async { Err(LedgerError::Timeout) })
        }))
    }
}

/// Everything a layer test needs.
pub struct Fixture {
    pub authn: Arc<FakeAuthn>,
    pub authz: Arc<FakeAuthz>,
    pub sink: Arc<RecordingSink>,
    pub deps: ApiDeps,
}

pub fn fixture() -> Fixture {
    let authenticator = Arc::new(FakeAuthn::default());
    let authorizer = Arc::new(FakeAuthz::default());
    let sink = Arc::new(RecordingSink::default());
    let deps = ApiDeps::new(
        Arc::new(DaemonConfig::default()),
        authenticator.clone(),
        authorizer.clone(),
        Arc::new(FakeScopes::default()),
        sink.clone(),
        Arc::new(SystemClock),
    );
    Fixture {
        authn: authenticator,
        authz: authorizer,
        sink,
        deps,
    }
}

pub fn project(s: &str) -> ProjectId {
    s.parse().unwrap()
}
