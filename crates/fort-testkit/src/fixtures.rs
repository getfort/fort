//! Principal fixtures: the RBAC matrix of design/05 §7.4. Projects `sre` (P1) and `support`
//! (P2); issuer `corp` = `https://login.acme.com/realms/acme`, issuer `other` =
//! `https://idp.other.example`; custom role `ledger-auditor` = {`ledger:read`,
//! `ledger:export`}; principals alice … henry and the break-glass caller `bg`, each with the
//! `Caller` a request of theirs carries and the bindings the table lists for them.
//!
//! [`FakeStore::seed`](crate::FakeStore::seed) inserts the rows directly; the built-in roles
//! are already in every fake store.

use fort_core::identity::{
    AuthVia, BindingId, Caller, CallerPrincipal, GroupKey, IssuerName, IssuerUrl, Permission,
    PrincipalKind, RoleName, Scope, ServiceAccountName, TokenId,
};
use fort_core::policy_ir::ProjectName;
use fort_core::runtime::{ProjectState, WorkspaceRef};
use fort_core::{ActorRef, InvalidValue, OrgId, PrincipalId, ProjectId, TimestampMs};
use fort_store::types::{Binding, BindingSubject, Desired, Principal, Project, Role};
use ulid::Ulid;

/// When every fixture row was created.
pub const FIXTURE_TIME: TimestampMs = TimestampMs::from_millis(1_700_000_000_000);
/// Issuer `corp`.
pub const CORP: &str = "https://login.acme.com/realms/acme";
/// Issuer `other`.
pub const OTHER: &str = "https://idp.other.example";

/// Fixture ids: ULIDs with this timestamp part, apart from test and store ids.
const FIXTURE_ID_MS: u64 = 3;

fn ulid(n: u128) -> Ulid {
    Ulid::from_parts(FIXTURE_ID_MS, n)
}

/// One principal of the matrix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalFixture {
    /// Its name in the table (`alice`, `ci`, `bg`, …).
    pub name: &'static str,
    /// Its `principals` row; `None` for break-glass, which is not a principal.
    pub principal: Option<Principal>,
    /// What one of its requests authenticates as.
    pub caller: Caller,
    /// The bindings the table lists for it.
    pub bindings: Vec<Binding>,
}

/// The whole matrix fixture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RbacFixture {
    /// `sre` (P1) and `support` (P2).
    pub projects: Vec<Project>,
    /// The custom roles (`ledger-auditor`).
    pub roles: Vec<Role>,
    /// alice … henry, then `bg`.
    pub principals: Vec<PrincipalFixture>,
}

impl RbacFixture {
    /// The principal named `name`.
    pub fn get(&self, name: &str) -> Option<&PrincipalFixture> {
        self.principals.iter().find(|p| p.name == name)
    }

    /// Project `sre` (P1).
    pub fn sre(&self) -> Option<ProjectId> {
        self.project("sre")
    }

    /// Project `support` (P2).
    pub fn support(&self) -> Option<ProjectId> {
        self.project("support")
    }

    fn project(&self, name: &str) -> Option<ProjectId> {
        self.projects
            .iter()
            .find(|p| p.name.as_str() == name)
            .map(|p| p.id)
    }
}

fn project(n: u128, name: &str) -> Result<Project, InvalidValue> {
    Ok(Project {
        id: project_id(n),
        org_id: OrgId::default(),
        name: ProjectName::new(name)?,
        workspace: WorkspaceRef::new(name)?,
        desired: Desired::Present,
        state: ProjectState::Ready,
        state_reason: String::new(),
        created_at: FIXTURE_TIME,
        updated_at: FIXTURE_TIME,
        deleted_at: None,
    })
}

/// Where a binding applies.
#[derive(Clone, Copy)]
enum At {
    Global,
    P1,
    P2,
}

/// One row of the design/05 §7.4 principal table.
struct Row {
    name: &'static str,
    /// `(issuer name, issuer URL)` for a user; `None` for a service account.
    issuer: Option<(&'static str, &'static str)>,
    groups: &'static [&'static str],
    /// `(role, scope, group)`: the binding the table lists, to the principal itself or to one
    /// of its `corp` groups.
    binding: Option<(&'static str, At, Option<&'static str>)>,
    disabled: bool,
}

const fn row(
    name: &'static str,
    issuer: Option<(&'static str, &'static str)>,
    groups: &'static [&'static str],
    binding: Option<(&'static str, At, Option<&'static str>)>,
) -> Row {
    Row {
        name,
        issuer,
        groups,
        binding,
        disabled: false,
    }
}

const C: Option<(&str, &str)> = Some(("corp", CORP));

/// design/05 §7.4, alice … henry.
const TABLE: &[Row] = &[
    row(
        "alice",
        C,
        &["sre-oncall"],
        Some(("approver", At::P1, Some("sre-oncall"))),
    ),
    row("bob", C, &[], Some(("operator", At::Global, None))),
    row(
        "carol",
        C,
        &["support"],
        Some(("viewer", At::P2, Some("support"))),
    ),
    row("ci", None, &[], Some(("operator", At::P1, None))),
    row("boot", None, &[], Some(("admin", At::Global, None))),
    Row {
        disabled: true,
        ..row("dave", C, &["sre-oncall"], None)
    },
    row("erin", C, &[], None),
    row("frank", Some(("other", OTHER)), &["sre-oncall"], None),
    row(
        "gina",
        C,
        &["audit"],
        Some(("ledger-auditor", At::Global, Some("audit"))),
    ),
    row("henry", C, &[], Some(("viewer", At::Global, None))),
];

struct Builder {
    next: u128,
}

impl Builder {
    fn id(&mut self) -> Ulid {
        self.next += 1;
        ulid(self.next)
    }

    fn principal(&mut self, r: &Row) -> Result<PrincipalFixture, InvalidValue> {
        let id = PrincipalId::from_ulid(self.id());
        let (row, caller) = match r.issuer {
            Some(issuer) => user(id, r.name, issuer, r.groups, r.disabled)?,
            None => service_account(id, r.name, TokenId::from_ulid(self.id()))?,
        };
        let mut bindings = vec![];
        if let Some((role, at, group)) = r.binding {
            let subject = match group {
                Some(g) => BindingSubject::Group(GroupKey::new(IssuerUrl::new(CORP)?, g)?),
                None => BindingSubject::Principal { id, kind: row.kind },
            };
            let scope = match at {
                At::Global => Scope::Global,
                At::P1 => Scope::Project(project_id(1)),
                At::P2 => Scope::Project(project_id(2)),
            };
            bindings.push(Binding {
                id: BindingId::from_ulid(self.id()),
                org_id: OrgId::default(),
                role: RoleName::new(role)?,
                scope,
                subject,
                created_at: FIXTURE_TIME,
                created_by: ActorRef::system(),
            });
        }
        Ok(PrincipalFixture {
            name: r.name,
            principal: Some(row),
            caller,
            bindings,
        })
    }
}

fn user(
    id: PrincipalId,
    name: &str,
    (issuer_name, issuer_url): (&str, &str),
    groups: &[&str],
    disabled: bool,
) -> Result<(Principal, Caller), InvalidValue> {
    let iss = IssuerUrl::new(issuer_url)?;
    let mut keys = groups
        .iter()
        .map(|g| GroupKey::new(iss.clone(), *g))
        .collect::<Result<Vec<_>, _>>()?;
    keys.sort();
    let row = Principal {
        id,
        org_id: OrgId::default(),
        kind: PrincipalKind::User,
        oidc_iss: Some(iss),
        oidc_sub: Some(name.to_owned()),
        name: None,
        display: name.to_owned(),
        placeholder: false,
        disabled_at: disabled.then_some(FIXTURE_TIME),
        disabled_by: disabled.then(ActorRef::system),
        groups: keys.clone(),
        groups_observed_at: Some(FIXTURE_TIME),
        last_seen_at: Some(FIXTURE_TIME),
        created_at: FIXTURE_TIME,
        created_by: ActorRef::system(),
    };
    let caller = Caller {
        principal: CallerPrincipal::Principal {
            id,
            kind: PrincipalKind::User,
        },
        via: AuthVia::Oidc {
            issuer: IssuerName::new(issuer_name)?,
        },
        groups: keys,
        credential_expires_at: None,
    };
    Ok((row, caller))
}

fn service_account(
    id: PrincipalId,
    name: &str,
    token: TokenId,
) -> Result<(Principal, Caller), InvalidValue> {
    let row = Principal {
        id,
        org_id: OrgId::default(),
        kind: PrincipalKind::ServiceAccount,
        oidc_iss: None,
        oidc_sub: None,
        name: Some(ServiceAccountName::new(name)?),
        display: name.to_owned(),
        placeholder: false,
        disabled_at: None,
        disabled_by: None,
        groups: vec![],
        groups_observed_at: None,
        last_seen_at: None,
        created_at: FIXTURE_TIME,
        created_by: ActorRef::system(),
    };
    let caller = Caller {
        principal: CallerPrincipal::Principal {
            id,
            kind: PrincipalKind::ServiceAccount,
        },
        via: AuthVia::LocalToken { token },
        groups: vec![],
        credential_expires_at: None,
    };
    Ok((row, caller))
}

/// The design/05 §7.4 fixture.
pub fn rbac_matrix() -> Result<RbacFixture, InvalidValue> {
    let ledger_auditor = Role {
        name: RoleName::new("ledger-auditor")?,
        description: String::new(),
        permissions: vec![Permission::LedgerExport, Permission::LedgerRead],
        builtin: false,
    };
    let mut b = Builder { next: 10 };
    let mut principals = TABLE
        .iter()
        .map(|r| b.principal(r))
        .collect::<Result<Vec<_>, _>>()?;
    principals.push(break_glass());
    Ok(RbacFixture {
        projects: vec![project(1, "sre")?, project(2, "support")?],
        roles: vec![ledger_auditor],
        principals,
    })
}

fn project_id(n: u128) -> ProjectId {
    ProjectId::from_ulid(ulid(n))
}

fn break_glass() -> PrincipalFixture {
    PrincipalFixture {
        name: "bg",
        principal: None,
        caller: Caller {
            principal: CallerPrincipal::BreakGlass,
            via: AuthVia::BreakGlass { uid: 0, pid: 1 },
            groups: vec![],
            credential_expires_at: None,
        },
        bindings: vec![],
    }
}

#[cfg(test)]
#[path = "fixtures_tests.rs"]
mod tests;
