//! Identity types, the permission catalogue and the `PermissionCheck` seam (design/05 §2.1,
//! §2.11, §2.13).
//!
//! The approval book (decision check 8) and the Slack stop button authorise through
//! [`PermissionCheck`] without depending on `fort-authz`, which implements it (R78).

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::error::InvalidValue;
use crate::ids::{ProjectId, ascii_name, lower_digit_dash, ulid_id, validated_string};
use crate::time::TimestampMs;

pub use crate::actor::ActorRef;
pub use crate::ids::{GroupKey, IssuerName, IssuerUrl, PrincipalId, SlackTeamId, SlackUserId};

ulid_id!(
    /// A role binding (design/05 §2.12).
    BindingId
);
ulid_id!(
    /// A service-account token (design/05 §2.4).
    TokenId
);

validated_string!(
    /// A service account's name: `^[a-z][a-z0-9-]{1,62}$`.
    ServiceAccountName,
    "must match ^[a-z][a-z0-9-]{1,62}$",
    |s| s.len() >= 2 && ascii_name(s, 63, |c| c.is_ascii_lowercase(), lower_digit_dash)
);
validated_string!(
    /// A role's name: `^[a-z][a-z0-9-]{1,62}$` (built-in or custom).
    RoleName,
    "must match ^[a-z][a-z0-9-]{1,62}$",
    |s| s.len() >= 2 && ascii_name(s, 63, |c| c.is_ascii_lowercase(), lower_digit_dash)
);
validated_string!(
    /// The public prefix of a local token: `^[a-z2-7]{10}$` (design/05 §2.4).
    TokenPrefix,
    "must match ^[a-z2-7]{10}$",
    |s| s.len() == 10 && s.bytes().all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
);

/// What kind of principal a row is (`principals.kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// A human, authenticated through OIDC.
    User,
    /// A service account, authenticated with a local token.
    ServiceAccount,
    /// A human authenticated through the optional local-password path.
    LocalUser,
}

impl PrincipalKind {
    /// Whether this is a human, without conferring any authentication authority.
    pub const fn is_human(self) -> bool {
        matches!(self, Self::User | Self::LocalUser)
    }
}

/// Declares the permission catalogue: the enum, its `resource:verb` text and its resource kinds.
macro_rules! permissions {
    ($($(#[$doc:meta])* $variant:ident => $text:literal, $kinds:expr;)+) => {
        /// One of the v0 permissions (RBAC-001). Text form `resource:verb`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub enum Permission {
            $($(#[$doc])* $variant,)+
        }

        impl Permission {
            /// Every permission, in catalogue order (R92: read by the RBAC-003 build check).
            pub const ALL: [Self; 23] = [$(Self::$variant,)+];

            /// The `resource:verb` text.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }

            /// The resource kinds the permission applies to (design/05 §2.11).
            pub const fn resource_kinds(self) -> ResourceKinds {
                match self {
                    $(Self::$variant => $kinds,)+
                }
            }
        }

        impl FromStr for Permission {
            type Err = InvalidValue;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($text => Ok(Self::$variant),)+
                    _ => Err(InvalidValue::new("Permission", "not in the permission catalogue")),
                }
            }
        }
    };
}

const PROJECT: ResourceKinds = ResourceKinds {
    project: true,
    system: false,
};
const SYSTEM: ResourceKinds = ResourceKinds {
    project: false,
    system: true,
};
const BOTH: ResourceKinds = ResourceKinds {
    project: true,
    system: true,
};

permissions! {
    /// `projects:read`
    ProjectsRead => "projects:read", PROJECT;
    /// `projects:create` (global only)
    ProjectsCreate => "projects:create", SYSTEM;
    /// `projects:delete`
    ProjectsDelete => "projects:delete", PROJECT;
    /// `agents:read`
    AgentsRead => "agents:read", PROJECT;
    /// `agents:create`
    AgentsCreate => "agents:create", PROJECT;
    /// `agents:delete`
    AgentsDelete => "agents:delete", PROJECT;
    /// `agents:restart`
    AgentsRestart => "agents:restart", PROJECT;
    /// `agents:stop`
    AgentsStop => "agents:stop", PROJECT;
    /// `tools:read`
    ToolsRead => "tools:read", PROJECT;
    /// `tools:manage`
    ToolsManage => "tools:manage", PROJECT;
    /// `policy:read`
    PolicyRead => "policy:read", BOTH;
    /// `policy:apply`
    PolicyApply => "policy:apply", BOTH;
    /// `approvals:read`
    ApprovalsRead => "approvals:read", PROJECT;
    /// `approvals:decide`
    ApprovalsDecide => "approvals:decide", PROJECT;
    /// `ledger:read`
    LedgerRead => "ledger:read", BOTH;
    /// `ledger:export`
    LedgerExport => "ledger:export", BOTH;
    /// `providers:read`
    ProvidersRead => "providers:read", PROJECT;
    /// `providers:manage`
    ProvidersManage => "providers:manage", PROJECT;
    /// `identities:read` (global only)
    IdentitiesRead => "identities:read", SYSTEM;
    /// `identities:manage` (global only)
    IdentitiesManage => "identities:manage", SYSTEM;
    /// `roles:manage` (global only)
    RolesManage => "roles:manage", SYSTEM;
    /// `system:read` (global only)
    SystemRead => "system:read", SYSTEM;
    /// `system:admin` (global only)
    SystemAdmin => "system:admin", SYSTEM;
}

impl Permission {
    /// True if no project-scoped binding can grant it (RBAC-009).
    pub const fn global_only(self) -> bool {
        !self.resource_kinds().project
    }
}

/// True if a project-scoped binding of `perms` would grant anything: at least one of them applies
/// to a project (design/05 §2.12, `role_grants_nothing_at_project_scope`). The one rule shared by
/// `IdentityService::bind` and the CLI, which checks it before it creates an account that a
/// refused bind would leave with a name nobody can use again.
pub fn role_grants_at_project_scope(perms: &BTreeSet<Permission>) -> bool {
    perms.iter().any(|p| p.resource_kinds().project)
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl TryFrom<String> for Permission {
    type Error = InvalidValue;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<Permission> for String {
    fn from(p: Permission) -> String {
        p.as_str().to_owned()
    }
}

/// The resource kinds a permission applies to (design/05 §2.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ResourceKinds {
    /// Applies to a project (so a project-scoped binding can grant it).
    pub project: bool,
    /// Applies to the system.
    pub system: bool,
}

/// Where a binding applies. Text form `global` | `project:<ULID>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Scope {
    /// Everything, every project included.
    Global,
    /// One project.
    Project(ProjectId),
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Global => f.write_str("global"),
            Self::Project(p) => write!(f, "project:{p}"),
        }
    }
}

impl FromStr for Scope {
    type Err = InvalidValue;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = InvalidValue::new("Scope", "must be global or project:<ULID>");
        match s.strip_prefix("project:") {
            _ if s == "global" => Ok(Self::Global),
            Some(id) => ProjectId::parse_upper(id)
                .map(Self::Project)
                .map_err(|_| bad),
            None => Err(bad),
        }
    }
}

impl TryFrom<String> for Scope {
    type Error = InvalidValue;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<Scope> for String {
    fn from(s: Scope) -> String {
        s.to_string()
    }
}

/// The authenticated caller of one API request (design/05 §2.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    /// Who.
    pub principal: CallerPrincipal,
    /// How they authenticated.
    pub via: AuthVia,
    /// Groups from this request's verified token; empty for local tokens and break-glass.
    pub groups: Vec<GroupKey>,
    /// When the presented credential expires, if it does.
    pub credential_expires_at: Option<TimestampMs>,
}

/// The principal behind a [`Caller`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CallerPrincipal {
    /// A user or service account.
    Principal {
        /// Its id.
        id: PrincipalId,
        /// Its kind.
        kind: PrincipalKind,
    },
    /// A root caller on the admin socket (AUTH-004); not a principal.
    BreakGlass,
}

/// How a [`Caller`] authenticated.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AuthVia {
    /// A verified local browser session (not a bearer-token grant).
    LocalSession {
        /// Internal session identifier.
        session: crate::local_auth::LocalSessionId,
        /// Verified credential epoch.
        credential_epoch: crate::local_auth::CredentialEpoch,
    },
    /// An OIDC ID token from the named issuer.
    Oidc {
        /// The configured issuer.
        issuer: IssuerName,
    },
    /// A service-account token.
    LocalToken {
        /// The token.
        token: TokenId,
    },
    /// The admin socket (`SO_PEERCRED`).
    BreakGlass {
        /// The peer's Unix uid.
        uid: u32,
        /// The peer's process id.
        pid: u32,
    },
}

/// What a permission is checked against.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthzTarget {
    /// The system resource.
    System,
    /// One project.
    Project(ProjectId),
    /// Allowed on the system or on at least one project; the caller then filters per project.
    AnyProject,
}

/// The projects a caller holds a permission on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProjectSet {
    /// Every project (a global binding).
    All,
    /// Only these (possibly none).
    Some(BTreeSet<ProjectId>),
}

impl ProjectSet {
    /// True if the set holds `project`.
    pub fn contains(&self, project: &ProjectId) -> bool {
        match self {
            Self::All => true,
            Self::Some(set) => set.contains(project),
        }
    }
}

/// The neutral authorisation seam (R78), implemented by `fort-authz::Authorizer` and injected by
/// fortd. Fails closed: any error is `false` / an empty set.
pub trait PermissionCheck: Send + Sync {
    /// True only if `caller` holds `perm` on `target`.
    fn check(&self, caller: &Caller, perm: Permission, target: AuthzTarget) -> bool;
    /// The projects on which `caller` holds `perm`, for list filtering.
    fn allowed_projects(&self, caller: &Caller, perm: Permission) -> ProjectSet;
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod tests;
