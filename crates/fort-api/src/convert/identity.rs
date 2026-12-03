//! `IdentityService` conversions (design/05 §2.14, design/06 §2.4) and [`IdentityRefusal`], each
//! refusal's code and reason (design/06 §2.5). Nothing here carries a token secret, a verifier,
//! a pepper or a link code (API-002, SEC-002): a token is shown by its prefix only.

use std::fmt::Write as _;
use std::time::Duration;

use fort_authn::AuthnError;
use fort_authz::ServiceError;
use fort_authz::service::{SubjectInput, WhoAmI};
use fort_core::identity::{BindingId, Caller, IssuerUrl, PrincipalKind, Scope, SlackUserId};
use fort_proto::v1::subject::Kind;
use fort_proto::v1::{self as pb, ErrorCode, FieldViolation};
use fort_store::StoreError;
use fort_store::types::{Binding, BindingSubject, Principal, Role, TokenInfo};
use tonic::Code;

use super::common::{parse_id, ts};
use crate::error::ApiError;

/// The binding ids `role_in_use` lists before `and <n> more`, so the message stays small.
const LISTED: usize = 20;

/// Why the identity service refused a call (design/05 §2.14). Messages are fixed texts plus
/// binding ids, never a value from the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityRefusal {
    /// The service-account name is taken.
    AlreadyExists,
    /// The change would leave no global admin (RBAC-007).
    LastAdmin,
    /// Built-in roles are immutable (RBAC-001).
    BuiltinRole,
    /// The caller would hand out power it lacks (RBAC-008).
    Escalation,
    /// The ledger outbox is behind; nothing was written.
    LedgerBacklog,
    /// The role is still bound by these bindings, sorted; empty when a bind raced the delete.
    RoleInUse(Vec<BindingId>),
    /// The target is not in a state the change needs; the service's sub-reason.
    Precondition(&'static str),
    /// A field is malformed: the service's field and sub-reason.
    Invalid {
        /// The request field.
        field: &'static str,
        /// e.g. `unknown_permission`.
        reason: &'static str,
    },
    /// `ApiDeps.identity` is not set (until fortd's wiring, M08i).
    NotWired,
}

impl IdentityRefusal {
    /// The client's message.
    pub(crate) fn message(&self) -> String {
        match self {
            Self::AlreadyExists => "already exists".to_owned(),
            Self::LastAdmin => "the change would leave no global admin".to_owned(),
            Self::BuiltinRole => "built-in roles cannot be changed or deleted".to_owned(),
            Self::Escalation => "you cannot grant permissions you do not hold".to_owned(),
            Self::LedgerBacklog => "the ledger is behind; nothing was changed".to_owned(),
            Self::RoleInUse(ids) if ids.is_empty() => "role is still bound".to_owned(),
            Self::RoleInUse(ids) => {
                let shown: Vec<String> = ids.iter().take(LISTED).map(ToString::to_string).collect();
                let mut m = format!("role is still bound by: {}", shown.join(", "));
                if let Some(more) = ids.len().checked_sub(LISTED).filter(|n| *n > 0) {
                    let _ = write!(m, ", and {more} more");
                }
                m
            }
            Self::Precondition(reason) => precondition_message(reason).to_owned(),
            Self::Invalid { field, reason } => format!("invalid {field}: {reason}"),
            Self::NotWired => "identity service not wired".to_owned(),
        }
    }

    /// gRPC code, `ErrorCode`, retry-after seconds and sub-reason. A `FAILED_PRECONDITION`
    /// reason with no `ErrorCode` of its own uses `INTERNAL`, as `ApiError::Precondition` does.
    pub(crate) fn parts(&self) -> (Code, ErrorCode, Option<i64>, &'static str) {
        use {Code as C, ErrorCode as E};
        match self {
            Self::AlreadyExists => (C::AlreadyExists, E::AlreadyExists, None, ""),
            Self::LastAdmin => (C::FailedPrecondition, E::LastAdmin, None, "last_admin"),
            Self::BuiltinRole => (
                C::FailedPrecondition,
                E::BuiltinRole,
                None,
                "builtin_role_immutable",
            ),
            Self::Escalation => (C::PermissionDenied, E::RoleEscalation, None, "escalation"),
            Self::LedgerBacklog => (
                C::Unavailable,
                E::LedgerUnavailable,
                Some(2),
                "ledger_backlog",
            ),
            Self::RoleInUse(_) => (C::FailedPrecondition, E::Internal, None, "role_in_use"),
            Self::Precondition(reason) => (C::FailedPrecondition, E::Internal, None, reason),
            Self::Invalid { reason, .. } => (C::InvalidArgument, E::InvalidRequest, None, reason),
            Self::NotWired => (C::Unavailable, E::Internal, None, "identity_not_wired"),
        }
    }

    /// The field violation of an `Invalid`.
    pub(crate) fn violations(&self) -> Vec<FieldViolation> {
        match self {
            Self::Invalid { field, reason } => vec![FieldViolation {
                field: (*field).to_owned(),
                description: (*reason).to_owned(),
            }],
            _ => Vec::new(),
        }
    }
}

fn precondition_message(reason: &str) -> &'static str {
    match reason {
        "not_a_service_account" => "tokens are issued to service accounts only",
        "principal_disabled" => "the principal is disabled",
        "token_limit" => "the service account already has 10 active tokens",
        "oidc_user_required" => "only a signed-in OIDC user can link a Slack account",
        "binding_limit" => "the binding limit is reached",
        "role_limit" => "the custom role limit is reached",
        _ => "the change is not possible in the current state",
    }
}

/// A service refusal as the API answers it. Any store failure but a busy store or a page token
/// the store refuses is `INTERNAL` (ENF-011).
pub fn from_service(e: ServiceError) -> ApiError {
    let r = match e {
        ServiceError::NotFound => return ApiError::NotFound,
        ServiceError::Store(StoreError::Busy) => return ApiError::StoreBusy,
        ServiceError::Store(StoreError::Constraint("page_token")) => {
            return ApiError::PageTokenInvalid;
        }
        ServiceError::Store(_) => return ApiError::Internal,
        ServiceError::Unavailable => return ApiError::Authn(AuthnError::Unavailable),
        ServiceError::Invalid { field, reason } => IdentityRefusal::Invalid { field, reason },
        ServiceError::AlreadyExists => IdentityRefusal::AlreadyExists,
        ServiceError::LastAdmin => IdentityRefusal::LastAdmin,
        ServiceError::Escalation => IdentityRefusal::Escalation,
        ServiceError::BuiltinRole => IdentityRefusal::BuiltinRole,
        ServiceError::RoleInUse(ids) => IdentityRefusal::RoleInUse(ids),
        ServiceError::Precondition(reason) => IdentityRefusal::Precondition(reason),
        ServiceError::LedgerBacklog => IdentityRefusal::LedgerBacklog,
    };
    ApiError::Identity(r)
}

const fn kind(k: PrincipalKind) -> pb::PrincipalKind {
    match k {
        PrincipalKind::User => pb::PrincipalKind::User,
        PrincipalKind::LocalUser => pb::PrincipalKind::LocalUser,
        PrincipalKind::ServiceAccount => pb::PrincipalKind::ServiceAccount,
    }
}

/// A principal; `slack` is its linked Slack user, if any. The issuer is the stored URL.
pub fn principal(p: &Principal, slack: Option<&SlackUserId>) -> pb::Principal {
    pb::Principal {
        local_username: String::new(),

        id: p.id.to_string(),
        kind: kind(p.kind).into(),
        display: p.display.clone(),
        oidc_issuer: p
            .oidc_iss
            .as_ref()
            .map(|i| i.as_str().to_owned())
            .unwrap_or_default(),
        oidc_subject: p.oidc_sub.clone().unwrap_or_default(),
        slack_user_id: slack.map(|s| s.as_str().to_owned()).unwrap_or_default(),
        created_time: Some(ts(p.created_at)),
        disabled: p.disabled_at.is_some(),
        name: p
            .name
            .as_ref()
            .map(|n| n.as_str().to_owned())
            .unwrap_or_default(),
        last_seen_time: p.last_seen_at.map(ts),
        placeholder: p.placeholder,
    }
}

/// A token by its public prefix; the row has no verifier, and nothing here a secret (API-002).
pub fn token(t: &TokenInfo) -> pb::TokenInfo {
    pb::TokenInfo {
        id: t.id.to_string(),
        principal_id: t.principal_id.to_string(),
        prefix: format!("arc_pat_{}", t.prefix),
        description: t.description.clone(),
        created_time: Some(ts(t.created_at)),
        expires_time: Some(ts(t.expires_at)),
        revoked_time: t.revoked_at.map(ts),
    }
}

/// A role, its permissions in stored order.
pub fn role(r: &Role) -> pb::Role {
    pb::Role {
        name: r.name.as_str().to_owned(),
        permissions: r.permissions.iter().map(ToString::to_string).collect(),
        builtin: r.builtin,
        description: r.description.clone(),
    }
}

/// A binding; a group names its issuer by `issuer_name` (the configured name, or the stored URL
/// once that issuer is removed), RBAC-010.
pub fn binding(
    b: &Binding,
    stale: bool,
    issuer_name: &dyn Fn(&IssuerUrl) -> String,
) -> pb::RoleBinding {
    let kind = match &b.subject {
        BindingSubject::Principal {
            id,
            kind: PrincipalKind::User | PrincipalKind::LocalUser,
        } => Kind::UserId(id.to_string()),
        BindingSubject::Principal {
            id,
            kind: PrincipalKind::ServiceAccount,
        } => Kind::ServiceAccountId(id.to_string()),
        BindingSubject::Group(g) => Kind::Group(pb::GroupRef {
            issuer_name: issuer_name(&g.issuer),
            name: g.name.clone(),
        }),
    };
    pb::RoleBinding {
        id: b.id.to_string(),
        role: b.role.as_str().to_owned(),
        scope: b.scope.to_string(),
        subject: Some(pb::Subject { kind: Some(kind) }),
        stale,
        created_time: Some(ts(b.created_at)),
        created_by: b.created_by.as_str().to_owned(),
    }
}

/// `WhoAmI`'s answer; break-glass has no principal (M07e decision 4). `stale` says which
/// bindings name a deleted project, as `ListRoleBindings` shows them.
pub fn who_am_i(
    w: &WhoAmI,
    caller: &Caller,
    slack: Option<&SlackUserId>,
    stale: &dyn Fn(&BindingId) -> bool,
    issuer_name: &dyn Fn(&IssuerUrl) -> String,
) -> pb::WhoAmIResponse {
    pb::WhoAmIResponse {
        principal: w.principal.as_ref().map(|p| principal(p, slack)),
        bindings: w
            .bindings
            .iter()
            .map(|b| binding(b, stale(&b.id), issuer_name))
            .collect(),
        groups: w
            .groups
            .iter()
            .map(|g| pb::GroupRef {
                issuer_name: issuer_name(&g.issuer),
                name: g.name.clone(),
            })
            .collect(),
        effective_permissions: w
            .effective
            .iter()
            .map(|(p, s)| pb::EffectivePermission {
                permission: p.to_string(),
                scope: s.to_string(),
            })
            .collect(),
        credential_expires_time: caller.credential_expires_at.map(ts),
    }
}

fn invalid(field: &'static str, reason: &'static str) -> ApiError {
    ApiError::Identity(IdentityRefusal::Invalid { field, reason })
}

/// A binding's subject as the service takes it; a missing subject is `invalid_subject`.
pub fn subject_input(s: Option<&pb::Subject>) -> Result<SubjectInput, ApiError> {
    let kind = s.and_then(|s| s.kind.as_ref());
    Ok(match kind {
        None => return Err(invalid("binding.subject", "invalid_subject")),
        Some(Kind::UserId(id)) => SubjectInput::User(parse_id("binding.subject.user_id", id)?),
        Some(Kind::ServiceAccountId(id)) => {
            SubjectInput::ServiceAccount(parse_id("binding.subject.service_account_id", id)?)
        }
        Some(Kind::Oidc(o)) => SubjectInput::Oidc {
            issuer_name: o.issuer_name.clone(),
            subject: o.subject.clone(),
        },
        Some(Kind::Group(g)) => SubjectInput::Group {
            issuer_name: g.issuer_name.clone(),
            name: g.name.clone(),
        },
    })
}

/// A binding scope, `global` | `project:<id>`.
pub fn scope(s: &str) -> Result<Scope, ApiError> {
    s.parse()
        .map_err(|_| ApiError::invalid("binding.scope", "must be global or project:<id>"))
}

/// `IssueToken`'s lifetime: absent is the service's 90-day default; a negative or sub-second
/// value is `invalid_ttl` (the service checks 1 h – 365 d).
pub fn ttl(d: Option<&prost_types::Duration>) -> Result<Option<Duration>, ApiError> {
    let Some(d) = d else { return Ok(None) };
    match u64::try_from(d.seconds) {
        Ok(secs) if d.nanos == 0 => Ok(Some(Duration::from_secs(secs))),
        _ => Err(invalid("ttl", "invalid_ttl")),
    }
}
