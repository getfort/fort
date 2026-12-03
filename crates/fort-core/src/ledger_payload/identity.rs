//! `system`-stream identity and role payloads (design/04 §2.3 "identity and roles"; design/05
//! §2.15, RBAC-006). `identity_changed` and `role_changed` carry a `change` value (R52); secrets,
//! token hashes and peppers are never included. The operator console's session and listener
//! kinds (design/17 §6) live here too.

use serde::{Deserialize, Serialize};

use crate::actor::ActorRef;
use crate::identity::{
    BindingId, IssuerName, IssuerUrl, Permission, PrincipalId, RoleName, Scope, ServiceAccountName,
    SlackTeamId, SlackUserId, TokenId, TokenPrefix,
};
use crate::ledger_payload::{literal_enum, payload};
use crate::time::TimestampMs;

/// `identity_changed` (actor Principal, or System for `bootstrap_admin_created`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum IdentityChanged {
    /// A root-provisioned local human account.
    LocalAccountCreated(LocalAccountCreated),
    /// A local credential or derived authority changed.
    LocalCredentialChanged(LocalCredentialChanged),
    /// Root recorded the person of a local account made before Fort kept one (SPA-636).
    LocalPersonAttested(LocalPersonAttested),
    /// `principal_created`.
    PrincipalCreated(PrincipalCreated),
    /// `principal_disabled`.
    PrincipalDisabled(PrincipalRef),
    /// `principal_enabled`.
    PrincipalEnabled(PrincipalEnabled),
    /// `service_account_created`.
    ServiceAccountCreated(ServiceAccountChange),
    /// `service_account_deleted`.
    ServiceAccountDeleted(ServiceAccountChange),
    /// `token_issued`.
    TokenIssued(TokenIssued),
    /// `token_revoked`.
    TokenRevoked(TokenRevoked),
    /// `slack_linked`.
    SlackLinked(SlackLink),
    /// `slack_unlinked`.
    SlackUnlinked(SlackLink),
    /// `bootstrap_admin_created` (`by: "break-glass:0"`).
    BootstrapAdminCreated(BootstrapAdminCreated),
    /// `break_glass_admin_issued`.
    BreakGlassAdminIssued(BreakGlassAdminIssued),
}

payload! {
    /// `principal_created`.
    PrincipalCreated {
        by: ActorRef,
        principal_id: PrincipalId,
        kind: PrincipalKindName,
        /// The issuer URL.
        oidc_issuer?: IssuerUrl,
        oidc_subject?: String,
        name?: String,
        display: String,
        via: PrincipalVia,
    }
}

literal_enum! {
    /// A principal's kind as the ledger names it.
    PrincipalKindName {
        Human => "human",
        ServiceAccount => "service_account",
    }
}

literal_enum! {
    /// How a principal came to exist.
    PrincipalVia {
        Jit => "jit",
        Placeholder => "placeholder",
        Api => "api",
    }
}

payload! {
    /// `principal_disabled`.
    PrincipalRef {
        by: ActorRef,
        principal_id: PrincipalId,
    }
}

payload! {
    /// `principal_enabled`.
    PrincipalEnabled {
        by: ActorRef,
        principal_id: PrincipalId,
        /// Roles bound to the target at that moment (RBAC-008).
        target_roles: Vec<RoleName>,
    }
}

payload! {
    /// `service_account_created` and `service_account_deleted`.
    ServiceAccountChange {
        by: ActorRef,
        principal_id: PrincipalId,
        name: ServiceAccountName,
        revoked_tokens: Vec<TokenId>,
        removed_bindings: Vec<BindingId>,
    }
}

payload! {
    /// `token_issued`.
    TokenIssued {
        by: ActorRef,
        token_id: TokenId,
        principal_id: PrincipalId,
        prefix: TokenPrefix,
        #[serde(with = "crate::ledger::ms")]
        expires_at_ms: TimestampMs,
        description: String,
        target_roles: Vec<RoleName>,
    }
}

payload! {
    /// `token_revoked`.
    TokenRevoked {
        by: ActorRef,
        token_id: TokenId,
        principal_id: PrincipalId,
        prefix: TokenPrefix,
    }
}

payload! {
    /// `slack_linked` and `slack_unlinked`.
    SlackLink {
        by: ActorRef,
        principal_id: PrincipalId,
        slack_team_id: SlackTeamId,
        slack_user_id: SlackUserId,
    }
}

payload! {
    /// `bootstrap_admin_created`.
    BootstrapAdminCreated {
        by: ActorRef,
        principal_id: PrincipalId,
        token_id: TokenId,
        #[serde(with = "crate::ledger::ms")]
        expires_at_ms: TimestampMs,
    }
}

payload! {
    /// `break_glass_admin_issued`.
    BreakGlassAdminIssued {
        by: ActorRef,
        principal_id: PrincipalId,
        token_id: TokenId,
        #[serde(with = "crate::ledger::ms")]
        expires_at_ms: TimestampMs,
        peer_uid: u32,
    }
}

/// `role_changed` (actor Principal).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum RoleChanged {
    /// `role_put`.
    RolePut(RolePut),
    /// `role_deleted`.
    RoleDeleted(RoleDeleted),
    /// `binding_added`.
    BindingAdded(BindingChange),
    /// `binding_removed`.
    BindingRemoved(BindingChange),
}

payload! {
    /// `role_put`.
    RolePut {
        by: ActorRef,
        name: RoleName,
        permissions: Vec<Permission>,
        previous_permissions?: Vec<Permission>,
    }
}

payload! {
    /// `role_deleted`.
    RoleDeleted {
        by: ActorRef,
        name: RoleName,
        previous_permissions: Vec<Permission>,
    }
}

payload! {
    /// `binding_added` and `binding_removed`.
    BindingChange {
        by: ActorRef,
        binding_id: BindingId,
        subject: SubjectRecord,
        role: RoleName,
        scope: Scope,
    }
}

/// The `SubjectRecord` shape: who a binding names (RBAC-010: groups carry their issuer URL).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SubjectRecord {
    /// A user principal.
    User {
        /// The principal.
        principal_id: PrincipalId,
    },
    /// A user by issuer and subject.
    Oidc {
        /// The issuer URL.
        issuer: IssuerUrl,
        /// The `sub` claim.
        subject: String,
    },
    /// An IdP group.
    Group {
        /// The issuer URL.
        issuer: IssuerUrl,
        /// The group name.
        name: String,
    },
    /// A service account.
    ServiceAccount {
        /// The principal.
        principal_id: PrincipalId,
    },
}

payload! {
    /// `break_glass_session` (actor Principal via the admin socket, AUTH-013).
    BreakGlassSession {
        uid: u32,
        gid: u32,
        pid: u32,
        exe?: String,
    }
}

payload! {
    /// `auth_config_loaded`.
    AuthConfigLoaded {
        issuers: Vec<IssuerRecord>,
    }
}

payload! {
    /// One configured OIDC issuer.
    IssuerRecord {
        name: IssuerName,
        issuer: IssuerUrl,
        client_id: String,
        audience: String,
        groups_claim: String,
    }
}

payload! {
    /// `api_access_denied`: individually for the first 10 per principal per minute, then one
    /// summary per minute (design/06 §2.6).
    ApiAccessDenied {
        principal_id?: PrincipalId,
        actor: ActorRef,
        rpc: String,
        permission: String,
        scope: String,
        count: u32,
    }
}

payload! {
    /// `console_login` (actor System, design/17 §6): a console session began. `session` is the
    /// first 8 lowercase hex characters of the session id's SHA-256; never a token or cookie.
    ConsoleLogin {
        principal: PrincipalId,
        issuer: IssuerName,
        session: String,
        peer_ip: String,
    }
}

payload! {
    /// `console_local_login` (actor System, design/18 §3): a local-password console session
    /// began. `session_ref` is the opaque local session id, never derived from the cookie or
    /// its hash; there is no issuer. No username, password, handle or verifier.
    ConsoleLocalLogin {
        principal: PrincipalId,
        credential_epoch: crate::ledger::U53,
        session_ref: crate::local_auth::LocalSessionId,
        peer_ip: String,
    }
}

payload! {
    /// `console_logout` (actor System, design/17 §6): a console session ended.
    ConsoleLogout {
        principal: PrincipalId,
        session: String,
        reason: ConsoleLogoutReason,
    }
}

literal_enum! {
    /// Why a console session ended.
    ConsoleLogoutReason {
        Logout => "logout",
        Idle => "idle",
        Max => "max",
        RefreshFailed => "refresh_failed",
        Rejected => "rejected",
        Evicted => "evicted",
    }
}

payload! {
    /// `console_listener` (actor System, design/17 §6): the console listener started or stopped.
    ConsoleListener {
        state: ConsoleListenerState,
        listen: String,
        tls: bool,
    }
}

literal_enum! {
    /// The console listener's new state.
    ConsoleListenerState {
        Started => "started",
        Stopped => "stopped",
    }
}

payload! {
    /// A named local human was provisioned; no verifier is included.
    LocalAccountCreated {
        by: ActorRef,
        principal_id: PrincipalId,
        username: crate::local_auth::LocalUsername,
        credential_epoch: crate::local_auth::CredentialEpoch,
        /// `LocalPerson::digest` of the person root named (SPA-636); absent when none was named.
        person_digest?: crate::ledger::Hash32,
    }
}
payload! {
    /// Root recorded the person of a local account: its digest, never the address (SPA-636).
    LocalPersonAttested {
        by: ActorRef,
        principal_id: PrincipalId,
        person_digest: crate::ledger::Hash32,
    }
}
payload! {
    /// A local credential state transition, without secret material.
    LocalCredentialChanged {
        by: ActorRef,
        principal_id: PrincipalId,
        credential_epoch: crate::local_auth::CredentialEpoch,
        reason: LocalCredentialChangeReason,
    }
}
literal_enum! {
    /// Audited local credential transitions.
    LocalCredentialChangeReason {
        DeliveryActivated => "delivery_activated",
        TemporaryConsumed => "temporary_consumed",
        PasswordSet => "password_set",
        PasswordChanged => "password_changed",
        ResetStaged => "reset_staged",
        Revoked => "revoked",
        Disabled => "disabled",
        Enabled => "enabled",
    }
}
