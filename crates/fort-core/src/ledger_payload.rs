//! Entry kinds and payloads: exactly the catalogue of design/04 §2.3 at entry `v = 1`,
//! `payload_version = 1` unless the catalogue says otherwise (R43, R52, R59; LED-009): the two
//! tool-secret kinds are at version 2, and their version 1 is still read
//! ([`EntryBody::payload_version`]).
//!
//! Every payload rejects unknown fields; optional fields are omitted when absent and a `null` is
//! refused (design/04 §2.1); every `Ts` is RFC 3339 with milliseconds ([`crate::ledger::ts`]);
//! every integer fits an IEEE double exactly ([`crate::ledger::U53`], [`crate::ledger::I53`]).
//! Field meanings are design/04 §2.3's tables; the per-field docs below point there. Free-text
//! caps (512 characters unless stated) are applied by the writer (M06a), not by these types, so
//! an agent-supplied string never makes a decision unrecordable.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::InvalidValue;
use crate::mcp::ServerRef;

mod approvals;
mod evidence;
mod gate;
mod identity;
mod preapproval;
mod providers;
mod reconciler;
mod runtime;
mod system;
mod tools;

pub use approvals::*;
pub use evidence::*;
pub use gate::*;
pub use identity::*;
pub use preapproval::*;
pub use providers::*;
pub use reconciler::*;
pub use runtime::*;
pub use system::*;
pub use tools::*;

/// The payload schema version of every kind the catalogue doesn't say otherwise of (R51).
pub const PAYLOAD_VERSION: u16 = 1;

/// Deserialises a present optional value; `null` is refused (absent fields take `default`).
pub(crate) fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

/// The JSON literal `true`: a flag that is set or omitted, never `false` (`?: true` in §2.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct True;

impl Serialize for True {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bool(true)
    }
}

impl<'de> Deserialize<'de> for True {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if bool::deserialize(d)? {
            Ok(Self)
        } else {
            Err(serde::de::Error::custom("must be true or omitted"))
        }
    }
}

/// A tool call's arguments as the ledger records them: a JSON object whose integers all fit an
/// IEEE double exactly (RFC 8785 writes numbers as doubles, so a larger integer would be sealed
/// rounded). A call it cannot hold is unrecordable, and the gate denies it (fail closed). Its
/// identity is its JCS bytes: an integral double such as `1.0` reads back as the integer `1`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "serde_json::Value", into = "serde_json::Value")]
pub struct CallArguments(serde_json::Value);

/// Tool arguments stay out of logs (SEC-002).
impl fmt::Debug for CallArguments {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CallArguments([redacted])")
    }
}

impl CallArguments {
    /// Validates `v`.
    pub fn new(v: serde_json::Value) -> Result<Self, InvalidValue> {
        if v.is_object() && json_safe(&v) {
            Ok(Self(v))
        } else {
            Err(InvalidValue::new(
                "CallArguments",
                "must be a JSON object, nested at most 64 deep, whose numbers are below 2^53",
            ))
        }
    }

    /// The arguments.
    pub fn as_value(&self) -> &serde_json::Value {
        &self.0
    }
}

impl TryFrom<serde_json::Value> for CallArguments {
    type Error = InvalidValue;

    fn try_from(v: serde_json::Value) -> Result<Self, Self::Error> {
        Self::new(v)
    }
}

impl From<CallArguments> for serde_json::Value {
    fn from(a: CallArguments) -> Self {
        a.0
    }
}

/// How deep `arguments` may nest: the gate's parse limit (design/02 `ParseLimits`), well inside
/// the JSON parser's own 128-level limit for the whole entry, so a sealed entry always reads back.
const MAX_ARGUMENT_DEPTH: usize = 64;

/// True if every number in `v` is below `2^53` in magnitude (integer or not: every double that
/// large is an integer, which RFC 8785 writes as integer text that would no longer fit) and `v`
/// nests at most [`MAX_ARGUMENT_DEPTH`] levels. Iterative, so no input can exhaust the stack.
fn json_safe(v: &serde_json::Value) -> bool {
    use serde_json::Value;
    const LIMIT: f64 = 9_007_199_254_740_992.0;
    let mut todo = vec![(v, 0usize)];
    while let Some((v, depth)) = todo.pop() {
        if depth > MAX_ARGUMENT_DEPTH {
            return false;
        }
        match v {
            Value::Number(n) => {
                let fits = n.as_f64().is_some_and(|f| f.is_finite() && f.abs() < LIMIT)
                    && n.as_u64().is_none_or(|u| u <= crate::ledger::U53::MAX)
                    && n.as_i64().is_none_or(|i| i >= -crate::ledger::I53::MAX);
                if !fits {
                    return false;
                }
            }
            Value::Array(items) => todo.extend(items.iter().map(|c| (c, depth + 1))),
            Value::Object(map) => todo.extend(map.values().map(|c| (c, depth + 1))),
            Value::Null | Value::Bool(_) | Value::String(_) => {}
        }
    }
    true
}

/// Declares a payload struct: serde, `deny_unknown_fields`, every field public. `name?: T`
/// declares an optional field (`Option<T>`, omitted when absent, `null` refused), as design/04
/// §2.3 writes it; an optional field with its own `with` adapter is written out in full.
/// Fields without their own doc point to the catalogue.
macro_rules! payload {
    ($(#[$m:meta])* $name:ident { $($body:tt)* }) => {
        $crate::ledger_payload::payload!(@munch [$(#[$m])* $name] [] $($body)*);
    };
    (@munch $head:tt [$($out:tt)*] $(#[$f:meta])* $field:ident ?: $ty:ty, $($rest:tt)*) => {
        $crate::ledger_payload::payload!(@munch $head [$($out)*
            #[doc = concat!("`", stringify!($field), "?` (design/04 §2.3).")]
            $(#[$f])*
            #[serde(
                default,
                skip_serializing_if = "Option::is_none",
                deserialize_with = "crate::ledger_payload::present"
            )]
            pub $field: Option<$ty>,
        ] $($rest)*);
    };
    (@munch $head:tt [$($out:tt)*] $(#[$f:meta])* $field:ident : $ty:ty, $($rest:tt)*) => {
        $crate::ledger_payload::payload!(@munch $head [$($out)*
            #[doc = concat!("`", stringify!($field), "` (design/04 §2.3).")]
            $(#[$f])*
            pub $field: $ty,
        ] $($rest)*);
    };
    (@munch [$(#[$m:meta])* $name:ident] [$($out:tt)*]) => {
        $(#[$m])*
        #[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name { $($out)* }
    };
}
pub(crate) use payload;

/// Declares a payload enum of fixed strings, e.g. `"post" | "get_stream"`.
macro_rules! literal_enum {
    ($(#[$m:meta])* $name:ident { $($variant:ident => $text:literal,)+ }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
        pub enum $name {
            $(#[doc = concat!("`", $text, "`")] #[serde(rename = $text)] $variant,)+
        }

        impl $name {
            /// The text form.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
        }
    };
}
pub(crate) use literal_enum;

/// Declares `EntryKind` and `EntryBody` from one list, so they cannot drift apart.
macro_rules! catalogue {
    ($($variant:ident($payload:ty) => $kind:literal,)+) => {
        /// Every entry kind of design/04 §2.3; the verifier rejects any other (LED-009).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub enum EntryKind {
            $(#[doc = concat!("`", $kind, "`")] #[serde(rename = $kind)] $variant,)+
        }

        impl EntryKind {
            /// Every kind, in catalogue order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// The kind's name.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $kind,)+
                }
            }
        }

        impl FromStr for EntryKind {
            type Err = InvalidValue;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($kind => Ok(Self::$variant),)+
                    _ => Err(InvalidValue::new("EntryKind", "not a v0 entry kind")),
                }
            }
        }

        /// One entry's kind and payload; JSON `{"kind": …, "payload": {…}}`.
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(tag = "kind", content = "payload", deny_unknown_fields)]
        pub enum EntryBody {
            $(#[doc = concat!("`", $kind, "`")] #[serde(rename = $kind)] $variant($payload),)+
        }

        impl EntryBody {
            /// The body's kind.
            pub const fn kind(&self) -> EntryKind {
                match self {
                    $(Self::$variant(_) => EntryKind::$variant,)+
                }
            }
        }
    };
}

catalogue! {
    // Agent stream: gate (design/02).
    ToolCallDecided(McpDecision) => "tool_call_decided",
    McpDecided(McpDecision) => "mcp_decided",
    GateOverload(GateOverload) => "gate_overload",
    // Agent stream: approvals, grants, stops (design/03); stops also on `system`.
    ApprovalOpened(ApprovalOpened) => "approval_opened",
    StepUpStarted(StepUpStarted) => "step_up_started",
    StepUpFailed(StepUpFailed) => "step_up_failed",
    ApprovalDecided(ApprovalDecided) => "approval_decided",
    ApprovalDecisionRecorded(ApprovalDecisionRecorded) => "approval_decision_recorded",
    ApprovalDecisionVoided(ApprovalDecisionVoided) => "approval_decision_voided",
    ApprovalExpired(ApprovalExpired) => "approval_expired",
    ApprovalRefused(ApprovalRefused) => "approval_refused",
    GrantCreated(GrantCreated) => "grant_created",
    GrantRevoked(GrantRevoked) => "grant_revoked",
    GrantExpired(GrantExpired) => "grant_expired",
    StopApplied(StopApplied) => "stop_applied",
    StopReleased(StopReleased) => "stop_released",
    // Agent stream: relay (design/10).
    ToolCallResult(ToolCallResult) => "tool_call_result",
    // Agent stream: reconciler (design/06).
    AgentDesired(AgentDesired) => "agent_desired",
    DeployRequested(DeployRequested) => "deploy_requested",
    RuntimeWriteRequested(RuntimeWriteRequested) => "runtime_write_requested",
    Deployed(Deployed) => "deployed",
    DeployFailed(DeployFailed) => "deploy_failed",
    PolicyUpdateRequested(PolicyUpdateRequested) => "policy_update_requested",
    PolicyUpdated(PolicyUpdated) => "policy_updated",
    PolicyUpdateFailed(PolicyUpdateFailed) => "policy_update_failed",
    RedeployRequested(RedeployRequested) => "redeploy_requested",
    AgentRemovalRequested(AgentRemovalRequested) => "agent_removal_requested",
    SandboxDeleted(SandboxDeleted) => "sandbox_deleted",
    AgentDeleted(AgentDeleted) => "agent_deleted",
    AgentRestarted(AgentRestarted) => "agent_restarted",
    AgentCrashLoop(AgentCrashLoop) => "agent_crash_loop",
    SandboxLost(SandboxLost) => "sandbox_lost",
    SandboxRestartAfterGateway(SandboxRestartAfterGateway) => "sandbox_restart_after_gateway",
    AgentCompleted(AgentCompleted) => "agent_completed",
    AgentStopRequested(AgentStopRequested) => "agent_stop_requested",
    AgentStopped(AgentStopped) => "agent_stopped",
    AgentStartRequested(AgentStartRequested) => "agent_start_requested",
    StopViolationCorrected(StopViolationCorrected) => "stop_violation_corrected",
    RuntimeUngovernedStop(RuntimeUngovernedStop) => "runtime_ungoverned_stop",
    SandboxAdopted(SandboxAdopted) => "sandbox_adopted",
    DriftDetected(DriftDetected) => "drift_detected",
    DriftCorrected(DriftCorrected) => "drift_corrected",
    // Agent stream (or `system` when unattributable): interceptor post-commit (design/07).
    RuntimeSandboxCommitted(RuntimeSandboxCommitted) => "runtime_sandbox_committed",
    RuntimeSandboxDeleteCommitted(RuntimeSandboxDeleteCommitted) => "runtime_sandbox_delete_committed",
    RuntimePolicyCommitted(RuntimePolicyCommitted) => "runtime_policy_committed",
    // Agent and gateway streams: evidence (design/04 §2.4, §2.5).
    Ocsf(OcsfPayload) => "ocsf",
    Loss(LossPayload) => "loss",
    // Tool-server stream (design/10).
    ToolServerDeployed(ToolServerDeployed) => "tool_server_deployed",
    ToolServerRestarted(ToolServerRestarted) => "tool_server_restarted",
    ToolServerUnhealthy(ToolServerUnhealthy) => "tool_server_unhealthy",
    ToolServerFailed(ToolServerFailed) => "tool_server_failed",
    ToolServerStopped(ToolServerStopped) => "tool_server_stopped",
    ToolSecretSet(ToolSecretSetBody) => "tool_secret_set",
    ToolSecretDeleted(ToolSecretDeletedBody) => "tool_secret_deleted",
    // `system` stream: daemon, policy, keys, ledger, probe.
    DaemonStart(DaemonStart) => "daemon_start",
    DaemonStop(DaemonStop) => "daemon_stop",
    BundleApplied(BundleAppliedBody) => "bundle_applied",
    BundlePreapproved(BundlePreapproved) => "bundle_preapproved",
    BundleRecompiled(BundleRecompiled) => "bundle_recompiled",
    KeyIntroduced(KeyIntroduced) => "key_introduced",
    KeyRetired(KeyRetired) => "key_retired",
    LedgerExported(LedgerExported) => "ledger_exported",
    LedgerRecovered(LedgerRecovered) => "ledger_recovered",
    LedgerHeadsAccepted(LedgerHeadsAccepted) => "ledger_heads_accepted",
    LedgerRollbackSuspected(LedgerRollbackSuspected) => "ledger_rollback_suspected",
    ClockAnomaly(ClockAnomaly) => "clock_anomaly",
    ProbeRun(ProbeRun) => "probe_run",
    ProbeCleanupFailed(ProbeCleanupFailed) => "probe_cleanup_failed",
    // `system` stream: identity and roles (design/05).
    IdentityChanged(IdentityChanged) => "identity_changed",
    RoleChanged(RoleChanged) => "role_changed",
    BreakGlassSession(BreakGlassSession) => "break_glass_session",
    AuthConfigLoaded(AuthConfigLoaded) => "auth_config_loaded",
    ApiAccessDenied(ApiAccessDenied) => "api_access_denied",
    // `system` stream: operator console (design/17 §6).
    ConsoleLogin(ConsoleLogin) => "console_login",
    ConsoleLocalLogin(ConsoleLocalLogin) => "console_local_login",
    ConsoleLogout(ConsoleLogout) => "console_logout",
    ConsoleListener(ConsoleListener) => "console_listener",
    // `system` stream: runtime and relay (design/06, design/07, design/10).
    RuntimeConnected(RuntimeConnected) => "runtime_connected",
    RuntimeDisconnected(RuntimeDisconnected) => "runtime_disconnected",
    RuntimeNotGoverned(RuntimeNotGoverned) => "runtime_not_governed",
    RuntimeDegraded(RuntimeDegraded) => "runtime_degraded",
    RuntimeRecovered(RuntimeRecovered) => "runtime_recovered",
    GlobalPolicyDetected(GlobalPolicyDetected) => "global_policy_detected",
    GlobalPolicyCleared(GlobalPolicyCleared) => "global_policy_cleared",
    ProjectCreated(ProjectCreated) => "project_created",
    ProjectReady(ProjectEvent) => "project_ready",
    ProjectDeleted(ProjectEvent) => "project_deleted",
    SandboxOrphaned(SandboxOrphaned) => "sandbox_orphaned",
    RuntimeWriteDenied(RuntimeWriteDenied) => "runtime_write_denied",
    RuntimeProviderCommitted(RuntimeProviderCommitted) => "runtime_provider_committed",
    RuntimeProfilesCommitted(RuntimeProfilesCommitted) => "runtime_profiles_committed",
    RuntimeUnattributedCommit(RuntimeUnattributedCommit) => "runtime_unattributed_commit",
    RuntimeValidateDenied(RuntimeValidateDenied) => "runtime_validate_denied",
    InterceptorObservationLost(InterceptorObservationLost) => "interceptor_observation_lost",
    RelayRejected(RelayRejected) => "relay_rejected",
    RelayUnavailable(RelayUnavailable) => "relay_unavailable",
    // `system` stream: providers (design/08).
    ProviderRegistered(ProviderRegistered) => "provider_registered",
    ProviderRegistrationFailed(ProviderRegistrationFailed) => "provider_registration_failed",
    ProviderRotated(ProviderRotated) => "provider_rotated",
    ProviderStatusChanged(ProviderStatusChanged) => "provider_status_changed",
    ProviderDeleted(ProviderDeleted) => "provider_deleted",
    // `system` stream: install and operations (design/11).
    InstallOverride(InstallOverride) => "install_override",
    SchemaMigrated(SchemaMigrated) => "schema_migrated",
    ConfigDrift(ConfigDrift) => "config_drift",
    Upgraded(Upgraded) => "upgraded",
    RolledBack(RolledBack) => "rolled_back",
    RestoredFromBackup(RestoredFromBackup) => "restored_from_backup",
    DiskLow(DiskLow) => "disk_low",
    DiskOk(DiskOk) => "disk_ok",
    // Every stream: retention (design/04 §3.8).
    Purge(PurgePayload) => "purge",
}

/// Names reserved for later features: never emitted in v0, rejected by the v0 verifier
/// (design/04 §2.3).
pub const RESERVED_KINDS: &[&str] = &[
    "model_call_decided",
    "a2a_call_decided",
    "a2a_inbound",
    "a2a_inbound_completed",
    "signal_raised",
    "limit_reserved",
    "limit_exceeded",
    "evidence_pack_sealed",
    "plugin_registered",
    "plugin_storage_failed",
    "plugin_storage_migrated",
    "plugin_data_purged",
    "store_migrated",
];

impl fmt::Display for EntryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl EntryKind {
    /// The payload version every new entry of this kind is written at: 2 for the tool-secret
    /// kinds (SPA-311) and `bundle_applied` (SPA-545), [`PAYLOAD_VERSION`] for every other.
    pub const fn current_payload_version(self) -> u16 {
        match self {
            Self::ToolSecretSet | Self::ToolSecretDeleted | Self::BundleApplied => 2,
            _ => PAYLOAD_VERSION,
        }
    }
}

impl EntryBody {
    /// The payload version of this body's shape, which an entry must carry as its
    /// `payload_version` (design/15 §3.3 f): a tool-secret or `bundle_applied` body says, every other kind is
    /// [`PAYLOAD_VERSION`].
    pub const fn payload_version(&self) -> u16 {
        match self {
            Self::ToolSecretSet(p) => p.payload_version(),
            Self::ToolSecretDeleted(p) => p.payload_version(),
            Self::BundleApplied(p) => p.payload_version(),
            _ => PAYLOAD_VERSION,
        }
    }
}

payload! {
    /// The `CanonicalCall` shape: exactly what the grant and call hashes cover (MCP-003).
    LedgerCall {
        server: ServerRef,
        tool: String,
        /// The tool arguments.
        arguments: CallArguments,
    }
}

payload! {
    /// The `Caller` shape: OpenShell's caller kind and certificate fingerprint (design/07).
    Caller {
        kind: String,
        fingerprint: String,
    }
}

#[cfg(test)]
#[path = "ledger_payload_tests.rs"]
mod tests;
