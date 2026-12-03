//! Interceptor-neutral types and the `ControlPlaneGuard` trait (design/07 §2.1).
//!
//! `fort-openshell::interceptor` converts OpenShell's interceptor calls into these views and asks
//! the guard (implemented in `fort-warden-gate::control_plane`); nothing here names an OpenShell
//! type (ARC-001). The guard fails closed: any error is a `Deny`.

use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;

use crate::runtime::OpId;
use crate::write_intent::WriteKind;

/// Who called the gateway, as the gateway authenticated them.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RuntimePrincipal {
    /// The `OU=operator` certificate holder (fortd itself when pinned, design/07 §3.5).
    Operator {
        /// The certificate subject.
        subject: String,
        /// Lowercase hex SHA-256 of the leaf certificate (DER).
        certificate_sha256: String,
    },
    /// A sandbox supervisor.
    Sandbox {
        /// The sandbox.
        sandbox_id: String,
    },
    /// A user of the gateway.
    User {
        /// The subject.
        subject: String,
        /// How they authenticated: `oidc`, `mtls`, `local_dev`, ….
        provider: String,
    },
    /// Another gateway replica.
    Peer {
        /// Its replica id.
        replica_id: String,
    },
    /// No identity.
    Anonymous,
    /// An identity this build does not know.
    Unknown,
}

/// A validate-phase operation (design/07 §3.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlPlaneOp {
    /// `CreateSandbox`.
    CreateSandbox(SandboxCreateView),
    /// `DeleteSandbox`.
    DeleteSandbox {
        /// The request's `request_id`, if it parsed.
        request_id: Option<OpId>,
        /// The workspace.
        workspace: String,
        /// The sandbox name.
        name: String,
    },
    /// `UpdateConfig`.
    UpdateConfig(ConfigWriteView),
    /// A provider or provider-profile write.
    ProviderWrite {
        /// Which write.
        kind: WriteKind,
        /// The request's `request_id`, if it parsed.
        request_id: Option<OpId>,
        /// The workspace (`""` for platform-scoped profile writes).
        workspace: String,
        /// Provider name or sorted profile ids joined by `,`.
        target: String,
    },
    /// A sandbox lifecycle RPC OpenShell v0.1.9 made interceptable (design/07 §3.4).
    SandboxLifecycle {
        /// Which.
        op: LifecycleOp,
        /// The request's `request_id`, if it parsed.
        request_id: Option<OpId>,
        /// The workspace.
        workspace: String,
        /// The sandbox name.
        name: String,
    },
    /// Policy analysis.
    PolicyAnalysis {
        /// The request carries policy proposals.
        has_proposals: bool,
    },
    /// A method Fort never allows.
    Forbidden {
        /// Which.
        method: ForbiddenMethod,
    },
    /// The request could not be read.
    Malformed {
        /// The RPC.
        method: String,
        /// What was wrong (fixed text, no request content).
        detail: &'static str,
    },
}

/// The parts of `CreateSandbox` the guard checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxCreateView {
    /// The request's `request_id`, if it parsed.
    pub request_id: Option<OpId>,
    /// The workspace.
    pub workspace: String,
    /// The sandbox name.
    pub name: String,
    /// Its labels.
    pub labels: BTreeMap<String, String>,
    /// Its annotations.
    pub annotations: BTreeMap<String, String>,
    /// The policy's shape; `None` when `spec.policy` is absent.
    pub policy: Option<PolicyShape>,
    /// The request uses a workload template.
    pub uses_workload_template: bool,
    /// Service exposures requested.
    pub service_exposures: u32,
    /// `await_main_process_attachment` is set.
    pub await_main_process_attachment: bool,
}

/// The middleware entries of a sandbox policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PolicyShape {
    /// Entries whose middleware is the configured Fort name.
    pub fort_middleware_entries: u32,
    /// Entries naming any other middleware.
    pub other_middleware_entries: u32,
    /// The Fort entry is `on_error: fail_open`.
    pub fort_entry_fail_open: bool,
}

/// The parts of `UpdateConfig` the guard checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigWriteView {
    /// The request's `request_id`, if it parsed.
    pub request_id: Option<OpId>,
    /// The workspace.
    pub workspace: String,
    /// The sandbox name.
    pub sandbox: String,
    /// The revision annotations.
    pub annotations: BTreeMap<String, String>,
    /// What it writes.
    pub shape: ConfigWriteShape,
}

/// What an `UpdateConfig` writes: exactly one of these. A request that sets more than one (for
/// example a policy and merge operations) is not squeezed into one shape: the translator reports
/// it as [`ControlPlaneOp::Malformed`], which the guard denies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigWriteShape {
    /// A sandbox policy.
    SandboxPolicy(PolicyShape),
    /// A global policy or setting.
    Global,
    /// Merge operations.
    MergeOperations,
    /// A setting.
    Setting {
        /// Its key.
        key: String,
        /// `proposal_approval_mode == "auto"`.
        auto_approval: bool,
    },
    /// A setting deletion.
    DeleteSetting,
    /// Nothing.
    Empty,
}

/// A sandbox lifecycle operation. Only `Start` is bound on the interceptor; `Stop` stays
/// unbound so the stop switch never depends on it (owner decision `1A` on #442, ICP-007's
/// exception), and the guard refuses one that reaches it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LifecycleOp {
    /// `StartSandbox`.
    Start,
    /// `StopSandbox`.
    Stop,
}

/// Declares the methods the guard always refuses, with their `snake_case` names.
macro_rules! forbidden_methods {
    ($($variant:ident => $text:literal,)+) => {
        /// A gateway method Fort never allows (design/07 §3.4).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ForbiddenMethod {
            $(#[doc = concat!("`", $text, "`")] $variant,)+
        }

        impl ForbiddenMethod {
            /// Every forbidden method.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// The `snake_case` name.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
        }
    };
}

forbidden_methods! {
    AttachSandboxProvider => "attach_sandbox_provider",
    DetachSandboxProvider => "detach_sandbox_provider",
    CreateSshSession => "create_ssh_session",
    ExposeService => "expose_service",
    DeleteService => "delete_service",
    RevokeSshSession => "revoke_ssh_session",
    ApproveDraftChunk => "approve_draft_chunk",
    RejectDraftChunk => "reject_draft_chunk",
    ApproveAllDraftChunks => "approve_all_draft_chunks",
    EditDraftChunk => "edit_draft_chunk",
    UndoDraftChunk => "undo_draft_chunk",
    ClearDraftChunks => "clear_draft_chunks",
    SuspendSandbox => "suspend_sandbox",
    ResumeSandbox => "resume_sandbox",
    UpdateSandbox => "update_sandbox",
}

/// The guard's verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[must_use]
pub enum GuardDecision {
    /// Admit.
    Allow,
    /// Refuse.
    Deny {
        /// Why.
        reason: GuardReason,
    },
}

/// Declares the guard's fixed refusal reasons with their stable codes.
macro_rules! guard_reasons {
    ($($(#[$doc:meta])* $variant:ident => $text:literal,)+) => {
        /// Why the guard refused. [`GuardReason::code`] is the stable `snake_case` code sent to
        /// the gateway and the ledger.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum GuardReason {
            /// `forbidden_<method>`.
            Forbidden(ForbiddenMethod),
            $($(#[$doc])* $variant,)+
        }

        impl GuardReason {
            /// The stable code.
            pub fn code(self) -> String {
                match self {
                    Self::Forbidden(m) => format!("forbidden_{}", m.as_str()),
                    $(Self::$variant => $text.to_owned(),)+
                }
            }
        }
    };
}

guard_reasons! {
    /// The caller is not fortd.
    CallerNotFortd => "caller_not_fortd",
    /// The operator certificate is not the pinned one.
    OperatorNotPinned => "operator_not_pinned",
    /// The write has no `request_id`.
    RequestIdRequired => "request_id_required",
    /// No matching write intent.
    NoWriteIntent => "no_write_intent",
    /// Global policies are forbidden.
    GlobalPolicyForbidden => "global_policy_forbidden",
    /// Auto-approval of proposals is forbidden.
    AutoApprovalForbidden => "auto_approval_forbidden",
    /// Settings writes are forbidden.
    SettingsForbidden => "settings_forbidden",
    /// Merge operations are forbidden.
    MergeOperationsForbidden => "merge_operations_forbidden",
    /// Supervisor policy sync is forbidden.
    SandboxPolicySyncForbidden => "sandbox_policy_sync_forbidden",
    /// Policy proposals are forbidden.
    PolicyProposalsForbidden => "policy_proposals_forbidden",
    /// Policy analysis needs a sandbox.
    AnalysisRequiresSandbox => "analysis_requires_sandbox",
    /// The middleware binding is missing, duplicated or fail-open.
    MiddlewareBindingInvalid => "middleware_binding_invalid",
    /// Workload templates are forbidden.
    WorkloadTemplateForbidden => "workload_template_forbidden",
    /// Service exposure is forbidden.
    ServiceExposureForbidden => "service_exposure_forbidden",
    /// Awaiting main-process attachment is forbidden.
    AttachmentForbidden => "await_attachment_forbidden",
    /// A Fort-managed label is missing.
    ManagedLabelMissing => "managed_label_missing",
    /// The sandbox has no policy.
    PolicyMissing => "policy_missing",
    /// The operation could not be read.
    MalformedOperation => "malformed_operation",
    /// The guard ran out of time.
    GuardTimeout => "guard_timeout",
    /// An internal error.
    Internal => "internal_error",
}

impl fmt::Display for GuardReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.code())
    }
}

/// A post-commit observation (design/07 §3.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommittedOp {
    /// A sandbox was created.
    SandboxCreated {
        /// Its id.
        sandbox_id: String,
        /// Its name.
        name: String,
        /// Its workspace.
        workspace: String,
        /// Its labels.
        labels: BTreeMap<String, String>,
        /// Its annotations.
        annotations: BTreeMap<String, String>,
    },
    /// A sandbox was deleted.
    SandboxDeleted {
        /// Its id.
        sandbox_id: String,
        /// The gateway's outcome.
        outcome: String,
    },
    /// A policy revision was committed.
    PolicyCommitted {
        /// The revision.
        version: u32,
        /// OpenShell's policy hash.
        policy_hash: String,
        /// The settings revision.
        settings_revision: u64,
        /// The revision annotations.
        annotations: BTreeMap<String, String>,
    },
    /// A provider write was committed.
    ProviderCommitted {
        /// Which write.
        kind: WriteKind,
        /// The workspace.
        workspace: String,
        /// The provider name.
        name: String,
        /// The provider type.
        provider_type: String,
        /// The gateway's mutation id.
        mutation_id: String,
    },
    /// A profile write was committed.
    ProfilesCommitted {
        /// Which write.
        kind: WriteKind,
        /// The profile ids.
        ids: Vec<String>,
    },
    /// A method this build does not know.
    Unknown {
        /// The RPC.
        method: String,
    },
}

/// Warden's decision point for gateway control-plane writes (design/07 §2.1).
#[async_trait]
pub trait ControlPlaneGuard: Send + Sync {
    /// Validate phase: pure in-memory work (no store, no network), budget 100 ms; fails closed.
    async fn check(&self, op: ControlPlaneOp, caller: RuntimePrincipal) -> GuardDecision;
    /// Post-commit phase: records to the ledger through `DecisionSink::try_record`, never
    /// blocking on it.
    async fn committed(&self, op: CommittedOp, caller: RuntimePrincipal);
}

#[cfg(test)]
#[path = "control_plane_tests.rs"]
mod tests;
