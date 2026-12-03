//! The validate-phase table (design/07 §3.4; ICP-001, ICP-002, ICP-004, ICP-006, ICP-009): a
//! pure function of the op, the caller, the pins and the intents. Checks run caller, then shape,
//! then intent, so only a write that is otherwise allowed consumes its intent.

use std::collections::{BTreeMap, BTreeSet};

use fort_core::control_plane::{
    ConfigWriteShape, ConfigWriteView, ControlPlaneOp, ForbiddenMethod, GuardDecision, GuardReason,
    LifecycleOp, PolicyShape, RuntimePrincipal, SandboxCreateView,
};
use fort_core::runtime::OpId;
use fort_core::write_intent::{WriteIntent, WriteIntents, WriteKind};

/// The `annotations` key carrying the intent fingerprint.
const INTENT_HASH: &str = "fort.io/intent-hash";

/// The RPCs Fort binds at OpenShell v0.1.9 (design/07 §3.4): every interceptable one but
/// `StopSandbox` (owner decision `1A` on #442), for denial records.
const INTERCEPTABLE: [&str; 29] = [
    "CreateSandbox",
    "AttachSandboxProvider",
    "DetachSandboxProvider",
    "DeleteSandbox",
    "StartSandbox",
    "SuspendSandbox",
    "ResumeSandbox",
    "CreateSshSession",
    "ExposeService",
    "DeleteService",
    "RevokeSshSession",
    "CreateProvider",
    "ImportProviderProfiles",
    "UpdateProviderProfiles",
    "UpdateProvider",
    "ConfigureProviderRefresh",
    "RotateProviderCredential",
    "DeleteProviderRefresh",
    "DeleteProvider",
    "DeleteProviderProfile",
    "UpdateConfig",
    "SubmitPolicyAnalysis",
    "ApproveDraftChunk",
    "RejectDraftChunk",
    "ApproveAllDraftChunks",
    "EditDraftChunk",
    "UndoDraftChunk",
    "ClearDraftChunks",
    "UpdateSandbox",
];

/// A write the guard allowed whose post-commit carries no op id of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum AllowedWrite {
    /// `DeleteSandbox`.
    Delete {
        workspace: String,
        name: String,
        op: OpId,
        /// The id its intent named; `""` when the adapter did not know it (SPA-619).
        sandbox_id: String,
    },
    /// A sandbox-policy `UpdateConfig`.
    Policy {
        workspace: String,
        sandbox: String,
        op: OpId,
    },
}

/// The decision, and what an allowed delete or policy write was.
pub(super) struct Verdict {
    pub(super) decision: GuardDecision,
    pub(super) allowed: Option<AllowedWrite>,
}

type Checked = Result<Option<AllowedWrite>, GuardReason>;

/// The verdict on `op` from `caller`.
pub(super) fn decide(
    pinned: &BTreeSet<String>,
    intents: &WriteIntents,
    op: &ControlPlaneOp,
    caller: &RuntimePrincipal,
) -> Verdict {
    let checked = check(pinned, intents, op, caller);
    match checked {
        Ok(allowed) => Verdict {
            decision: GuardDecision::Allow,
            allowed,
        },
        Err(reason) => Verdict {
            decision: GuardDecision::Deny { reason },
            allowed: None,
        },
    }
}

fn check(
    pinned: &BTreeSet<String>,
    intents: &WriteIntents,
    op: &ControlPlaneOp,
    caller: &RuntimePrincipal,
) -> Checked {
    let fortd = || operator(caller, pinned);
    match op {
        ControlPlaneOp::Forbidden { method } => Err(GuardReason::Forbidden(*method)),
        // Stop is never bound (the stop switch must not depend on the interceptor, owner
        // decision `1A` on #442), so one reaching the guard is unexpected input.
        ControlPlaneOp::Malformed { .. }
        | ControlPlaneOp::SandboxLifecycle {
            op: LifecycleOp::Stop,
            ..
        } => Err(GuardReason::MalformedOperation),
        ControlPlaneOp::PolicyAnalysis { has_proposals } => match caller {
            _ if *has_proposals => Err(GuardReason::PolicyProposalsForbidden),
            RuntimePrincipal::Sandbox { .. } => Ok(None),
            _ => Err(GuardReason::AnalysisRequiresSandbox),
        },
        ControlPlaneOp::CreateSandbox(v) => {
            fortd()?;
            let id = request_id(v.request_id)?;
            create_shape(v)?;
            let fp = annotation(&v.annotations);
            consume(
                intents,
                WriteKind::CreateSandbox,
                id,
                &v.workspace,
                &v.name,
                fp,
            )?;
            Ok(None)
        }
        ControlPlaneOp::DeleteSandbox {
            request_id: rid,
            workspace,
            name,
        } => fortd().and_then(|()| delete(intents, *rid, workspace, name)),
        ControlPlaneOp::UpdateConfig(v) => update_config(pinned, intents, v, caller),
        // Only Start is bound: fortd's write with its intent (ICP-001, ICP-004).
        ControlPlaneOp::SandboxLifecycle {
            op: LifecycleOp::Start,
            request_id: rid,
            workspace,
            name,
        } => {
            fortd()?;
            let id = request_id(*rid)?;
            consume(intents, WriteKind::StartSandbox, id, workspace, name, "")?;
            Ok(None)
        }
        ControlPlaneOp::ProviderWrite {
            kind,
            request_id: rid,
            workspace,
            target,
        } => {
            provider_kind(*kind)?;
            fortd()?;
            let id = request_id(*rid)?;
            consume(intents, *kind, id, workspace, target, "")?;
            Ok(None)
        }
    }
}

/// `DeleteSandbox` from fortd: its intent, and what the post-commit needs to attribute it.
fn delete(intents: &WriteIntents, rid: Option<OpId>, workspace: &str, name: &str) -> Checked {
    let id = request_id(rid)?;
    let intent = consume(intents, WriteKind::DeleteSandbox, id, workspace, name, "")?;
    Ok(Some(AllowedWrite::Delete {
        workspace: workspace.to_owned(),
        name: name.to_owned(),
        op: id,
        sandbox_id: intent.sandbox_id,
    }))
}

/// A provider write's kind. A sandbox kind here would spend a sandbox write's intent without its
/// checks. The match is exhaustive so a new kind is decided here, never let through by default.
const fn provider_kind(kind: WriteKind) -> Result<(), GuardReason> {
    match kind {
        WriteKind::CreateSandbox
        | WriteKind::DeleteSandbox
        | WriteKind::UpdatePolicy
        | WriteKind::StartSandbox => Err(GuardReason::MalformedOperation),
        WriteKind::CreateProvider
        | WriteKind::UpdateProvider
        | WriteKind::DeleteProvider
        | WriteKind::ImportProviderProfiles
        | WriteKind::UpdateProviderProfiles
        | WriteKind::DeleteProviderProfile
        | WriteKind::ConfigureProviderRefresh
        | WriteKind::RotateProviderCredential
        | WriteKind::DeleteProviderRefresh => Ok(()),
    }
}

/// `UpdateConfig`: only a sandbox policy from fortd, with its intent (design/07 §3.4 row 18).
fn update_config(
    pinned: &BTreeSet<String>,
    intents: &WriteIntents,
    v: &ConfigWriteView,
    caller: &RuntimePrincipal,
) -> Checked {
    let p = match &v.shape {
        ConfigWriteShape::Global => return Err(GuardReason::GlobalPolicyForbidden),
        ConfigWriteShape::Setting {
            auto_approval: true,
            ..
        } => return Err(GuardReason::AutoApprovalForbidden),
        ConfigWriteShape::Setting { .. } | ConfigWriteShape::DeleteSetting => {
            return Err(GuardReason::SettingsForbidden);
        }
        ConfigWriteShape::MergeOperations => return Err(GuardReason::MergeOperationsForbidden),
        ConfigWriteShape::Empty => return Err(GuardReason::MalformedOperation),
        ConfigWriteShape::SandboxPolicy(p) => p,
    };
    if matches!(caller, RuntimePrincipal::Sandbox { .. }) {
        return Err(GuardReason::SandboxPolicySyncForbidden);
    }
    operator(caller, pinned)?;
    let id = request_id(v.request_id)?;
    policy_shape(p)?;
    let fp = annotation(&v.annotations);
    consume(
        intents,
        WriteKind::UpdatePolicy,
        id,
        &v.workspace,
        &v.sandbox,
        fp,
    )?;
    Ok(Some(AllowedWrite::Policy {
        workspace: v.workspace.clone(),
        sandbox: v.sandbox.clone(),
        op: id,
    }))
}

/// Only the pinned operator passes; an empty fingerprint is never pinned (design/07 §3.5).
fn operator(caller: &RuntimePrincipal, pinned: &BTreeSet<String>) -> Result<(), GuardReason> {
    match caller {
        RuntimePrincipal::Operator {
            certificate_sha256: fp,
            ..
        } if !fp.is_empty() && pinned.contains(fp) => Ok(()),
        RuntimePrincipal::Operator { .. } => Err(GuardReason::OperatorNotPinned),
        _ => Err(GuardReason::CallerNotFortd),
    }
}

const fn request_id(id: Option<OpId>) -> Result<OpId, GuardReason> {
    match id {
        Some(id) => Ok(id),
        None => Err(GuardReason::RequestIdRequired),
    }
}

fn annotation(a: &BTreeMap<String, String>) -> &str {
    a.get(INTENT_HASH).map_or("", String::as_str)
}

fn consume(
    intents: &WriteIntents,
    kind: WriteKind,
    id: OpId,
    workspace: &str,
    target: &str,
    fp: &str,
) -> Result<WriteIntent, GuardReason> {
    intents
        .consume_intent(kind, id, workspace, target, fp)
        .ok_or(GuardReason::NoWriteIntent)
}

/// ICP-009: Fort's label, one fail-closed Fort entry, and none of the widening options.
fn create_shape(v: &SandboxCreateView) -> Result<(), GuardReason> {
    if v.labels.get("fort.io/managed-by").map(String::as_str) != Some("fortd") {
        return Err(GuardReason::ManagedLabelMissing);
    }
    policy_shape(v.policy.as_ref().ok_or(GuardReason::PolicyMissing)?)?;
    if v.uses_workload_template {
        return Err(GuardReason::WorkloadTemplateForbidden);
    }
    if v.service_exposures > 0 {
        return Err(GuardReason::ServiceExposureForbidden);
    }
    if v.await_main_process_attachment {
        return Err(GuardReason::AttachmentForbidden);
    }
    Ok(())
}

/// Exactly one Fort entry, not fail-open, and no other middleware.
const fn policy_shape(p: &PolicyShape) -> Result<(), GuardReason> {
    if p.fort_middleware_entries == 1 && !p.fort_entry_fail_open && p.other_middleware_entries == 0
    {
        Ok(())
    } else {
        Err(GuardReason::MiddlewareBindingInvalid)
    }
}

/// The RPC a denial is recorded under. A malformed request keeps its RPC when it names one of
/// the bound ones (bare or as a gRPC path), else `unknown`, so each RPC keeps its own rate bucket.
pub(super) fn rpc(op: &ControlPlaneOp) -> &'static str {
    match op {
        ControlPlaneOp::CreateSandbox(_) => "CreateSandbox",
        ControlPlaneOp::DeleteSandbox { .. } => "DeleteSandbox",
        ControlPlaneOp::UpdateConfig(_) => "UpdateConfig",
        ControlPlaneOp::SandboxLifecycle {
            op: LifecycleOp::Start,
            ..
        } => "StartSandbox",
        ControlPlaneOp::SandboxLifecycle {
            op: LifecycleOp::Stop,
            ..
        } => "StopSandbox",
        ControlPlaneOp::ProviderWrite { kind, .. } => kind_rpc(*kind),
        ControlPlaneOp::PolicyAnalysis { .. } => "SubmitPolicyAnalysis",
        ControlPlaneOp::Forbidden { method } => forbidden_rpc(*method),
        ControlPlaneOp::Malformed { method, .. } => {
            let name = method.rsplit('/').next().unwrap_or_default();
            INTERCEPTABLE
                .iter()
                .find(|n| **n == name)
                .copied()
                .unwrap_or("unknown")
        }
    }
}

/// The RPC of a write kind.
pub(super) const fn kind_rpc(k: WriteKind) -> &'static str {
    match k {
        WriteKind::CreateSandbox => "CreateSandbox",
        WriteKind::DeleteSandbox => "DeleteSandbox",
        WriteKind::UpdatePolicy => "UpdateConfig",
        WriteKind::CreateProvider => "CreateProvider",
        WriteKind::UpdateProvider => "UpdateProvider",
        WriteKind::DeleteProvider => "DeleteProvider",
        WriteKind::ImportProviderProfiles => "ImportProviderProfiles",
        WriteKind::UpdateProviderProfiles => "UpdateProviderProfiles",
        WriteKind::DeleteProviderProfile => "DeleteProviderProfile",
        WriteKind::ConfigureProviderRefresh => "ConfigureProviderRefresh",
        WriteKind::RotateProviderCredential => "RotateProviderCredential",
        WriteKind::DeleteProviderRefresh => "DeleteProviderRefresh",
        WriteKind::StartSandbox => "StartSandbox",
    }
}

const fn forbidden_rpc(m: ForbiddenMethod) -> &'static str {
    match m {
        ForbiddenMethod::AttachSandboxProvider => "AttachSandboxProvider",
        ForbiddenMethod::DetachSandboxProvider => "DetachSandboxProvider",
        ForbiddenMethod::CreateSshSession => "CreateSshSession",
        ForbiddenMethod::ExposeService => "ExposeService",
        ForbiddenMethod::DeleteService => "DeleteService",
        ForbiddenMethod::RevokeSshSession => "RevokeSshSession",
        ForbiddenMethod::ApproveDraftChunk => "ApproveDraftChunk",
        ForbiddenMethod::RejectDraftChunk => "RejectDraftChunk",
        ForbiddenMethod::ApproveAllDraftChunks => "ApproveAllDraftChunks",
        ForbiddenMethod::EditDraftChunk => "EditDraftChunk",
        ForbiddenMethod::UndoDraftChunk => "UndoDraftChunk",
        ForbiddenMethod::ClearDraftChunks => "ClearDraftChunks",
        ForbiddenMethod::SuspendSandbox => "SuspendSandbox",
        ForbiddenMethod::ResumeSandbox => "ResumeSandbox",
        ForbiddenMethod::UpdateSandbox => "UpdateSandbox",
    }
}
