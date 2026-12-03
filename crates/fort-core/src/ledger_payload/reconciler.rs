//! Reconciler payloads (design/04 §2.3 "Agent stream — reconciler"; design/06 §3.5, §3.9,
//! §3.10). Actor System; every payload starts with the `AgentCommon` fields, except
//! `runtime_write_requested`, which also goes to `system` and carries them only on an agent stream.

use crate::ids::{BundleHash, Generation, SandboxId, StopId};
use crate::ledger::{Hash32, U53};
use crate::ledger_payload::{literal_enum, payload};
use crate::runtime::{ApplyId, OpId, SandboxName};

/// Declares a reconciler payload: the `AgentCommon` fields, then the kind's own.
macro_rules! agent_payload {
    ($(#[$m:meta])* $name:ident { $($body:tt)* }) => {
        payload! {
            $(#[$m])*
            $name {
                /// `AgentCommon`: the generation.
                generation: Generation,
                /// `AgentCommon`: the agent's deployment bundle (`agents.bundle_hash`).
                bundle_hash: BundleHash,
                /// `AgentCommon`: the agent's intent hash.
                intent_hash: Hash32,
                $($body)*
            }
        }
    };
}

agent_payload! {
    /// `agent_desired`: written at apply commit for an added, changed or removed agent.
    AgentDesired {
        apply_id: ApplyId,
        change: AgentChange,
        /// Sorted.
        sections: Vec<AgentSection>,
    }
}

literal_enum! {
    /// How an apply changed an agent.
    AgentChange {
        Added => "added",
        Changed => "changed",
        Removed => "removed",
    }
}

literal_enum! {
    /// Which part of an agent changed (declared in text order, so sorting sorts the text).
    AgentSection {
        Network => "network",
        Rules => "rules",
        Static => "static",
    }
}

agent_payload! {
    /// `deploy_requested`: before `CreateSandbox` (RTM-011).
    DeployRequested {
        op_id: OpId,
        sandbox_name: SandboxName,
        image_digest: String,
    }
}

payload! {
    /// `runtime_write_requested`: the intent before a runtime write that has no row kind of its
    /// own (RTM-011; owner decision, question 4 on #156). Also on `system` for project and
    /// provider writes, where the `AgentCommon` fields are absent; on an agent stream they are
    /// present (checked by `ledger::check`).
    RuntimeWriteRequested {
        /// `AgentCommon`: the generation (agent stream only).
        generation?: Generation,
        /// `AgentCommon`: the agent's deployment bundle (agent stream only).
        bundle_hash?: BundleHash,
        /// `AgentCommon`: the agent's intent hash (agent stream only).
        intent_hash?: Hash32,
        op_id: OpId,
        write: RuntimeWrite,
        /// The sandbox, project or provider written to.
        target: String,
        /// The row kind or plan reason the write serves (`"resume"`, `"stop_switch"`, …).
        cause: String,
    }
}

impl RuntimeWriteRequested {
    /// Whether the `AgentCommon` fields are all present (`Some(true)`), all absent
    /// (`Some(false)`), or mixed (`None`).
    pub(crate) const fn agent_common(&self) -> Option<bool> {
        match (
            self.generation.is_some(),
            self.bundle_hash.is_some(),
            self.intent_hash.is_some(),
        ) {
            (true, true, true) => Some(true),
            (false, false, false) => Some(false),
            _ => None,
        }
    }
}

literal_enum! {
    /// Which runtime write a `runtime_write_requested` announces.
    RuntimeWrite {
        Create => "create",
        UpdatePolicy => "update_policy",
        Stop => "stop",
        Start => "start",
        Delete => "delete",
        EnsureProject => "ensure_project",
        DeleteProject => "delete_project",
        DeleteProvider => "delete_provider",
        CreateProvider => "create_provider",
        RotateProvider => "rotate_provider",
    }
}

agent_payload! {
    /// `deployed`.
    Deployed {
        op_id: OpId,
        sandbox_id: SandboxId,
        sandbox_name: SandboxName,
        image_digest: String,
        policy_version: U53,
        policy_hash: String,
    }
}

agent_payload! {
    /// `deploy_failed`.
    DeployFailed {
        op_id: OpId,
        error_code: String,
        detail?: String,
    }
}

agent_payload! {
    /// `policy_update_requested`.
    PolicyUpdateRequested {
        op_id: OpId,
        sandbox_id: SandboxId,
        from_policy_hash: String,
    }
}

agent_payload! {
    /// `policy_updated`.
    PolicyUpdated {
        op_id: OpId,
        sandbox_id: SandboxId,
        policy_version: U53,
        policy_hash: String,
    }
}

agent_payload! {
    /// `policy_update_failed`.
    PolicyUpdateFailed {
        op_id: OpId,
        sandbox_id: SandboxId,
        attempt: u8,
        error_code: String,
    }
}

agent_payload! {
    /// `redeploy_requested`.
    RedeployRequested {
        op_id: OpId,
        sandbox_id: SandboxId,
        cause: RedeployCause,
    }
}

literal_enum! {
    /// Why a sandbox is recreated.
    RedeployCause {
        StaticChanged => "static_changed",
        ProvidersDrift => "providers_drift",
        ImageDrift => "image_drift",
        RestartRecreate => "restart_recreate",
        RuntimeUpgraded => "runtime_upgraded",
    }
}

agent_payload! {
    /// `agent_removal_requested`.
    AgentRemovalRequested {
        op_id: OpId,
        sandbox_id?: SandboxId,
    }
}

agent_payload! {
    /// `sandbox_deleted`.
    SandboxDeleted {
        op_id: OpId,
        sandbox_id: SandboxId,
        outcome: SandboxDeleteOutcome,
    }
}

literal_enum! {
    /// How a sandbox deletion ended.
    SandboxDeleteOutcome {
        Completed => "completed",
        AlreadyAbsent => "already_absent",
        AcceptedGone => "accepted_gone",
    }
}

agent_payload! {
    /// `agent_deleted`: only the `AgentCommon` fields.
    AgentDeleted {}
}

agent_payload! {
    /// `agent_restarted`: an OpenShell in-place restart (the generation is kept, R10).
    AgentRestarted {
        sandbox_id: SandboxId,
        restart_count: u32,
        exit_code?: i32,
    }
}

agent_payload! {
    /// `agent_crash_loop`.
    AgentCrashLoop {
        op_id: OpId,
        sandbox_id: SandboxId,
        restart_count: u32,
        limit: u32,
    }
}

agent_payload! {
    /// `sandbox_lost`.
    SandboxLost {
        sandbox_id: SandboxId,
        phase?: String,
        failure_count: u32,
    }
}

agent_payload! {
    /// `sandbox_restart_after_gateway`: rows 17a/17b/17d's Stop+Start of a sandbox left in
    /// error by a gateway outage or by its supervisor's exit (design/06 §3.5).
    SandboxRestartAfterGateway {
        sandbox_id: SandboxId,
        cause: RestartAfterGatewayCause,
    }
}

literal_enum! {
    /// What left the sandbox in error: a gateway restart (row 17a), an extension-auth outage
    /// (17b), or its supervisor's exit, as after a clock step expired its token (17d).
    RestartAfterGatewayCause {
        GatewayRestart => "gateway_restart",
        GatewayExtensionAuth => "gateway_extension_auth",
        SupervisorExited => "supervisor_exited",
    }
}

agent_payload! {
    /// `agent_completed`.
    AgentCompleted {
        sandbox_id: SandboxId,
        exit_code?: i32,
    }
}

agent_payload! {
    /// `agent_stop_requested`.
    AgentStopRequested {
        op_id: OpId,
        sandbox_id: SandboxId,
        stop_id: StopId,
    }
}

agent_payload! {
    /// `agent_stopped`.
    AgentStopped {
        op_id: OpId,
        sandbox_id: SandboxId,
    }
}

agent_payload! {
    /// `agent_start_requested`.
    AgentStartRequested {
        op_id: OpId,
        sandbox_id: SandboxId,
    }
}

agent_payload! {
    /// `stop_violation_corrected` (RTM-009).
    StopViolationCorrected {
        op_id: OpId,
        sandbox_id: SandboxId,
        observed_phase: String,
    }
}

agent_payload! {
    /// `runtime_ungoverned_stop`.
    RuntimeUngovernedStop {
        op_id: OpId,
        sandbox_id: SandboxId,
        cause: UngovernedCause,
    }
}

literal_enum! {
    /// Why the runtime is not governed.
    UngovernedCause {
        RuntimeNotGoverned => "runtime_not_governed",
        GlobalPolicyActive => "global_policy_active",
    }
}

agent_payload! {
    /// `sandbox_adopted` (design/06 §3.10).
    SandboxAdopted {
        sandbox_id: SandboxId,
        sandbox_name: SandboxName,
    }
}

agent_payload! {
    /// `drift_detected`, before remediation.
    DriftDetected {
        sandbox_id: SandboxId,
        drift: DriftKind,
        /// At most 256 characters.
        expected: String,
        /// At most 256 characters.
        observed: String,
    }
}

literal_enum! {
    /// What drifted.
    DriftKind {
        PolicyChanged => "policy_changed",
        PolicyUnattributed => "policy_unattributed",
        GlobalPolicyActive => "global_policy_active",
        ProvidersChanged => "providers_changed",
        ImageChanged => "image_changed",
        StopViolation => "stop_violation",
        SandboxLost => "sandbox_lost",
    }
}

agent_payload! {
    /// `drift_corrected`.
    DriftCorrected {
        op_id: OpId,
        sandbox_id: SandboxId,
        drift: DriftKind,
        action: DriftAction,
    }
}

literal_enum! {
    /// How drift was corrected.
    DriftAction {
        UpdatePolicy => "update_policy",
        Recreate => "recreate",
        Stop => "stop",
    }
}
