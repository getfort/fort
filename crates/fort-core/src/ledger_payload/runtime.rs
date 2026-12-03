//! Interceptor post-commit and `system`-stream runtime and relay payloads (design/04 §2.3
//! "Agent stream — interceptor post-commit", "`system` stream — runtime and relay"; design/06,
//! design/07, design/10). Values observed from the gateway are recorded as received.

use std::collections::BTreeMap;

use crate::ids::ProjectId;
use crate::ledger::U53;
use crate::ledger_payload::{Caller, literal_enum, payload};
use crate::policy_ir::ProjectName;
use crate::time::TimestampMs;

payload! {
    /// `runtime_sandbox_committed` (actor Runtime; on `system` when unattributable).
    RuntimeSandboxCommitted {
        rpc: SandboxCreateRpc,
        sandbox_id: String,
        sandbox_name: String,
        workspace: String,
        caller: Caller,
        op_id?: String,
        mutation_id?: String,
        policy_version?: U53,
        policy_hash?: String,
        /// Fort labels only.
        labels: BTreeMap<String, String>,
    }
}

literal_enum! {
    /// The RPC of `runtime_sandbox_committed`.
    SandboxCreateRpc {
        CreateSandbox => "CreateSandbox",
    }
}

payload! {
    /// `runtime_sandbox_delete_committed`.
    RuntimeSandboxDeleteCommitted {
        rpc: SandboxDeleteRpc,
        sandbox_id: String,
        sandbox_name?: String,
        workspace: String,
        caller: Caller,
        op_id?: String,
        mutation_id?: String,
    }
}

literal_enum! {
    /// The RPC of `runtime_sandbox_delete_committed`.
    SandboxDeleteRpc {
        DeleteSandbox => "DeleteSandbox",
    }
}

payload! {
    /// `runtime_policy_committed`.
    RuntimePolicyCommitted {
        rpc: PolicyRpc,
        sandbox_id: String,
        caller: Caller,
        op_id?: String,
        mutation_id?: String,
        policy_version?: U53,
        policy_hash?: String,
        settings_revision?: U53,
    }
}

literal_enum! {
    /// The RPCs that commit a sandbox policy.
    PolicyRpc {
        CreateSandbox => "CreateSandbox",
        UpdateConfig => "UpdateConfig",
        AttachSandboxProvider => "AttachSandboxProvider",
        DetachSandboxProvider => "DetachSandboxProvider",
    }
}

payload! {
    /// `runtime_connected`.
    RuntimeConnected {
        gateway_version: String,
        extensions: Vec<String>,
    }
}

payload! {
    /// `runtime_disconnected`.
    RuntimeDisconnected {
        error_code: String,
    }
}

payload! {
    /// `runtime_not_governed`: extensions or registrations absent (RTM-007).
    RuntimeNotGoverned {
        missing: Vec<String>,
    }
}

payload! {
    /// `runtime_degraded`: fortd entered a degraded state (design/06 §3.16).
    RuntimeDegraded {
        reason: DegradedReason,
        /// Unix ms.
        since: U53,
        /// Consecutive denials that entered it.
        count: u32,
    }
}

payload! {
    /// `runtime_recovered`: the degraded state ended; `confirmed: false` when it ended by the
    /// quiet timeout rather than a result that proved recovery (design/06 §3.16).
    RuntimeRecovered {
        reason: DegradedReason,
        /// Unix ms.
        since: U53,
        duration_ms: U53,
        confirmed: bool,
    }
}

literal_enum! {
    /// Why fortd is degraded.
    DegradedReason {
        GatewayExtensionAuth => "gateway_extension_auth",
    }
}

payload! {
    /// `global_policy_detected`.
    GlobalPolicyDetected {
        policy_version?: U53,
        policy_hash?: String,
    }
}

payload! {
    /// `global_policy_cleared`: no fields.
    GlobalPolicyCleared {}
}

payload! {
    /// `project_created`: an empty project made by `ProjectService.CreateProject` (design/04
    /// §2.3, M24a); the reconciler's `project_ready` follows once its workspace exists.
    ProjectCreated {
        project_id: ProjectId,
        name: ProjectName,
    }
}

payload! {
    /// `project_ready` and `project_deleted`.
    ProjectEvent {
        project_id: ProjectId,
        name: ProjectName,
        workspace: String,
    }
}

payload! {
    /// `sandbox_orphaned`.
    SandboxOrphaned {
        sandbox_id: String,
        sandbox_name: String,
        labels: BTreeMap<String, String>,
        action: OrphanAction,
    }
}

literal_enum! {
    /// What was done with an orphan.
    OrphanAction {
        Stopped => "stopped",
        StoppedDeleted => "stopped_deleted",
    }
}

payload! {
    /// `runtime_write_denied`: OpenShell refused one of Fort's own writes.
    RuntimeWriteDenied {
        op_id: String,
        rpc: String,
        target: String,
        grpc_code: String,
    }
}

payload! {
    /// `runtime_provider_committed` (ICP-003).
    RuntimeProviderCommitted {
        rpc: String,
        workspace: String,
        provider_name?: String,
        caller: Caller,
        mutation_id?: String,
    }
}

payload! {
    /// `runtime_profiles_committed`.
    RuntimeProfilesCommitted {
        rpc: String,
        profile_ids: Vec<String>,
        caller: Caller,
    }
}

payload! {
    /// `runtime_unattributed_commit`: a sandbox write with no matching op (ICP-008).
    RuntimeUnattributedCommit {
        rpc: String,
        sandbox_id: String,
    }
}

payload! {
    /// `runtime_validate_denied`: the control-plane guard refused gateway writes (ICP-008);
    /// individually up to 10/s per `(rpc, caller_kind)` (one reason, count 1), then one summary
    /// per 10 s whose counts may span several reasons.
    RuntimeValidateDenied {
        rpc: String,
        caller_kind: CallerKind,
        /// Denials per `GuardReason` code (design/07 §2.1).
        counts_by_reason: BTreeMap<String, u32>,
        /// Set on a summary entry: the window it covers.
        window_ms?: u32,
    }
}

literal_enum! {
    /// The kind of a gateway caller (`RuntimePrincipal`'s variants).
    CallerKind {
        Operator => "operator",
        Sandbox => "sandbox",
        User => "user",
        Peer => "peer",
        Anonymous => "anonymous",
        Unknown => "unknown",
    }
}

payload! {
    /// `interceptor_observation_lost`.
    InterceptorObservationLost {
        count: U53,
        #[serde(with = "crate::ledger::ts")]
        since: TimestampMs,
    }
}

payload! {
    /// `relay_rejected`, rate-limited per reason (TLH-012).
    RelayRejected {
        reason: RelayRejection,
        sandbox_id?: String,
        count: u32,
    }
}

literal_enum! {
    /// Why the relay refused a request.
    RelayRejection {
        PeerRejected => "peer_rejected",
        AttestMissing => "attest_missing",
        AttestInvalid => "attest_invalid",
        AttestStale => "attest_stale",
        AttestReplay => "attest_replay",
    }
}

payload! {
    /// `relay_unavailable`: once per relay outage.
    RelayUnavailable {
        cause: String,
    }
}
