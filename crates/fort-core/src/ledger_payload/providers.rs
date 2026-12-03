//! `system`-stream provider payloads (design/04 §2.3 "providers"; design/08). Actor Principal,
//! System for `provider_status_changed`. Only non-secret parameters are recorded.

use crate::ids::{AgentId, ProjectId, SandboxId};
use crate::ledger::Hash32;
use crate::ledger_payload::{literal_enum, payload};
use crate::policy_ir::EnvName;
use crate::provider::{
    CredentialMode, ProviderId, ProviderKind, ProviderName, ProviderParams, SandboxCredentialState,
};

payload! {
    /// `provider_registered`.
    ProviderRegistered {
        provider_id: ProviderId,
        project_id: ProjectId,
        name: ProviderName,
        kind: ProviderKind,
        mode: CredentialMode,
        profile_id: String,
        profile_sha256: Hash32,
        template_version: u32,
        credential_env: Vec<EnvName>,
        config_env: Vec<EnvName>,
        params: ProviderParams,
    }
}

payload! {
    /// `provider_registration_failed`.
    ProviderRegistrationFailed {
        project_id: ProjectId,
        name: ProviderName,
        kind: ProviderKind,
        stage: RegistrationStage,
        error_code: String,
    }
}

literal_enum! {
    /// Where a registration failed.
    RegistrationStage {
        Validate => "validate",
        Create => "create",
        Refresh => "refresh",
        Compensate => "compensate",
    }
}

payload! {
    /// `provider_rotated`.
    ProviderRotated {
        provider_id: ProviderId,
        name: ProviderName,
        rotation: RotationKind,
        sandboxes: Vec<SandboxRotation>,
        restarted_agents: Vec<AgentId>,
    }
}

literal_enum! {
    /// What a rotation did (design/08 §3.3).
    RotationKind {
        StaticUpdate => "static_update",
        RefreshRotate => "refresh_rotate",
        RefreshReconfigure => "refresh_reconfigure",
    }
}

payload! {
    /// One sandbox's rotation outcome.
    SandboxRotation {
        sandbox_id: SandboxId,
        state: SandboxCredentialState,
    }
}

payload! {
    /// `provider_status_changed`: OpenShell's structured code, never `LAST_ERROR` text.
    ProviderStatusChanged {
        provider_id: ProviderId,
        name: ProviderName,
        from: String,
        to: String,
        recovery?: String,
        failure_code?: String,
    }
}

payload! {
    /// `provider_deleted`.
    ProviderDeleted {
        provider_id: ProviderId,
        name: ProviderName,
    }
}
