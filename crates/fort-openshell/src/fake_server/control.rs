//! Scripting the fake and reading back what it saw.

use std::collections::{BTreeMap, HashMap};

use fort_core::runtime::{PolicyLoadStatus, SandboxPhase};
use tonic::{Code, Status};

use super::{
    ExtensionKind, FakeOpenShellServer, FakeRevision, FakeSandbox, FakeServerError, Hold, HoldMode,
    InterceptPhase, ProviderReadiness, RecordedRequest, RefreshRecovery, RefreshScript,
};
use crate::pb::openshell::v1;

fn to_pb(p: SandboxPhase) -> v1::SandboxPhase {
    match p {
        SandboxPhase::Provisioning => v1::SandboxPhase::Provisioning,
        SandboxPhase::Starting => v1::SandboxPhase::Starting,
        SandboxPhase::Ready => v1::SandboxPhase::Ready,
        SandboxPhase::Stopping => v1::SandboxPhase::Stopping,
        SandboxPhase::Stopped => v1::SandboxPhase::Stopped,
        SandboxPhase::Completed => v1::SandboxPhase::Completed,
        SandboxPhase::Error => v1::SandboxPhase::Error,
        SandboxPhase::Deleting => v1::SandboxPhase::Deleting,
        SandboxPhase::Unknown => v1::SandboxPhase::Unknown,
    }
}

fn from_pb(p: v1::SandboxPhase) -> SandboxPhase {
    match p {
        v1::SandboxPhase::Provisioning => SandboxPhase::Provisioning,
        v1::SandboxPhase::Starting => SandboxPhase::Starting,
        v1::SandboxPhase::Ready => SandboxPhase::Ready,
        v1::SandboxPhase::Stopping => SandboxPhase::Stopping,
        v1::SandboxPhase::Stopped => SandboxPhase::Stopped,
        v1::SandboxPhase::Completed => SandboxPhase::Completed,
        v1::SandboxPhase::Error => SandboxPhase::Error,
        v1::SandboxPhase::Deleting => SandboxPhase::Deleting,
        v1::SandboxPhase::Unknown
        | v1::SandboxPhase::Unspecified
        | v1::SandboxPhase::Suspending
        | v1::SandboxPhase::Suspended => SandboxPhase::Unknown,
    }
}

fn status_of(r: &v1::SandboxPolicyRevision) -> PolicyLoadStatus {
    match v1::PolicyStatus::try_from(r.status) {
        Ok(v1::PolicyStatus::Loaded) => PolicyLoadStatus::Loaded,
        Ok(v1::PolicyStatus::Failed) => PolicyLoadStatus::Failed {
            error: r.load_error.clone(),
        },
        Ok(v1::PolicyStatus::Superseded) => PolicyLoadStatus::Superseded,
        _ => PolicyLoadStatus::Pending,
    }
}

fn missing(what: &str) -> FakeServerError {
    FakeServerError::NotFound(what.to_owned())
}

fn sorted(m: &HashMap<String, String>) -> BTreeMap<String, String> {
    m.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

impl FakeOpenShellServer {
    /// What `GetGatewayInfo` answers.
    pub fn set_gateway_info(&self, version: &str, extensions: &[(ExtensionKind, &str)]) {
        self.world().info = v1::GetGatewayInfoResponse {
            status: v1::ServiceStatus::Healthy.into(),
            gateway_version: version.to_owned(),
            extensions: extensions
                .iter()
                .map(|(kind, name)| v1::NegotiatedExtensionInfo {
                    kind: match kind {
                        ExtensionKind::GatewayInterceptor => v1::ExtensionKind::GatewayInterceptor,
                        ExtensionKind::SupervisorMiddleware => {
                            v1::ExtensionKind::SupervisorMiddleware
                        }
                    }
                    .into(),
                    configured_name: (*name).to_owned(),
                    protocol_major: 1,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
    }

    /// Moves a sandbox to `phase`; watchers get a snapshot.
    pub fn set_phase(
        &self,
        ws: &str,
        name: &str,
        phase: SandboxPhase,
    ) -> Result<(), FakeServerError> {
        let mut world = self.world();
        let sbx = world.sandbox(ws, name).map_err(|_| missing(name))?;
        sbx.phase = to_pb(phase);
        sbx.touched(ws, name);
        Ok(())
    }

    /// An in-place restart after a crash: `restart_count + 1`, `exit_code`, phase `Starting`
    /// (L-G2).
    pub fn crash(&self, ws: &str, name: &str, exit_code: i32) -> Result<(), FakeServerError> {
        let mut world = self.world();
        let sbx = world.sandbox(ws, name).map_err(|_| missing(name))?;
        sbx.restart_count = sbx.restart_count.saturating_add(1);
        sbx.exit_code = Some(exit_code);
        sbx.phase = v1::SandboxPhase::Starting;
        sbx.touched(ws, name);
        Ok(())
    }

    /// A platform event (resumable, with a cursor).
    pub fn emit_event(
        &self,
        ws: &str,
        name: &str,
        reason: &str,
        message: &str,
    ) -> Result<(), FakeServerError> {
        let mut world = self.world();
        let sbx = world.sandbox(ws, name).map_err(|_| missing(name))?;
        sbx.hub.platform(reason, message, HashMap::new());
        Ok(())
    }

    /// The supervisor loaded revision `version`: `LOADED`, now in force.
    pub fn load_policy(&self, ws: &str, name: &str, version: u32) -> Result<(), FakeServerError> {
        self.finish_policy(ws, name, version, None)
    }

    /// The supervisor refused revision `version`.
    pub fn fail_policy(
        &self,
        ws: &str,
        name: &str,
        version: u32,
        error: &str,
    ) -> Result<(), FakeServerError> {
        self.finish_policy(ws, name, version, Some(error))
    }

    fn finish_policy(
        &self,
        ws: &str,
        name: &str,
        version: u32,
        error: Option<&str>,
    ) -> Result<(), FakeServerError> {
        let mut world = self.world();
        let sbx = world.sandbox(ws, name).map_err(|_| missing(name))?;
        let rev = sbx
            .revisions
            .iter_mut()
            .find(|r| r.version == version)
            .ok_or_else(|| missing("revision"))?;
        match error {
            None => {
                rev.status = v1::PolicyStatus::Loaded.into();
                sbx.current_policy_version = version;
            }
            Some(e) => {
                rev.status = v1::PolicyStatus::Failed.into();
                e.clone_into(&mut rev.load_error);
            }
        }
        sbx.touched(ws, name);
        Ok(())
    }

    /// A loaded gateway-global policy at `version`, or none (`GetSandboxPolicyStatus{global}`
    /// then answers `NOT_FOUND`).
    pub fn set_global_policy(&self, version: Option<u32>) {
        if let Some(version) = version {
            self.set_global_policy_status(version, v1::PolicyStatus::Loaded.into());
        } else {
            let mut world = self.world();
            world.global_policy = None;
            world.forget_global_answers();
        }
    }

    /// A gateway-global policy at `version` in `status`. As on the real gateway (OpenShell
    /// v0.1.5, M18c run 22: a revision is `LOADED` at once), a global status answer carries
    /// `active_version` 0, since that field is "for this sandbox" and a global query names none.
    pub fn set_global_policy_status(&self, version: u32, status: i32) {
        let mut world = self.world();
        world.forget_global_answers();
        world.global_policy = Some(v1::SandboxPolicyRevision {
            version,
            policy_hash: format!("sha256:global-{version}"),
            status,
            ..Default::default()
        });
    }

    /// The `active_version` a global status answers (0 unless set: the real gateway's answer).
    pub fn set_global_active_version(&self, version: u32) {
        self.world().global_active_version = version;
    }

    /// `GetSandboxPolicyStatus{global}` answers OK with no revision (a malformed answer).
    pub fn set_global_policy_without_revision(&self) {
        let mut world = self.world();
        world.global_policy = None;
        world.global_policy_headless = true;
    }

    /// The gateway's extension credential expires (`true`) or is refreshed (`false`), as in
    /// M0 L-A12: from then every interceptor-bound write answers `PERMISSION_DENIED` "gateway
    /// interceptor 'fort' failed closed: extension bearer token has expired" without calling the
    /// interceptor, while calls nothing intercepts (`StopSandbox`) still run.
    pub fn expire_extension_credential(&self, expired: bool) {
        self.world().extension_expired = expired;
    }

    /// The next `n` calls of `rpc` (e.g. `"CreateSandbox"`) fail with `code` and `message`.
    pub fn fail_next(&self, rpc: &str, code: Code, message: &str, n: u32) {
        self.world()
            .script_fault(rpc, &Status::new(code, message), n);
    }

    /// The next `n` calls of `rpc` fail with `code` carrying OpenShell's `ErrorInfo` `reason`
    /// (domain `openshell.nvidia.com`), as the gateway's `rpc_error` builds them (SPA-620).
    pub fn fail_next_reason(&self, rpc: &str, code: Code, reason: &str, n: u32) {
        let details = tonic_types::ErrorDetails::with_error_info(
            reason,
            "openshell.nvidia.com",
            std::collections::HashMap::new(),
        );
        let status = <Status as tonic_types::StatusExt>::with_error_details(code, reason, details);
        self.world().script_fault(rpc, &status, n);
    }

    /// Holds the next call of `rpc` (a write, or `LintProviderProfiles`) at `mode`'s point until
    /// [`Hold::release`]; dropping the [`Hold`] fails the call with `UNAVAILABLE`. One call only.
    /// Any other RPC name is [`FakeServerError::Unsupported`].
    pub fn hold_next(&self, rpc: &str, mode: HoldMode) -> Result<Hold, FakeServerError> {
        self.shared.holds.arm(rpc, mode)
    }

    /// What `GetProviderRefreshStatus` and later refreshes report: the status string, the
    /// structured recovery action and failure code (default `refreshed`, none, empty).
    pub fn set_refresh_status(&self, ws: &str, provider: &str, script: RefreshScript<'_>) {
        let recovery = match script.recovery {
            RefreshRecovery::None => v1::ProviderCredentialRefreshRecoveryAction::Unspecified,
            RefreshRecovery::Retry => v1::ProviderCredentialRefreshRecoveryAction::Retry,
            RefreshRecovery::Reauthorize => {
                v1::ProviderCredentialRefreshRecoveryAction::Reauthorize
            }
            RefreshRecovery::FixConfiguration => {
                v1::ProviderCredentialRefreshRecoveryAction::FixConfiguration
            }
            RefreshRecovery::Investigate => {
                v1::ProviderCredentialRefreshRecoveryAction::Investigate
            }
        };
        let entry = (
            script.status.to_owned(),
            recovery.into(),
            script.failure_code.to_owned(),
        );
        self.world().providers.script_refresh(ws, provider, entry);
    }

    /// What `GetSandboxProviderStatus` reports for one sandbox (default `Ready`).
    pub fn set_provider_receipt(
        &self,
        ws: &str,
        sandbox: &str,
        provider: &str,
        state: ProviderReadiness,
    ) {
        let pb = match state {
            ProviderReadiness::Ready => v1::ProviderReadinessState::Ready,
            ProviderReadiness::Pending => v1::ProviderReadinessState::Pending,
            ProviderReadiness::Withheld => v1::ProviderReadinessState::Withheld,
            ProviderReadiness::Failed => v1::ProviderReadinessState::Failed,
        };
        self.world()
            .providers
            .script_receipt(ws, sandbox, provider, pb);
    }

    /// What `LintProviderProfiles` answers: `supports_stable_placeholder` (default true) and one
    /// error diagnostic for each profile sent whose id is in `reject_ids` (default none).
    pub fn set_lint(&self, stable_placeholder: bool, reject_ids: Vec<String>) {
        self.world()
            .providers
            .script_lint(stable_placeholder, reject_ids);
    }

    /// Makes `LintProviderProfiles` answer, for each profile sent whose id is in `ids`, what a
    /// real gateway answers for a profile a source manages: `valid` false and an error on field
    /// `id` whose message is `provider profile '<id>' is managed by source '<source>' and cannot
    /// be overwritten` (observed on OpenShell v0.1.5). Default: none.
    pub fn set_managed_profiles(&self, source: &str, ids: Vec<String>) {
        self.world().providers.script_managed(source, ids);
    }

    /// A provider's authorisation epoch: +1 per `ConfigureProviderRefresh`.
    pub fn provider_epoch(&self, ws: &str, provider: &str) -> Option<u64> {
        self.world().providers.epoch(ws, provider)
    }

    /// The credentials a provider was stored with (the RPCs never return them; RTM-005).
    pub fn provider_credentials(&self, ws: &str, name: &str) -> Option<BTreeMap<String, String>> {
        self.world().providers.credentials(ws, name)
    }

    /// Ends every open watch of a sandbox, keeping the sandbox and its event history (a
    /// resume with a retained cursor still works); returns how many were open.
    pub fn end_watches(&self, ws: &str, name: &str) -> Result<usize, FakeServerError> {
        let mut world = self.world();
        let sbx = world.sandbox(ws, name).map_err(|_| missing(name))?;
        Ok(sbx.hub.end())
    }

    /// One `SandboxStreamWarning` (lag) to every open watch of a sandbox.
    pub fn warn_watches(&self, ws: &str, name: &str, message: &str) -> Result<(), FakeServerError> {
        let mut world = self.world();
        let sbx = world.sandbox(ws, name).map_err(|_| missing(name))?;
        sbx.hub.warn(message);
        Ok(())
    }

    /// How many requests carried an `authorization` header (the operator channel sends none).
    pub fn authorization_headers(&self) -> u64 {
        self.shared
            .authorization
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Every write received, in order.
    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.world().requests.clone()
    }

    /// Every interceptor call, in order.
    pub fn interceptor_calls(&self) -> Vec<(String, InterceptPhase)> {
        self.world().intercepts.clone()
    }

    /// Every sandbox, by workspace and name.
    pub fn sandboxes(&self) -> Vec<FakeSandbox> {
        self.world()
            .sandboxes
            .iter()
            .map(|((ws, name), s)| FakeSandbox {
                workspace: ws.clone(),
                name: name.clone(),
                id: s.id.clone(),
                labels: sorted(&s.labels),
                annotations: sorted(&s.annotations),
                phase: from_pb(s.phase),
                restart_count: s.restart_count,
                current_policy_version: s.current_policy_version,
                revisions: s
                    .revisions
                    .iter()
                    .map(|r| FakeRevision {
                        version: r.version,
                        policy_hash: r.policy_hash.clone(),
                        status: status_of(r),
                        provenance: sorted(&r.provenance),
                    })
                    .collect(),
            })
            .collect()
    }
}
