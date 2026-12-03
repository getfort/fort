//! A sandbox's network policy (design/06 §3.12.5): an in-place update guarded by the sandbox's
//! resource version, and the policy status from three reads.

use std::collections::BTreeMap;

use fort_core::runtime::{
    AgentDeployment, OpId, PolicyLoadStatus, PolicyObservation, PolicyRevision, RuntimeError,
    SandboxRef,
};
use fort_core::write_intent::WriteKind;

use super::OpenShellRuntime;
use super::observe::{self, protocol};
use super::retry::{Call, run};
use super::sandbox::{annotations, compile, fingerprint, scope};
use super::workspace::rejected;
use crate::pb::openshell::sandbox::v1 as sb;
use crate::pb::openshell::v1;

/// `UpdateConfig` with the compiled policy and the mutable annotations. A version of `0` is
/// refused locally: OpenShell reads it as "no check" (D7). `ABORTED` is `Conflict`, unretried.
pub(super) async fn update_policy(
    rt: &OpenShellRuntime,
    s: &SandboxRef,
    d: &AgentDeployment,
    expected_resource_version: u64,
    op: OpId,
) -> Result<PolicyRevision, RuntimeError> {
    if expected_resource_version == 0 {
        return Err(rejected(
            "INVALID_ARGUMENT",
            "expected_resource_version must be set",
        ));
    }
    let compiled = compile(rt, d).await?;
    let (ws, name) = (s.workspace.as_str(), s.name.as_str());
    let req = v1::UpdateConfigRequest {
        workspace_scope: scope(ws),
        sandbox: name.to_owned(),
        policy: compiled.spec().policy.clone(),
        annotations: annotations(d, op, false),
        expected_resource_version,
        request_id: op.to_string(),
        global: false,
        ..Default::default()
    };
    let call = Call::write(rt, "UpdateConfig", op, format!("{ws}/{name}")).intent(
        WriteKind::UpdatePolicy,
        ws,
        name,
        fingerprint(d),
    );
    let resp = run(rt, &call, |mut c| {
        let r = req.clone();
        async move { c.update_config(r).await }
    })
    .await?;
    Ok(PolicyRevision {
        version: resp.version,
        policy_hash: resp.policy_hash,
        status: PolicyLoadStatus::Pending,
    })
}

/// Whether a gateway-global policy is in force: `GetSandboxPolicyStatus{global: true}`
/// (`openshell.proto:2932`). On OpenShell v0.1.5 (M18c runs 22 and 25, SPA-647) a global revision
/// is `LOADED` at once, `active_version` stays 0 (the field is "for this sandbox" and a global
/// query names none), and deleting the global policy keeps the revision as history: it is
/// answered as `SUPERSEDED` with `active_version` 0, and `NOT_FOUND` comes back only if none was
/// ever set. So an OK answer with a revision is "yes" (whatever its status, `LOADED`, `PENDING`,
/// `FAILED`, unspecified or one this client does not know), except a `SUPERSEDED` revision whose
/// `active_version` is 0, which is a deleted policy: "no". Fort never sets a global policy, so a
/// revision in force means someone got around the gate, and reading anything unclear as in force
/// only raises risk (ENF-004). `NOT_FOUND` is "no"; every other answer (another code, OK with no
/// revision, an unreadable reply) is an error, so creates stay blocked (ENF-011).
pub(super) async fn global_policy_active(rt: &OpenShellRuntime) -> Result<bool, RuntimeError> {
    let req = v1::GetSandboxPolicyStatusRequest {
        workspace_scope: None,
        sandbox: String::new(),
        version: 0,
        global: true,
    };
    let call = Call::read(rt, "GetSandboxPolicyStatus", "global".to_owned());
    let status = run(rt, &call, |mut c| {
        let r = req.clone();
        async move { c.get_sandbox_policy_status(r).await }
    })
    .await;
    match status {
        Err(RuntimeError::NotFound) => Ok(false),
        Err(e) => Err(e),
        Ok(s) => match s.revision {
            Some(r) => {
                Ok(!(r.status == i32::from(v1::PolicyStatus::Superseded) && s.active_version == 0))
            }
            None => Err(protocol("global GetSandboxPolicyStatus without a revision")),
        },
    }
}

/// The latest revision and the one in force, whether a global policy overrides, and the
/// newest revision's provenance.
pub(super) async fn policy_status(
    rt: &OpenShellRuntime,
    s: &SandboxRef,
) -> Result<PolicyObservation, RuntimeError> {
    let (ws, name) = (s.workspace.as_str(), s.name.as_str());
    let target = format!("{ws}/{name}");
    let status_req = v1::GetSandboxPolicyStatusRequest {
        workspace_scope: scope(ws),
        sandbox: name.to_owned(),
        version: 0,
        global: false,
    };
    let call = Call::read(rt, "GetSandboxPolicyStatus", target.clone());
    let status = run(rt, &call, |mut c| {
        let r = status_req.clone();
        async move { c.get_sandbox_policy_status(r).await }
    })
    .await?;
    let latest = status
        .revision
        .as_ref()
        .map(observe::revision)
        .ok_or_else(|| protocol("GetSandboxPolicyStatus returned no revision"))?;
    let config_req = sb::GetSandboxConfigRequest {
        workspace_scope: scope(ws),
        name: name.to_owned(),
    };
    let call = Call::read(rt, "GetSandboxConfig", target);
    let config = run(rt, &call, |mut c| {
        let r = config_req.clone();
        async move { c.get_sandbox_config(r).await }
    })
    .await?;
    // The provenance of the same revision the status describes: a policy committed between two
    // reads must never lend its provenance to an older loaded revision.
    let provenance: BTreeMap<String, String> = status
        .revision
        .as_ref()
        .map(|r| r.provenance.clone().into_iter().collect())
        .unwrap_or_default();
    Ok(PolicyObservation {
        latest,
        active_version: status.active_version,
        source_global: config.policy_source == i32::from(sb::PolicySource::Global),
        provenance,
    })
}
