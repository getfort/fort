//! Agent sandboxes (design/06 §3.12.1, §3.12.5): Fort's labels and annotations, create with a
//! by-name resolution after a crash (RTM-006), read, stop, start and delete. Nothing is reported
//! created, running or deleted unless the gateway said so.

use std::collections::HashMap;
use std::fmt::Write as _;

use fort_core::runtime::{
    AgentDeployment, DeleteOutcome, OPENSHELL_VERSION_LABEL, OpId, RejectReason, RuntimeError,
    SandboxObservation, SandboxRef, WorkspaceRef,
};
use fort_core::write_intent::WriteKind;

use super::OpenShellRuntime;
use super::errors::{TEXT_MAX, truncate};
use super::observe::{self, protocol};
use super::retry::{Call, run};
use crate::compile::{self, CompileError, CompiledSandbox, DeployContext};
use crate::pb::openshell::datamodel::v1 as dm;
use crate::pb::openshell::v1;

/// `fort.io/managed-by`, always `fortd`.
pub(super) const MANAGED_BY: &str = "fort.io/managed-by";
/// The value of [`MANAGED_BY`].
pub(super) const FORTD: &str = "fortd";
/// The agent's ULID.
pub(super) const AGENT: &str = "fort.io/agent";
/// The decimal generation.
pub(super) const GENERATION: &str = "fort.io/generation";
/// The project's ULID.
pub(super) const PROJECT: &str = "fort.io/project";
/// A probe agent's run id (`ApplyId`, canonical text): the reconciler's stop enforcer proves a
/// probe sandbox with it, and start-up cleanup deletes only exact matches (R101).
pub(super) const PROBE: &str = "fort.io/probe";

/// The selector of one named workspace.
#[allow(clippy::unnecessary_wraps, reason = "fills an `Option` field")]
pub(super) fn scope(w: &str) -> Option<dm::WorkspaceSelector> {
    Some(dm::WorkspaceSelector {
        selection: Some(dm::workspace_selector::Selection::Workspace(w.to_owned())),
    })
}

fn target(w: &str, name: &str) -> String {
    format!("{w}/{name}")
}

/// The compile step's labels plus `fort.io/project` (RTM-001), `fort.io/openshell` with the
/// OpenShell version the sandbox is created under (M26a: a sandbox without it, or with another,
/// predates the pin and is recreated), and, for a probe agent, `fort.io/probe` with the run id:
/// a probe deployment's `apply_id` is its probe id.
fn labels(
    compiled: &CompiledSandbox,
    d: &AgentDeployment,
    openshell: &str,
) -> HashMap<String, String> {
    let mut labels: HashMap<String, String> = compiled.labels().clone().into_iter().collect();
    labels.insert(PROJECT.to_owned(), d.agent.project_id.to_string());
    labels.insert(OPENSHELL_VERSION_LABEL.to_owned(), openshell.to_owned());
    if d.agent.project_name.is_probe() {
        labels.insert(PROBE.to_owned(), d.apply_id.to_string());
    }
    labels
}

/// `fort.io/intent-hash`: `sha256:<hex>` of the apply's intent hash; the intent's fingerprint.
pub(super) fn fingerprint(d: &AgentDeployment) -> String {
    d.hashes
        .intent_hash
        .iter()
        .fold("sha256:".to_owned(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// The §3.12.1 annotations; `full` adds the create-only names.
pub(super) fn annotations(d: &AgentDeployment, op: OpId, full: bool) -> HashMap<String, String> {
    let mut a = HashMap::from([
        ("fort.io/agent-id".to_owned(), d.agent.id.to_string()),
        ("fort.io/bundle-hash".to_owned(), d.bundle_hash.prefixed()),
        ("fort.io/intent-hash".to_owned(), fingerprint(d)),
        ("fort.io/apply-id".to_owned(), d.apply_id.to_string()),
        ("fort.io/applied-by".to_owned(), d.applied_by.to_string()),
        ("fort.io/op-id".to_owned(), op.to_string()),
    ]);
    if full {
        a.insert("fort.io/agent-name".to_owned(), d.agent.name.to_string());
        a.insert(
            "fort.io/project-name".to_owned(),
            d.agent.project_name.to_string(),
        );
    }
    a
}

/// Compiles `d` with the injected providers and forbidden set; nothing is written on error.
pub(super) async fn compile(
    rt: &OpenShellRuntime,
    d: &AgentDeployment,
) -> Result<CompiledSandbox, RuntimeError> {
    let providers = rt.inputs.providers(&d.agent.project_id).await?;
    let ctx = DeployContext {
        agent_id: d.agent.id,
        generation: d.generation,
        bundle_hash: d.bundle_hash,
        host: rt.cfg.host.clone(),
        providers,
        forbidden: rt.inputs.forbidden(),
    };
    compile::compile_runtime_policy(&d.intent, &ctx).map_err(|e| match e {
        CompileError::NotImplemented { what } => RuntimeError::NotImplemented { what },
        other => RuntimeError::Rejected {
            reason: RejectReason {
                code: "INVALID_ARGUMENT".to_owned(),
                message: truncate(&other.to_string(), TEXT_MAX),
            },
        },
    })
}

/// The `CreateSandbox` request of `d` in `w` under `op` (design/06 §3.12.4).
pub(super) async fn create_request(
    rt: &OpenShellRuntime,
    d: &AgentDeployment,
    w: &WorkspaceRef,
    op: OpId,
) -> Result<v1::CreateSandboxRequest, RuntimeError> {
    let compiled = compile(rt, d).await?;
    Ok(v1::CreateSandboxRequest {
        workspace_scope: scope(w.as_str()),
        spec: Some(compiled.spec().clone()),
        name: compiled.name().to_owned(),
        // The pinned version, not the gateway's: only `allow_version_mismatch` (the weekly
        // conformance job, design/06 §5) runs against another gateway.
        labels: labels(&compiled, d, &rt.cfg.expected_gateway_version),
        annotations: annotations(d, op, true),
        await_main_process_attachment: false,
        workload_template: String::new(),
        request_id: op.to_string(),
        service_exposures: Vec::new(),
    })
}

/// Creates the sandbox; on `ALREADY_EXISTS` accepts only our own sandbox of this agent
/// generation (the crash between commit and link, RTM-006); any other is `AlreadyExists` (D4).
pub(super) async fn create_agent(
    rt: &OpenShellRuntime,
    d: &AgentDeployment,
    w: &WorkspaceRef,
    op: OpId,
) -> Result<SandboxObservation, RuntimeError> {
    let req = create_request(rt, d, w, op).await?;
    let mut call = Call::write(rt, "CreateSandbox", op, target(w.as_str(), &req.name)).intent(
        WriteKind::CreateSandbox,
        w.as_str(),
        &req.name,
        fingerprint(d),
    );
    call.deadline = rt.cfg.create_timeout;
    let created = run(rt, &call, |mut c| {
        let r = req.clone();
        async move { c.create_sandbox(r).await }
    })
    .await;
    match created {
        Ok(resp) => observe::sandbox(
            resp.sandbox
                .as_ref()
                .ok_or_else(|| protocol("CreateSandbox returned no sandbox"))?,
        ),
        Err(RuntimeError::AlreadyExists) => {
            let found = observe::sandbox(&get(rt, w.as_str(), &req.name).await?)?;
            let ours = [MANAGED_BY, AGENT, GENERATION, PROJECT]
                .iter()
                .all(|k| found.labels.get(*k) == req.labels.get(*k));
            if ours {
                Ok(found)
            } else {
                Err(RuntimeError::AlreadyExists)
            }
        }
        Err(e) => Err(e),
    }
}

/// `GetSandbox`, as the gateway answers it.
pub(super) async fn get(
    rt: &OpenShellRuntime,
    w: &str,
    name: &str,
) -> Result<v1::Sandbox, RuntimeError> {
    let req = v1::GetSandboxRequest {
        workspace_scope: scope(w),
        name: name.to_owned(),
    };
    let call = Call::read(rt, "GetSandbox", target(w, name));
    let resp = run(rt, &call, |mut c| {
        let r = req.clone();
        async move { c.get_sandbox(r).await }
    })
    .await?;
    resp.sandbox
        .ok_or_else(|| protocol("GetSandbox returned no sandbox"))
}

/// The sandbox's state; `None` when absent.
pub(super) async fn get_agent(
    rt: &OpenShellRuntime,
    s: &SandboxRef,
) -> Result<Option<SandboxObservation>, RuntimeError> {
    match get(rt, s.workspace.as_str(), s.name.as_str()).await {
        Ok(found) => observe::sandbox(&found).map(Some),
        Err(RuntimeError::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `StopSandbox` (`stop`) or `StartSandbox`; `Ok` only on the gateway's OK. From OpenShell v0.1.8
/// both are interceptable: Fort binds `StartSandbox`, so a start carries its write intent
/// (ICP-004), and leaves `StopSandbox` unbound, so a stop needs no intent and works while the
/// gateway cannot reach the interceptor (owner decision `1A` on #442).
pub(super) async fn stop_or_start(
    rt: &OpenShellRuntime,
    s: &SandboxRef,
    op: OpId,
    stop: bool,
) -> Result<(), RuntimeError> {
    let (ws, name) = (s.workspace.as_str(), s.name.as_str());
    if stop {
        let req = v1::StopSandboxRequest {
            workspace_scope: scope(ws),
            name: name.to_owned(),
            request_id: op.to_string(),
        };
        let call = Call::write(rt, "StopSandbox", op, target(ws, name));
        run(rt, &call, |mut c| {
            let r = req.clone();
            async move { c.stop_sandbox(r).await }
        })
        .await?;
    } else {
        let req = v1::StartSandboxRequest {
            workspace_scope: scope(ws),
            name: name.to_owned(),
            request_id: op.to_string(),
        };
        let call = Call::write(rt, "StartSandbox", op, target(ws, name)).intent(
            WriteKind::StartSandbox,
            ws,
            name,
            String::new(),
        );
        run(rt, &call, |mut c| {
            let r = req.clone();
            async move { c.start_sandbox(r).await }
        })
        .await?;
    }
    Ok(())
}

/// `DeleteSandbox` with its intent; the outcome as the gateway reports it.
pub(super) async fn delete(
    rt: &OpenShellRuntime,
    s: &SandboxRef,
    op: OpId,
) -> Result<DeleteOutcome, RuntimeError> {
    let (ws, name) = (s.workspace.as_str(), s.name.as_str());
    let req = v1::DeleteSandboxRequest {
        workspace_scope: scope(ws),
        name: name.to_owned(),
        allow_missing: true,
        request_id: op.to_string(),
    };
    let call = Call::write(rt, "DeleteSandbox", op, target(ws, name))
        .intent(WriteKind::DeleteSandbox, ws, name, String::new())
        .sandbox(s.id.as_ref().map(fort_core::SandboxId::as_str));
    let resp = run(rt, &call, |mut c| {
        let r = req.clone();
        async move { c.delete_sandbox(r).await }
    })
    .await?;
    observe::deletion(resp.outcome)
}
