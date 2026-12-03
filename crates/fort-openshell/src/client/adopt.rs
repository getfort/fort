//! `adopt` (RTM-003): every Fort-labelled sandbox in every workspace, read only; and `info`:
//! the gateway's version and extensions, and whether it is governed (D3, design/06 §9 L11).

use fort_core::runtime::{AdoptedSandbox, RuntimeError, RuntimeExtension, RuntimeInfo};
use fort_core::{AgentId, Generation};

use super::observe::{self, protocol};
use super::retry::{Call, run};
use super::sandbox::{AGENT, FORTD, GENERATION, MANAGED_BY};
use super::{ClientConfig, OpenShellRuntime};
use crate::pb::openshell::datamodel::v1 as dm;
use crate::pb::openshell::v1;

/// The extension protocol major Fort speaks (`gateway_interceptor.v1`, `supervisor_middleware.v1`).
pub(super) const EXTENSION_PROTOCOL_MAJOR: u32 = 1;

/// More pages than this is a gateway fault, not a list.
const MAX_PAGES: usize = 10_000;

/// Every sandbox labelled `fort.io/managed-by=fortd`, across workspaces and pages.
pub(super) async fn adopt(rt: &OpenShellRuntime) -> Result<Vec<AdoptedSandbox>, RuntimeError> {
    let mut out = Vec::new();
    let mut token = String::new();
    for _ in 0..MAX_PAGES {
        let req = v1::ListSandboxesRequest {
            workspace_scope: Some(dm::WorkspaceSelector {
                selection: Some(dm::workspace_selector::Selection::AllWorkspaces(
                    dm::AllWorkspaces {},
                )),
            }),
            page_size: i32::try_from(rt.cfg.list_page_size).unwrap_or(i32::MAX),
            page_token: token.clone(),
            label_selector: format!("{MANAGED_BY}={FORTD}"),
        };
        let call = Call::read(rt, "ListSandboxes", "*".to_owned());
        let page = run(rt, &call, |mut c| {
            let r = req.clone();
            async move { c.list_sandboxes(r).await }
        })
        .await?;
        if let Some(hook) = &rt.page_progress {
            hook();
        }
        out.extend(page.sandboxes.iter().filter_map(adopted));
        if page.next_page_token.is_empty() {
            return Ok(out);
        }
        token = page.next_page_token;
    }
    Err(protocol("ListSandboxes returned too many pages"))
}

/// A labelled sandbox (re-checked here, whatever the selector did), with its agent and
/// generation when the labels parse canonically; one we cannot name is skipped (D8).
fn adopted(s: &v1::Sandbox) -> Option<AdoptedSandbox> {
    let labels = &s.metadata.as_ref()?.labels;
    if labels.get(MANAGED_BY).map(String::as_str) != Some(FORTD) {
        return None;
    }
    let Ok(observation) = observe::sandbox(s) else {
        let meta = s.metadata.as_ref();
        let (ws, name) = meta.map_or(("", ""), |m| (m.workspace.as_str(), m.name.as_str()));
        tracing::warn!(
            workspace = ws,
            name,
            "labelled sandbox with an invalid name skipped"
        );
        return None;
    };
    let agent = labels.get(AGENT).and_then(|a| a.parse::<AgentId>().ok());
    let generation = labels.get(GENERATION).and_then(|g| {
        let parsed = g
            .parse::<u64>()
            .ok()
            .and_then(|n| Generation::new(n).ok())?;
        (parsed.to_string() == *g).then_some(parsed)
    });
    Some(AdoptedSandbox {
        observation,
        agent,
        generation,
    })
}

/// `GetGatewayInfo` and the governed check; never refuses on its own (the reconciler acts on
/// `governed`).
pub(super) async fn info(rt: &OpenShellRuntime) -> Result<RuntimeInfo, RuntimeError> {
    let call = Call::read(rt, "GetGatewayInfo", String::new());
    let resp = run(rt, &call, |mut c| async move {
        c.get_gateway_info(v1::GetGatewayInfoRequest {}).await
    })
    .await?;
    let (governed, missing) = assess(&rt.cfg, &resp);
    Ok(RuntimeInfo {
        runtime: "openshell",
        version: resp.gateway_version.clone(),
        compute_driver: resp
            .compute_drivers
            .first()
            .map(|d| d.name.clone())
            .unwrap_or_default(),
        extensions: resp
            .extensions
            .iter()
            .map(|e| RuntimeExtension {
                name: e.configured_name.clone(),
                version: e.implementation_version.clone(),
            })
            .collect(),
        governed,
        missing,
    })
}

/// Each required extension present with the right kind (the middleware name as a supervisor
/// middleware, every other as a gateway interceptor) and protocol major 1, in every entry of
/// that name; and the expected gateway version unless a mismatch is allowed.
pub(super) fn assess(cfg: &ClientConfig, r: &v1::GetGatewayInfoResponse) -> (bool, Vec<String>) {
    let mut missing = Vec::new();
    for name in &cfg.require_extensions {
        let kind = if *name == cfg.host.middleware_name {
            v1::ExtensionKind::SupervisorMiddleware
        } else {
            v1::ExtensionKind::GatewayInterceptor
        };
        let entries: Vec<_> = r
            .extensions
            .iter()
            .filter(|e| e.configured_name == *name)
            .collect();
        if entries.is_empty() || entries.iter().any(|e| e.kind != i32::from(kind)) {
            missing.push(name.clone());
            continue;
        }
        if entries
            .iter()
            .any(|e| e.protocol_major != EXTENSION_PROTOCOL_MAJOR)
        {
            missing.push(format!("{name}:protocol_major"));
        }
    }
    if r.gateway_version != cfg.expected_gateway_version && !cfg.allow_version_mismatch {
        missing.push("gateway_version".to_owned());
    }
    (missing.is_empty(), missing)
}
