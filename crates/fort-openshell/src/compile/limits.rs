//! Refusals before anything reaches OpenShell, all `CompileError::Limit`: the gateway limits of
//! design/06 §3.12.4, and fail-closed guards against an intent the policy compiler should never
//! produce (POL-019, defence in depth).

use std::collections::BTreeMap;

use fort_core::policy_ir::RuntimeIntent;
use prost::Message as _;

use super::CompileError;
use crate::pb::openshell::sandbox::v1::SandboxPolicy;

const MAX_POLICY_BYTES: usize = 262_144;
const MAX_PROVIDERS: usize = 32;
const MAX_ENV: usize = 128;
const MAX_ENV_KEY: usize = 256;
const MAX_ENV_VALUE: usize = 8_192;
const MAX_LABEL: usize = 63;

const fn limit(what: &'static str) -> CompileError {
    CompileError::Limit { what }
}

/// The intent itself: no `*`/`**` host, binaries everywhere, MCP versions and a body limit.
pub(crate) fn guard(intent: &RuntimeIntent) -> Result<(), CompileError> {
    if intent.binaries.is_empty() {
        return Err(limit("binaries (an agent needs at least one)"));
    }
    for e in &intent.egress {
        if matches!(e.host.as_str(), "*" | "**") {
            return Err(limit("egress host (`*` or `**` alone is refused, POL-019)"));
        }
        if e.binaries.is_empty() {
            return Err(limit("egress binaries (every rule names at least one)"));
        }
    }
    for t in &intent.tool_endpoints {
        if t.mcp_versions.is_empty() {
            return Err(limit("tool endpoint MCP versions (at least one, POL-005)"));
        }
        if t.max_body_bytes == 0 {
            return Err(limit("tool endpoint body limit (must be set, POL-005)"));
        }
    }
    Ok(())
}

/// design/06 §3.12.4's gateway limits on the compiled request.
pub(crate) fn check(
    intent: &RuntimeIntent,
    policy: &SandboxPolicy,
    labels: &BTreeMap<String, String>,
    env: &BTreeMap<String, String>,
) -> Result<(), CompileError> {
    if policy.encoded_len() > MAX_POLICY_BYTES {
        return Err(limit("serialised policy (262144 bytes)"));
    }
    if intent.providers.len() > MAX_PROVIDERS {
        return Err(limit("providers (32)"));
    }
    if env.len() > MAX_ENV {
        return Err(limit("environment entries (128)"));
    }
    if env.keys().any(|k| k.len() > MAX_ENV_KEY) {
        return Err(limit("environment key (256 bytes)"));
    }
    if env.values().any(|v| v.len() > MAX_ENV_VALUE) {
        return Err(limit("environment value (8192 bytes)"));
    }
    let label_ok = |v: &String| {
        v.len() <= MAX_LABEL
            && v.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
    };
    if !labels.values().all(label_ok) {
        return Err(limit("label value (63 of A-Za-z0-9_.-)"));
    }
    Ok(())
}
