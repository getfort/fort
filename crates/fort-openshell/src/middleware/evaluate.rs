//! `EvaluateHttpRequest`: OpenShell's request to Fort's `EgressRequest` (design/02 §3.1) and the
//! gate's decision back (§3.2). The shell's own refusals are denials with reason codes; only a
//! wrong phase is a gRPC error (§3.2).

use std::collections::HashSet;

use fort_config::gate::GateConfig;
use fort_core::MonotonicInstant;
use fort_core::gate::{EgressRequest, GateDecision, HttpMethod, SandboxDisplay, Scheme, Target};
use fort_core::reason::{ReasonCode, codes};
use tonic::Status;

use super::entry_config;
use super::jwt::VerifiedCaller;
use crate::pb::openshell::middleware::v1::header_mutation::Operation;
use crate::pb::openshell::middleware::v1::{
    Decision, ExistingHeaderAction, HeaderMutation, HttpRequestEvaluation, HttpRequestResult,
    RemoveHeader, SupervisorMiddlewarePhase, WriteHeader,
};

/// The header the relay verifies (design/02 §7).
const ATTEST: &str = "x-fort-attest";

/// Headers OpenShell must not let the agent set (design/02 §3.2).
const FORT_PREFIX: &str = "x-fort-";

/// The mutation limits (design/02 §3.2): 64 mutations and 32 KiB.
const MAX_REMOVED: usize = 63;
const MAX_MUTATION_BYTES: usize = 32 * 1024;

/// Why a request does not reach the gate.
#[derive(Debug)]
pub(crate) enum Refusal {
    /// A gRPC error (a phase Fort did not register for).
    Status(Status),
    /// A denial the shell answers itself.
    Deny(ReasonCode),
}

/// §3.1. `caller` is the verified token; its sandbox must be the context's (ENF-002).
pub(crate) fn to_request(
    cfg: &GateConfig,
    eval: HttpRequestEvaluation,
    caller: &VerifiedCaller,
    received_at: MonotonicInstant,
) -> Result<EgressRequest, Refusal> {
    if eval.phase != i32::from(SupervisorMiddlewarePhase::PreCredentials) {
        return Err(Refusal::Status(Status::invalid_argument("phase")));
    }
    if eval.middleware_name != cfg.registration_name {
        return Err(Refusal::Deny(codes::FAIL_INTERNAL));
    }
    let context = eval.context.unwrap_or_default();
    let sandbox_id = context
        .sandbox_id
        .parse()
        .map_err(|_| Refusal::Deny(codes::DENY_SANDBOX_MISMATCH))?;
    if caller.sandbox_id.as_ref().is_some_and(|s| *s != sandbox_id) {
        return Err(Refusal::Deny(codes::DENY_SANDBOX_MISMATCH));
    }
    let entry = entry_config::parse(eval.config.as_ref())
        .map_err(|_| Refusal::Deny(codes::DENY_ENTRY_CONFIG))?;
    let target = eval.target.unwrap_or_default();
    let target = Target {
        scheme: match target.scheme.to_ascii_lowercase().as_str() {
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            "ws" | "wss" => return Err(Refusal::Deny(codes::DENY_HTTP_METHOD)),
            _ => return Err(Refusal::Deny(codes::DENY_ENTRY_CONFIG)),
        },
        // Lowercased, without the trailing dot of a fully qualified name (design/02 §2.3).
        host: target
            .host
            .strip_suffix('.')
            .unwrap_or(&target.host)
            .to_ascii_lowercase(),
        port: u16::try_from(target.port).map_err(|_| Refusal::Deny(codes::DENY_ENTRY_CONFIG))?,
        method: HttpMethod::from_wire(&target.method),
        path: target.path,
        query: target.query,
    };
    Ok(EgressRequest {
        sandbox_id,
        request_id: context.request_id,
        entry,
        target,
        headers: eval
            .headers
            .into_iter()
            .map(|h| (h.name.to_ascii_lowercase(), h.value))
            .collect(),
        body: eval.body,
        display: SandboxDisplay {
            sandbox_name: context.sandbox,
            workspace: context.workspace,
        },
        received_at,
    })
}

/// §3.2. `headers` are the request's, for the `x-fort-*` removals.
pub(crate) fn to_result(decision: GateDecision, headers: &[(String, String)]) -> HttpRequestResult {
    match decision {
        GateDecision::Allow { stamp: Some(stamp) } => {
            match allow_mutations(headers, stamp.header_value) {
                Some(mutations) => HttpRequestResult {
                    decision: Decision::Allow.into(),
                    header_mutations: mutations,
                    ..HttpRequestResult::default()
                },
                None => deny(&codes::DENY_HEADER_ABUSE),
            }
        }
        // An allow without a stamp would reach the relay unattested (ENF-005).
        GateDecision::Allow { stamp: None } => deny(&codes::FAIL_INTERNAL),
        other => deny(&other.code().unwrap_or(codes::FAIL_INTERNAL)),
    }
}

/// A denial: no mutations, no body, an empty `reason`.
pub(crate) fn deny(code: &ReasonCode) -> HttpRequestResult {
    HttpRequestResult {
        decision: Decision::Deny.into(),
        reason_code: code.as_str().to_owned(),
        ..HttpRequestResult::default()
    }
}

/// Remove every distinct incoming `x-fort-*` header but `x-fort-attest` (first-seen order),
/// then overwrite `x-fort-attest`; `None` past the mutation limits.
fn allow_mutations(headers: &[(String, String)], attest: String) -> Option<Vec<HeaderMutation>> {
    let mut seen = HashSet::new();
    let mut mutations = Vec::new();
    let mut bytes = ATTEST.len() + attest.len();
    for (name, _) in headers {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with(FORT_PREFIX) && lower != ATTEST && seen.insert(lower.clone()) {
            bytes += lower.len();
            mutations.push(HeaderMutation {
                operation: Some(Operation::Remove(RemoveHeader { name: lower })),
            });
        }
    }
    if mutations.len() > MAX_REMOVED || bytes > MAX_MUTATION_BYTES {
        return None;
    }
    mutations.push(HeaderMutation {
        operation: Some(Operation::Write(WriteHeader {
            name: ATTEST.into(),
            value: attest,
            on_existing: ExistingHeaderAction::Overwrite.into(),
        })),
    });
    Some(mutations)
}

#[cfg(test)]
#[path = "evaluate_tests.rs"]
mod tests;
