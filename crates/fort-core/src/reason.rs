//! Reason codes: what an agent and the ledger see for every non-allow decision (ENF-010).
//!
//! Every code matches `^arc_(deny|ask|stop|fail)_[a-z0-9_]{1,55}$` (at most 64 bytes, OpenShell's
//! `reason_code` limit). Fixed codes are the constants of [`codes`], checked when the crate
//! compiles; composed codes (`arc_ask_<approval id>`, `arc_deny_<reason slug>`, …) fall back to
//! `arc_fail_internal` if they would be invalid, so a reason code is never malformed and never
//! turns a refusal into anything else (design/02 §8.1, ENF-011).

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::InvalidValue;
use crate::ids::ApprovalId;
use crate::limiter::LimitReason;
use crate::policy_ir::{RESERVED_REASON_PREFIXES, ReasonSlug};
use crate::signal::SignalId;

/// A validated reason code.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ReasonCode(Cow<'static, str>);

/// The class of a reason code: what the agent should do next (design/02 §8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReasonClass {
    /// Policy or protocol refusal; retrying unchanged will not help.
    Deny,
    /// Human approval pending; retry the identical call after approval.
    Ask,
    /// The agent is stopped.
    Stop,
    /// Fort could not decide; retry later with backoff.
    Fail,
}

const CLASSES: [(&str, ReasonClass); 4] = [
    ("arc_deny_", ReasonClass::Deny),
    ("arc_ask_", ReasonClass::Ask),
    ("arc_stop_", ReasonClass::Stop),
    ("arc_fail_", ReasonClass::Fail),
];

/// The longest suffix after `arc_<class>_`.
pub const MAX_SUFFIX_LEN: usize = 55;

impl ReasonCode {
    /// Validates `s` against the ENF-010 pattern. It does not refuse reserved prefixes: it reads
    /// codes back from the store, the ledger and the wire, `arc_deny_declined_<id>` included.
    /// Codes the gate emits are built with `compose` and the named constructors.
    pub fn new(s: impl Into<String>) -> Result<Self, InvalidValue> {
        let s = s.into();
        if is_reason_code(s.as_bytes()) {
            Ok(Self(Cow::Owned(s)))
        } else {
            Err(InvalidValue::new(
                "ReasonCode",
                "must match ^arc_(deny|ask|stop|fail)_[a-z0-9_]{1,55}$",
            ))
        }
    }

    /// `arc_<class>_<suffix>`, or `arc_fail_internal` if that is not a valid code or is a form
    /// only a named constructor or constant may build:
    /// - any `arc_ask_*` ([`Self::ask`]: it names an approval);
    /// - a deny under a prefix reserved for gate codes (`declined_`, `mcp_`, `a2a_`, `limit_`;
    ///   [`Self::declined`], [`Self::limit`], the constants);
    /// - `arc_stop_signal_*` ([`Self::stop_signal`]);
    /// - `arc_fail_a2a_*` and `arc_fail_policy_*` (the constants of [`codes`]).
    pub fn compose(class: ReasonClass, suffix: &str) -> Self {
        let reserved: &[&str] = match class {
            ReasonClass::Ask => &[""],
            ReasonClass::Deny => RESERVED_REASON_PREFIXES,
            ReasonClass::Stop => &["signal_"],
            ReasonClass::Fail => &["a2a_", "policy_"],
        };
        if reserved.iter().any(|p| suffix.starts_with(p)) {
            return codes::FAIL_INTERNAL;
        }
        Self::compose_unguarded(class, suffix)
    }

    /// `compose` without the reserved-prefix guard, for the constructors that own a prefix.
    fn compose_unguarded(class: ReasonClass, suffix: &str) -> Self {
        let prefix = CLASSES
            .iter()
            .find(|(_, c)| *c == class)
            .map_or("arc_fail_", |(p, _)| *p);
        Self::new(format!("{prefix}{suffix}")).unwrap_or(codes::FAIL_INTERNAL)
    }

    /// `arc_ask_<lowercase approval id>`: the approval this call waits for.
    pub fn ask(id: ApprovalId) -> Self {
        Self::compose_unguarded(ReasonClass::Ask, &id.to_lowercase())
    }

    /// `arc_deny_declined_<lowercase approval id>`: a human denied the identical call (ENF-018).
    pub fn declined(id: ApprovalId) -> Self {
        Self::compose_unguarded(
            ReasonClass::Deny,
            &format!("declined_{}", id.to_lowercase()),
        )
    }

    /// `arc_deny_<reason>`: a deny rule matched (design/01 §2.4.6). A reason starting with a
    /// prefix reserved for gate codes (`declined_`, `mcp_`, `a2a_`, `limit_`; the compiler's
    /// E0505) gives `arc_fail_internal`, so a rule can never pose as a human denial
    /// ([`Self::approval_id`]) or a gate refusal. The engine's fixed reasons are reserved
    /// suffixes, not prefixes, and compose as usual.
    pub fn deny(reason: &ReasonSlug) -> Self {
        Self::compose(ReasonClass::Deny, reason.as_str())
    }

    /// `arc_deny_limit_<limiter reason>` (reserved; no limiter refuses in v0). A `LimitReason` is
    /// at most 40 characters of `[a-z0-9_]`, so the code is always valid.
    pub fn limit(reason: &LimitReason) -> Self {
        Self::compose_unguarded(ReasonClass::Deny, &format!("limit_{reason}"))
    }

    /// `arc_stop_signal_<signal id>` (reserved; no signal stops in v0). A `SignalId` is at most
    /// 40 characters of `[a-z0-9_]`, so the code is always valid.
    pub fn stop_signal(signal: &SignalId) -> Self {
        Self::compose_unguarded(ReasonClass::Stop, &format!("signal_{signal}"))
    }

    /// The code text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The class of this code.
    pub fn class(&self) -> ReasonClass {
        CLASSES
            .iter()
            .find(|(p, _)| self.0.starts_with(p))
            .map_or(ReasonClass::Fail, |(_, c)| *c)
    }

    /// The approval named by `arc_ask_<id>` or `arc_deny_declined_<id>` (design/09 I-6).
    pub fn approval_id(&self) -> Option<ApprovalId> {
        self.0
            .strip_prefix(codes::ASK_PREFIX)
            .or_else(|| self.0.strip_prefix(codes::DECLINED_PREFIX))?
            .parse()
            .ok()
    }

    /// A fixed code, validated at compile time when used in a `const`.
    const fn fixed(s: &'static str) -> Self {
        assert!(is_reason_code(s.as_bytes()), "invalid fixed reason code");
        Self(Cow::Borrowed(s))
    }
}

/// The ENF-010 pattern, as a `const fn` so fixed codes are checked at compile time.
const fn is_reason_code(s: &[u8]) -> bool {
    let Some(suffix) = strip_class(s) else {
        return false;
    };
    if suffix.is_empty() || suffix.len() > MAX_SUFFIX_LEN {
        return false;
    }
    let mut rest = suffix;
    while let [c, tail @ ..] = rest {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_') {
            return false;
        }
        rest = tail;
    }
    true
}

const fn strip_class(s: &[u8]) -> Option<&[u8]> {
    let mut classes: &[(&str, ReasonClass)] = &CLASSES;
    while let [(prefix, _), tail @ ..] = classes {
        if let Some(rest) = strip_prefix(s, prefix.as_bytes()) {
            return Some(rest);
        }
        classes = tail;
    }
    None
}

const fn strip_prefix<'a>(mut s: &'a [u8], mut prefix: &[u8]) -> Option<&'a [u8]> {
    while let [p, p_tail @ ..] = prefix {
        match s {
            [c, s_tail @ ..] if *c == *p => {
                s = s_tail;
                prefix = p_tail;
            }
            _ => return None,
        }
    }
    Some(s)
}

impl fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ReasonCode {
    type Err = InvalidValue;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<String> for ReasonCode {
    type Error = InvalidValue;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::new(s)
    }
}

impl From<ReasonCode> for String {
    fn from(c: ReasonCode) -> String {
        c.0.into_owned()
    }
}

/// Every fixed reason code of design/02 §8.1 (also the retry codes of design/03 §3.17), and the
/// prefixes of the composed ones. Later tasks use these and never spell a code by hand.
pub mod codes {
    use super::ReasonCode;

    /// `arc_ask_<lowercase approval id>` ([`ReasonCode::ask`]).
    pub const ASK_PREFIX: &str = "arc_ask_";
    /// `arc_deny_<reason slug>` of a matched deny rule ([`ReasonCode::deny`]).
    pub const DENY_PREFIX: &str = "arc_deny_";
    /// `arc_deny_declined_<lowercase approval id>` ([`ReasonCode::declined`], ENF-018).
    pub const DECLINED_PREFIX: &str = "arc_deny_declined_";
    /// `arc_deny_limit_<limiter reason>` (reserved).
    pub const LIMIT_PREFIX: &str = "arc_deny_limit_";
    /// `arc_stop_signal_<signal id>` (reserved).
    pub const STOP_SIGNAL_PREFIX: &str = "arc_stop_signal_";
    /// `arc_fail_policy_<engine failure>`.
    pub const FAIL_POLICY_PREFIX: &str = "arc_fail_policy_";
    /// Reserved for agent-to-agent denials (design/13).
    pub const A2A_DENY_PREFIX: &str = "arc_deny_a2a_";
    /// Reserved for agent-to-agent failures (design/13).
    pub const A2A_FAIL_PREFIX: &str = "arc_fail_a2a_";

    /// `arc_deny_no_matching_rule`: No rule matched; the default is deny (POL-008).
    pub const DENY_NO_MATCHING_RULE: ReasonCode = ReasonCode::fixed("arc_deny_no_matching_rule");
    /// `arc_deny_unknown_tool`: Tool not declared for this server in the bundle (POL-023).
    pub const DENY_UNKNOWN_TOOL: ReasonCode = ReasonCode::fixed("arc_deny_unknown_tool");
    /// `arc_deny_tool_server_not_allowed`: Server not in the agent's `tool_access` (POL-023).
    pub const DENY_TOOL_SERVER_NOT_ALLOWED: ReasonCode =
        ReasonCode::fixed("arc_deny_tool_server_not_allowed");
    /// `arc_deny_arguments_not_object`: `arguments` not an object (engine step 1; unreachable through the gate, R94).
    pub const DENY_ARGUMENTS_NOT_OBJECT: ReasonCode =
        ReasonCode::fixed("arc_deny_arguments_not_object");
    /// `arc_deny_method_not_allowed`: MCP method not in the allowlist (ENF-006).
    pub const DENY_METHOD_NOT_ALLOWED: ReasonCode =
        ReasonCode::fixed("arc_deny_method_not_allowed");
    /// `arc_deny_transport_not_allowed`: GET stream, DELETE or client response disabled by policy.
    pub const DENY_TRANSPORT_NOT_ALLOWED: ReasonCode =
        ReasonCode::fixed("arc_deny_transport_not_allowed");
    /// `arc_deny_approval_cap`: Pending approvals cap reached (APR-007, APR-009).
    pub const DENY_APPROVAL_CAP: ReasonCode = ReasonCode::fixed("arc_deny_approval_cap");
    /// `arc_deny_approval_rate`: Approval open rate exceeded (APR-010).
    pub const DENY_APPROVAL_RATE: ReasonCode = ReasonCode::fixed("arc_deny_approval_rate");
    /// `arc_deny_sandbox_unknown`: Sandbox id not bound (ENF-001).
    pub const DENY_SANDBOX_UNKNOWN: ReasonCode = ReasonCode::fixed("arc_deny_sandbox_unknown");
    /// `arc_deny_sandbox_mismatch`: Entry config differs from the binding, or JWT sandbox differs from the context (ENF-001, ENF-002).
    pub const DENY_SANDBOX_MISMATCH: ReasonCode = ReasonCode::fixed("arc_deny_sandbox_mismatch");
    /// `arc_deny_entry_config`: Entry config malformed or of an unsupported kind.
    pub const DENY_ENTRY_CONFIG: ReasonCode = ReasonCode::fixed("arc_deny_entry_config");
    /// `arc_deny_target_unknown`: Host, port or scheme is not the relay.
    pub const DENY_TARGET_UNKNOWN: ReasonCode = ReasonCode::fixed("arc_deny_target_unknown");
    /// `arc_deny_server_unknown`: Path does not name a server bound to this agent.
    pub const DENY_SERVER_UNKNOWN: ReasonCode = ReasonCode::fixed("arc_deny_server_unknown");
    /// `arc_deny_a2a_not_enabled`: `/agents/<id>/mcp` in v0 (design/13).
    pub const DENY_A2A_NOT_ENABLED: ReasonCode = ReasonCode::fixed("arc_deny_a2a_not_enabled");
    /// `arc_deny_header_abuse`: More than 63 distinct `x-fort-*` request headers.
    pub const DENY_HEADER_ABUSE: ReasonCode = ReasonCode::fixed("arc_deny_header_abuse");
    /// `arc_deny_http_method`: HTTP method or scheme not usable for MCP.
    pub const DENY_HTTP_METHOD: ReasonCode = ReasonCode::fixed("arc_deny_http_method");
    /// `arc_deny_mcp_query`: Query string on an MCP endpoint.
    pub const DENY_MCP_QUERY: ReasonCode = ReasonCode::fixed("arc_deny_mcp_query");
    /// `arc_deny_mcp_content_type`: Missing or non-JSON content type.
    pub const DENY_MCP_CONTENT_TYPE: ReasonCode = ReasonCode::fixed("arc_deny_mcp_content_type");
    /// `arc_deny_mcp_too_large`: Body over the gate limit.
    pub const DENY_MCP_TOO_LARGE: ReasonCode = ReasonCode::fixed("arc_deny_mcp_too_large");
    /// `arc_deny_mcp_json`: Invalid JSON: syntax, UTF-8, BOM, trailing data, lone surrogate.
    pub const DENY_MCP_JSON: ReasonCode = ReasonCode::fixed("arc_deny_mcp_json");
    /// `arc_deny_mcp_duplicate_key`: Duplicate object key (MCP-006).
    pub const DENY_MCP_DUPLICATE_KEY: ReasonCode = ReasonCode::fixed("arc_deny_mcp_duplicate_key");
    /// `arc_deny_mcp_depth`: Depth, member or string limits exceeded.
    pub const DENY_MCP_DEPTH: ReasonCode = ReasonCode::fixed("arc_deny_mcp_depth");
    /// `arc_deny_mcp_number_range`: Number magnitude over 2^53-1 or non-finite (MCP-007).
    pub const DENY_MCP_NUMBER_RANGE: ReasonCode = ReasonCode::fixed("arc_deny_mcp_number_range");
    /// `arc_deny_mcp_jsonrpc`: Not JSON-RPC 2.0, bad id or bad method.
    pub const DENY_MCP_JSONRPC: ReasonCode = ReasonCode::fixed("arc_deny_mcp_jsonrpc");
    /// `arc_deny_mcp_batch`: Batch empty, too large or not allowed; initialize in a batch.
    pub const DENY_MCP_BATCH: ReasonCode = ReasonCode::fixed("arc_deny_mcp_batch");
    /// `arc_deny_mcp_version`: Unsupported or malformed `MCP-Protocol-Version`.
    pub const DENY_MCP_VERSION: ReasonCode = ReasonCode::fixed("arc_deny_mcp_version");
    /// `arc_deny_mcp_tool_call`: Bad `tools/call` shape, tool name, notification form or params keys (ENF-021).
    pub const DENY_MCP_TOOL_CALL: ReasonCode = ReasonCode::fixed("arc_deny_mcp_tool_call");
    /// `arc_stop_agent`: The agent is stopped (ENF-003).
    pub const STOP_AGENT: ReasonCode = ReasonCode::fixed("arc_stop_agent");
    /// `arc_stop_all`: Global stop.
    pub const STOP_ALL: ReasonCode = ReasonCode::fixed("arc_stop_all");
    /// `arc_stop_tree`: An ancestor is stopped (reserved, design/13).
    pub const STOP_TREE: ReasonCode = ReasonCode::fixed("arc_stop_tree");
    /// `arc_fail_internal`: Invariant violated or unexpected error (ENF-011).
    pub const FAIL_INTERNAL: ReasonCode = ReasonCode::fixed("arc_fail_internal");
    /// `arc_fail_timeout`: The 400 ms decision deadline passed.
    pub const FAIL_TIMEOUT: ReasonCode = ReasonCode::fixed("arc_fail_timeout");
    /// `arc_fail_overloaded`: In-flight caps reached.
    pub const FAIL_OVERLOADED: ReasonCode = ReasonCode::fixed("arc_fail_overloaded");
    /// `arc_fail_ledger_backpressure`: Ledger queue full (LED-005).
    pub const FAIL_LEDGER_BACKPRESSURE: ReasonCode =
        ReasonCode::fixed("arc_fail_ledger_backpressure");
    /// `arc_fail_ledger_unavailable`: Ledger writer stopped.
    pub const FAIL_LEDGER_UNAVAILABLE: ReasonCode =
        ReasonCode::fixed("arc_fail_ledger_unavailable");
    /// `arc_fail_ledger_disk`: Free disk below `ledger.critical_free_bytes` (LED-019, R35).
    pub const FAIL_LEDGER_DISK: ReasonCode = ReasonCode::fixed("arc_fail_ledger_disk");
    /// `arc_fail_policy_eval`: Policy engine `Error{Eval}` (POL-018).
    pub const FAIL_POLICY_EVAL: ReasonCode = ReasonCode::fixed("arc_fail_policy_eval");
    /// `arc_fail_policy_request`: Policy engine `Error{Request}` (POL-018).
    pub const FAIL_POLICY_REQUEST: ReasonCode = ReasonCode::fixed("arc_fail_policy_request");
    /// `arc_fail_policy_internal`: Policy engine `Error{Internal}` (POL-018).
    pub const FAIL_POLICY_INTERNAL: ReasonCode = ReasonCode::fixed("arc_fail_policy_internal");
    /// `arc_fail_policy_unsupported`: Policy engine `Error{Unsupported}` (POL-018).
    pub const FAIL_POLICY_UNSUPPORTED: ReasonCode =
        ReasonCode::fixed("arc_fail_policy_unsupported");
    /// `arc_fail_policy_unavailable`: No policy could be loaded at startup (design/01 §4).
    pub const FAIL_POLICY_UNAVAILABLE: ReasonCode =
        ReasonCode::fixed("arc_fail_policy_unavailable");
    /// `arc_fail_store`: Store write failed or timed out.
    pub const FAIL_STORE: ReasonCode = ReasonCode::fixed("arc_fail_store");
    /// `arc_fail_policy_unloaded`: No active bundle loaded yet (R58).
    pub const FAIL_POLICY_UNLOADED: ReasonCode = ReasonCode::fixed("arc_fail_policy_unloaded");
    /// `arc_fail_draining`: The daemon is shutting down.
    pub const FAIL_DRAINING: ReasonCode = ReasonCode::fixed("arc_fail_draining");

    /// Every fixed code above.
    pub const ALL: &[ReasonCode] = &[
        DENY_NO_MATCHING_RULE,
        DENY_UNKNOWN_TOOL,
        DENY_TOOL_SERVER_NOT_ALLOWED,
        DENY_ARGUMENTS_NOT_OBJECT,
        DENY_METHOD_NOT_ALLOWED,
        DENY_TRANSPORT_NOT_ALLOWED,
        DENY_APPROVAL_CAP,
        DENY_APPROVAL_RATE,
        DENY_SANDBOX_UNKNOWN,
        DENY_SANDBOX_MISMATCH,
        DENY_ENTRY_CONFIG,
        DENY_TARGET_UNKNOWN,
        DENY_SERVER_UNKNOWN,
        DENY_A2A_NOT_ENABLED,
        DENY_HEADER_ABUSE,
        DENY_HTTP_METHOD,
        DENY_MCP_QUERY,
        DENY_MCP_CONTENT_TYPE,
        DENY_MCP_TOO_LARGE,
        DENY_MCP_JSON,
        DENY_MCP_DUPLICATE_KEY,
        DENY_MCP_DEPTH,
        DENY_MCP_NUMBER_RANGE,
        DENY_MCP_JSONRPC,
        DENY_MCP_BATCH,
        DENY_MCP_VERSION,
        DENY_MCP_TOOL_CALL,
        STOP_AGENT,
        STOP_ALL,
        STOP_TREE,
        FAIL_INTERNAL,
        FAIL_TIMEOUT,
        FAIL_OVERLOADED,
        FAIL_LEDGER_BACKPRESSURE,
        FAIL_LEDGER_UNAVAILABLE,
        FAIL_LEDGER_DISK,
        FAIL_POLICY_EVAL,
        FAIL_POLICY_REQUEST,
        FAIL_POLICY_INTERNAL,
        FAIL_POLICY_UNSUPPORTED,
        FAIL_POLICY_UNAVAILABLE,
        FAIL_STORE,
        FAIL_POLICY_UNLOADED,
        FAIL_DRAINING,
    ];
}

#[cfg(test)]
#[path = "reason_tests.rs"]
mod tests;
