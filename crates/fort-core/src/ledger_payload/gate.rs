//! Gate and relay payloads (design/04 §2.3 "Agent stream — gate", "— relay").

use std::collections::BTreeMap;

use crate::ids::{ApprovalId, BundleHash, DecisionId, GrantId};
use crate::ledger::{DecisionVerdict, Hash32};
use crate::ledger_payload::{LedgerCall, True, literal_enum, payload};
use crate::mcp::{GrantHash, ServerRef};
use crate::policy_ir::ServerName;
use crate::reason::ReasonCode;

payload! {
    /// `tool_call_decided` and `mcp_decided`: one gate decision over one HTTP request (R59).
    /// Agent-supplied strings (`request_id`, `method`, `tool`) are recorded as received.
    McpDecision {
        decision_id: DecisionId,
        request_id: String,
        sandbox_id: String,
        /// The entry config's `bundle_hash` (POL-006); absent if it did not parse.
        deployment_bundle_hash?: BundleHash,
        http_method: String,
        server: ServerRef,
        transport: McpTransport,
        mcp_revision?: String,
        batch: bool,
        /// One per JSON-RPC message (1–64), or one `transport` item.
        items: Vec<McpItem>,
        latency_us: u32,
        /// Set only when a deadline fired after a grant commit (design/02 §6.3).
        grant_consumed_without_allow?: True,
    }
}

literal_enum! {
    /// How the request reached the gate.
    McpTransport {
        Post => "post",
        GetStream => "get_stream",
        DeleteSession => "delete_session",
    }
}

payload! {
    /// One JSON-RPC message of a gate decision.
    McpItem {
        index: u16,
        kind: McpItemKind,
        method?: String,
        tool?: String,
        call?: LedgerCall,
        call_bytes?: u32,
        call_omitted?: CallOmitted,
        call_hash?: Hash32,
        /// Present whenever the verdict before grants was `ask`.
        grant_hash?: GrantHash,
        verdict: DecisionVerdict,
        reason_code?: ReasonCode,
        rule_ids: Vec<String>,
        /// The approval this item opened or reused.
        approval_id?: ApprovalId,
        /// The grant it consumed (grant consumption has no entry of its own).
        grant_id?: GrantId,
    }
}

literal_enum! {
    /// What a gate item is.
    McpItemKind {
        Call => "call",
        Notification => "notification",
        Response => "response",
        Transport => "transport",
    }
}

literal_enum! {
    /// Why a call was not recorded (design/04 §3.3).
    CallOmitted {
        TooLarge => "too_large",
        Disabled => "disabled",
    }
}

payload! {
    /// `gate_overload`: unrecorded refusals per code over a window (ENF-022).
    GateOverload {
        window_ms: u32,
        counts_by_code: BTreeMap<ReasonCode, u32>,
    }
}

payload! {
    /// `tool_call_result`: status and sizes of one forwarded request, never content (TLH-015).
    ToolCallResult {
        decision_id: DecisionId,
        server: ServerName,
        method: String,
        status: u16,
        duration_ms: u32,
        req_bytes: u32,
        resp_bytes: u32,
        rev: u32,
    }
}
