//! Approvals and agents for this crate's unit tests.

#![allow(clippy::unwrap_used)]

use fort_core::approval::{Approval, ApprovalOrigin, ApprovalState};
use fort_core::ids::AgentRef;
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::policy_ir::{AgentName, ProjectName, RuleId, StepUpRequirement};
use fort_core::{
    AgentId, ApprovalId, BundleHash, DecisionId, Generation, OrgId, ProjectId, SandboxId,
    TimestampMs,
};
use serde_json::{Value, json};
use ulid::Ulid;

/// 2026-10-20 14:22:00 UTC.
pub(crate) const NOW: TimestampMs = TimestampMs::from_millis(1_792_506_120_000);

/// An approval of `tool` whose stored call has `args` as its arguments; `n` varies its ids.
pub(crate) fn approval(n: u64, tool: &str, args: &Value) -> Approval {
    let call = json!({"arguments": args, "server": "ops", "tool": tool});
    let jcs = serde_jcs::to_vec(&call).unwrap();
    let mut hash = [0x16; 32];
    hash[0] = u8::try_from(n % 256).unwrap();
    Approval {
        id: ApprovalId::from_ulid(Ulid::from_parts(1, u128::from(n))),
        org_id: OrgId::default(),
        project_id: ProjectId::from_ulid(Ulid::from_parts(2, 1)),
        agent_id: AgentId::from_ulid(Ulid::from_parts(3, 1)),
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([7; 32]),
        opening_apply: None,
        grant_hash: GrantHash::from_bytes(hash),
        server: ServerRef {
            scheme: "http".to_owned(),
            host: "host.openshell.internal".to_owned(),
            port: 7450,
            path: "/tools/ops/mcp".to_owned(),
        },
        tool: tool.to_owned(),
        canonical_call: CanonicalCall::from_jcs(jcs).unwrap(),
        rule_ids: vec![RuleId::new("ops/agents/sre#restart").unwrap()],
        required_approvals: 1,
        widen_allowed: true,
        step_up: StepUpRequirement::Any,
        state: ApprovalState::Pending,
        refusal_reason: None,
        requested_at: NOW,
        expires_at: TimestampMs::from_millis(NOW.as_millis() + 600_000),
        decided_at: None,
        origin: ApprovalOrigin {
            sandbox_id: SandboxId::new("sbx-1").unwrap(),
            decision_id: DecisionId::from_ulid(Ulid::from_parts(4, 1)),
            request_id: "r".to_owned(),
        },
        slack: None,
        caller_chain: Vec::new(),
    }
}

/// The agent `sre` of project `ops`.
pub(crate) fn agent() -> AgentRef {
    AgentRef {
        id: AgentId::from_ulid(Ulid::from_parts(3, 1)),
        project_id: ProjectId::from_ulid(Ulid::from_parts(2, 1)),
        project_name: ProjectName::new("ops").unwrap(),
        name: AgentName::new("sre").unwrap(),
    }
}
