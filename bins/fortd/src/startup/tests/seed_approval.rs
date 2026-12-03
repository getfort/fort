//! A pending approval seeded through the store (fortd's tests hold no SQL, ARC-009).

use fort_core::OrgId;
use fort_store::sqlite::SqliteStore;
use fort_store::types::TimestampMs;
use ulid::Ulid;

use super::seed::Stopped;

/// A pending approval for `d`'s sandbox, opened `ahead_ms` after the real clock's now: as if
/// the clock had gone back that far while fortd was down.
pub(crate) async fn future_approval(
    s: &SqliteStore,
    d: &Stopped,
    ahead_ms: i64,
) -> fort_core::ApprovalId {
    use fort_core::approval::{Approval, ApprovalOrigin, ApprovalState};
    use fort_core::mcp::{CanonicalCall, ServerRef};
    use fort_core::policy_ir::StepUpRequirement;
    use fort_store::repos::ApprovalRepo;
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let opened = i64::try_from(wall.as_millis()).unwrap() + ahead_ms;
    let rec = fort_store::repos::AgentRepo::get(s, d.agent.id)
        .await
        .unwrap()
        .unwrap();
    let id = fort_core::ApprovalId::from_ulid(Ulid::generate());
    let a = Approval {
        id,
        org_id: OrgId::default(),
        project_id: d.agent.project_id,
        agent_id: d.agent.id,
        generation: d.generation,
        bundle_hash: d.bundle,
        opening_apply: rec.policy_apply_id,
        grant_hash: fort_core::mcp::GrantHash::from_bytes([4; 32]),
        server: ServerRef {
            scheme: "http".to_owned(),
            host: "host.openshell.internal".to_owned(),
            port: 7450,
            path: "/tools/ops/mcp".to_owned(),
        },
        tool: "restart".to_owned(),
        canonical_call: CanonicalCall::from_jcs(br#"{"arguments":{}}"#.to_vec()).unwrap(),
        rule_ids: vec![],
        required_approvals: 1,
        widen_allowed: true,
        step_up: StepUpRequirement::Any,
        state: ApprovalState::Pending,
        refusal_reason: None,
        requested_at: TimestampMs::from_millis(opened),
        expires_at: TimestampMs::from_millis(opened + 3_600_000),
        decided_at: None,
        origin: ApprovalOrigin {
            sandbox_id: d.sandbox.clone(),
            decision_id: fort_core::DecisionId::from_ulid(Ulid::generate()),
            request_id: "r-rollback".to_owned(),
        },
        slack: None,
        caller_chain: vec![],
    };
    let _opened = s.open(&a, &[]).await.unwrap();
    id
}
