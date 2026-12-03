use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use crate::ids::{AgentRef, ProjectId};
use crate::policy_ir::{AgentKey, PolicyIr};
use crate::reason::codes;

fn request() -> EgressRequest {
    EgressRequest {
        sandbox_id: SandboxId::new("5f0c2a9e-6b1d-4c3e-9a7f-2d8e1b4c6a90").unwrap(),
        request_id: "r-1".into(),
        entry: EntryConfig {
            agent_id: "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".parse().unwrap(),
            generation: Generation::FIRST,
            bundle_hash: BundleHash::NONE,
            kind: EntryKind::Mcp,
        },
        target: Target {
            scheme: Scheme::Http,
            host: "host.openshell.internal".into(),
            port: 7450,
            method: HttpMethod::Post,
            path: "/tools/ops/mcp".into(),
            query: String::new(),
        },
        headers: vec![("x-api-key".into(), "s3cret-header".into())],
        body: br#"{"arguments":{"password":"s3cret-body"}}"#.to_vec(),
        display: SandboxDisplay {
            sandbox_name: "a1".into(),
            workspace: "sre".into(),
        },
        received_at: MonotonicInstant(0),
    }
}

#[test]
fn egress_request_debug_hides_values_and_body() {
    let shown = format!("{:?}", request());
    assert!(shown.contains("x-api-key"));
    assert!(!shown.contains("s3cret"), "{shown}");
}

#[test]
fn attestation_debug_hides_header() {
    let a = Attestation {
        header_value: "v1.claims.mac".into(),
    };
    assert_eq!(format!("{a:?}"), "Attestation([redacted])");
}

struct DenyAll;

#[async_trait]
impl ToolCallGate for DenyAll {
    async fn evaluate(&self, _r: EgressRequest) -> GateDecision {
        GateDecision::deny(codes::FAIL_INTERNAL)
    }
}

fn registry(_: Option<&dyn GateRegistry>) {}
fn tap(_: Option<&dyn ProbeTap>) {}
fn model(_: Option<&dyn ModelCallGate>) {}
fn inflight(_: Option<&dyn Inflight>) {}

#[test]
fn gate_traits_are_object_safe() {
    let gate: Arc<dyn ToolCallGate> = Arc::new(DenyAll);
    let _ = gate;
    registry(None);
    tap(None);
    model(None);
    inflight(None);
    let ids: AgentIds = BTreeMap::new();
    assert!(ids.is_empty());
}

#[test]
fn gate_error_names_missing_agents() {
    let key = crate::policy_ir::AgentKey {
        project: "sre".parse().unwrap(),
        agent: "a".parse().unwrap(),
    };
    let e = GateError::IdsMismatch { missing: vec![key] };
    assert_eq!(e.to_string(), "agent ids missing");
}

#[test]
fn gate_decision_codes_follow_the_variant() {
    let id: ApprovalId = "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap();
    assert_eq!(GateDecision::ask(id), GateDecision::Ask { approval: id });
    assert_eq!(GateDecision::ask(id).code(), Some(ReasonCode::ask(id)));
    assert_eq!(
        GateDecision::deny(codes::STOP_ALL).code(),
        Some(codes::STOP_ALL)
    );
    assert_eq!(
        GateDecision::Allow { stamp: None }.code(),
        None,
        "an allow carries no reason code"
    );
    // An ask code is not a denial, however the `Deny` is built.
    let ask_code = ReasonCode::ask(id);
    assert_eq!(
        GateDecision::deny(ask_code.clone()).code(),
        Some(codes::FAIL_INTERNAL)
    );
    let direct = GateDecision::Deny {
        code: DenyCode::new(ask_code),
    };
    assert_eq!(direct.code(), Some(codes::FAIL_INTERNAL));
    assert_eq!(
        DenyCode::new(codes::DENY_MCP_JSON).as_code(),
        &codes::DENY_MCP_JSON
    );
}

#[test]
fn target_debug_hides_query() {
    let mut r = request();
    r.target.query = "token=s3cret-query".into();
    let shown = format!("{r:?}");
    assert!(!shown.contains("s3cret"), "{shown}");
    assert!(shown.contains("query_len: 18"), "{shown}");
}

#[test]
fn entry_kind_and_method_wire_text() {
    assert_eq!("mcp".parse::<EntryKind>().unwrap(), EntryKind::Mcp);
    assert_eq!(EntryKind::Model.as_str(), "model");
    assert!("MCP".parse::<EntryKind>().is_err());
    assert_eq!(HttpMethod::from_wire("post"), HttpMethod::Post);
    assert_eq!(
        HttpMethod::from_wire("patch"),
        HttpMethod::Other("PATCH".into())
    );
    assert_eq!(HttpMethod::from_wire("patch").as_str(), "PATCH");
    assert_eq!("model".parse::<EntryKind>().unwrap(), EntryKind::Model);
    assert_eq!(EntryKind::Mcp.as_str(), "mcp");
    for (wire, method) in [
        ("get", HttpMethod::Get),
        ("Post", HttpMethod::Post),
        ("DELETE", HttpMethod::Delete),
    ] {
        assert_eq!(HttpMethod::from_wire(wire), method);
        assert_eq!(method.as_str(), wire.to_ascii_uppercase());
    }
}

fn key(project: &str, agent: &str) -> AgentKey {
    AgentKey {
        project: project.parse().unwrap(),
        agent: agent.parse().unwrap(),
    }
}

fn agent_ref(id: &str, project: &str, agent: &str) -> AgentRef {
    AgentRef {
        id: id.parse().unwrap(),
        project_id: "01JB8Z5Q3W4X6Y7Z8A9BCDEFGJ".parse::<ProjectId>().unwrap(),
        project_name: project.parse().unwrap(),
        name: agent.parse().unwrap(),
    }
}

const ID_A: &str = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH";
const ID_B: &str = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGK";

fn mismatch(keys: &[AgentKey]) -> Result<(), GateError> {
    Err(GateError::IdsMismatch {
        missing: keys.to_vec(),
    })
}

#[test]
fn agent_ids_must_cover_the_ir() {
    let ir = crate::policy_ir::ir_fixture::fixture();
    let sre = key("sre", "sre-agent");
    assert_eq!(
        check_agent_ids(&ir, &AgentIds::new()),
        mismatch(std::slice::from_ref(&sre))
    );
    let good = AgentIds::from([(sre.clone(), agent_ref(ID_A, "sre", "sre-agent"))]);
    assert_eq!(check_agent_ids(&ir, &good), Ok(()));
}

#[test]
fn agent_ids_must_match_their_keys() {
    let ir = crate::policy_ir::ir_fixture::fixture();
    let sre = key("sre", "sre-agent");
    let swapped = AgentIds::from([(sre.clone(), agent_ref(ID_A, "sre", "other"))]);
    assert_eq!(check_agent_ids(&ir, &swapped), mismatch(&[sre]));
}

// R80: one id names one agent, so two IR agents never share an `AgentView`.
#[test]
fn agent_ids_must_be_distinct() {
    let ir = crate::policy_ir::ir_fixture::fixture();
    let (sre, other) = (key("sre", "sre-agent"), key("sre", "other"));
    let shared = AgentIds::from([
        (sre.clone(), agent_ref(ID_A, "sre", "sre-agent")),
        (other.clone(), agent_ref(ID_A, "sre", "other")),
    ]);
    assert_eq!(
        check_agent_ids(&ir, &shared),
        mismatch(&[other.clone(), sre.clone()])
    );
    let distinct = AgentIds::from([
        (sre, agent_ref(ID_A, "sre", "sre-agent")),
        (other, agent_ref(ID_B, "sre", "other")),
    ]);
    assert_eq!(check_agent_ids(&ir, &distinct), Ok(()));
}

#[test]
fn empty_ir_needs_no_ids() {
    let ir: PolicyIr = serde_json::from_value(serde_json::json!({
        "ir_version": 1, "source_schema_version": 1, "compiler_version": "fort-warden-policy@0.0.0",
        "bundle_hash": "00".repeat(32), "ir_hash": "00".repeat(32), "projects": {}
    }))
    .unwrap();
    assert_eq!(check_agent_ids(&ir, &AgentIds::new()), Ok(()));
}
