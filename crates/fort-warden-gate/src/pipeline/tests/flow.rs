use std::sync::Arc;

use fort_core::approval::{StopSwitch, StopTarget, StopVia};
use fort_core::gate::{EntryConfig, EntryKind, GateRegistry, HttpMethod, ProbeTap};
use fort_core::reason::codes;
use fort_core::{ActorRef, AgentId, BundleHash, ProjectId};
use serde_json::json;

use super::support::{TOOLS_LIST, World, call, freeze_reads, hash, post, probe_ref, request};
use crate::test_support::{
    PROBE_AGENT, PROBE_PROJECT_ID, SRE_PROJECT, agent, agent_ref, apply_id, entry, example_ir,
    generation, ids_of, renamed_ir, sandbox, sre,
};

struct NoTap;
impl ProbeTap for NoTap {
    fn deliver(&self, _: AgentId, _: serde_json::Value) {}
}

const MALFORMED: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","#;

// contract: ENF-003
#[tokio::test]
async fn enf_003_stop_first() {
    let w = World::new().await;
    let sys = ActorRef::system();
    let stops = &w.stops.real;
    // Not stopped: the malformed body is parsed and refused for what it is.
    let json = codes::DENY_MCP_JSON;
    let json = json.as_str();
    assert_eq!(w.eval(post(1, MALFORMED)).await, json);
    // Stopped: the stop answers before the body is read.
    let me = StopTarget::Agent(agent());
    stops.stop(me, &sys, StopVia::Cli, None).await.unwrap();
    let stop_agent = codes::STOP_AGENT;
    let stop_agent = stop_agent.as_str();
    assert_eq!(w.eval(post(1, MALFORMED)).await, stop_agent);
    assert_eq!(w.eval(post(1, TOOLS_LIST)).await, stop_agent);
    stops.release(me, &sys, None).await.unwrap();
    assert_eq!(w.eval(post(1, TOOLS_LIST)).await, "allow");
    // A global stop.
    stops
        .stop(StopTarget::All, &sys, StopVia::Cli, None)
        .await
        .unwrap();
    assert_eq!(w.eval(post(1, MALFORMED)).await, codes::STOP_ALL.as_str());
    assert_eq!(w.engine_calls(), 0);
}

// contract: ENF-021
#[tokio::test]
async fn enf_021_tools_call_extra_params_denied() {
    let w = World::new().await;
    let extra = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_deployments","arguments":{},"task":{"ttl":1}}}"#;
    let tool_call = codes::DENY_MCP_TOOL_CALL;
    let tool_call = tool_call.as_str();
    assert_eq!(w.eval(post(1, extra)).await, tool_call);
    // `_meta` is one of the allowed keys.
    let meta = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_deployments","arguments":{},"_meta":{"progressToken":1}}}"#;
    assert_eq!(w.eval(post(1, meta)).await, "allow");
    assert_eq!(w.engine_calls(), 1);
}

// contract: ENF-021 (R94: absent arguments are `{}`; `null` is refused)
#[tokio::test]
async fn enf_tools_call_without_arguments_evaluates_as_empty_object() {
    let w = World::new().await;
    let absent =
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_deployments"}}"#;
    assert_eq!(w.eval(post(1, absent)).await, "allow");
    assert_eq!(*w.engine.seen.lock().unwrap(), vec![Some(json!({}))]);
    let null = call("list_deployments", "null");
    let tool_call = codes::DENY_MCP_TOOL_CALL;
    let tool_call = tool_call.as_str();
    assert_eq!(w.eval(post(1, &null)).await, tool_call);
    assert_eq!(w.engine_calls(), 1);
    // Present arguments reach the engine as the object sent.
    let args = call(
        "scale_deployment",
        r#"{"name":"api","namespace":"checkout","replicas":3}"#,
    );
    assert_eq!(w.eval(post(1, &args)).await, "ask");
    let seen = w.engine.seen.lock().unwrap().last().cloned().flatten();
    let want = json!({"name": "api", "namespace": "checkout", "replicas": 3});
    assert_eq!(seen, Some(want));
}

// contract: POL-006 (rules come from the active bundle, never from the entry's bundle hash)
// contract: ENF-023
#[tokio::test]
async fn pol_rule_change_applies_without_redeploy() {
    let w = World::new().await;
    let list = call("list_deployments", "{}");
    assert_eq!(w.eval(post(1, &list)).await, "allow");
    // A rules-only apply; the sandbox keeps its entry (no UpdateConfig).
    let frozen = freeze_reads(&example_ir(), 0xb1);
    let new_hash = frozen.bundle_hash;
    w.gate
        .load_bundle(new_hash, apply_id(), frozen, ids_of(&sre()))
        .await
        .unwrap();
    let r = post(1, &list);
    assert_eq!(r.entry.bundle_hash, hash());
    assert_eq!(w.eval(r).await, "arc_deny_reads_frozen");
    // Its record names the bundle that decided and the deployment's (POL-010, M04c).
    let (rec, m) = super::support::last_decision(&w);
    let decided = rec.decision().unwrap().bundle_hash;
    assert_eq!(
        (decided, m.deployment_bundle_hash),
        (new_hash, Some(hash()))
    );
}

// contract: ENF-023
#[tokio::test]
async fn enf_023_removed_agent() {
    let w = World::new().await;
    let list = call("list_deployments", "{}");
    assert_eq!(w.eval(post(1, &list)).await, "allow");
    // The active bundle no longer has the agent; its sandbox is not deleted yet.
    let other = agent_ref(
        "01JB8Z5Q3W4X6Y7Z8A9BCDEFGK",
        SRE_PROJECT,
        "sre",
        "other-agent",
    );
    let ir = renamed_ir("sre", "other-agent", 7);
    w.gate
        .load_bundle(ir.bundle_hash, apply_id(), ir, ids_of(&other))
        .await
        .unwrap();
    let unknown = codes::DENY_SANDBOX_UNKNOWN;
    let unknown = unknown.as_str();
    assert_eq!(w.eval(post(1, &list)).await, unknown);
    assert_eq!(w.eval(post(1, TOOLS_LIST)).await, unknown);
}

/// A request of the probe agent from sandbox 5, naming its generation 1 of `bundle`.
pub(super) fn probe_post(bundle: BundleHash, body: &str) -> fort_core::gate::EgressRequest {
    let mut r = post(5, body);
    r.entry = EntryConfig {
        agent_id: PROBE_AGENT.parse().unwrap(),
        generation: generation(1),
        bundle_hash: bundle,
        kind: EntryKind::Mcp,
    };
    r
}

/// Loads `ir` as the probe slot of `project`, its reports to `tap`, and stages the probe agent's
/// create.
pub(super) async fn probe_slot(
    w: &World,
    project: &str,
    ir: Arc<fort_core::policy_ir::PolicyIr>,
    tap: Arc<dyn ProbeTap>,
) {
    let project: ProjectId = project.parse().unwrap();
    let h = ir.bundle_hash;
    w.gate
        .load_probe_bundle(project, h, ir, ids_of(&probe_ref()), tap)
        .await
        .unwrap();
    w.gate
        .stage_deployment(&probe_ref(), generation(1), h, None)
        .await
        .unwrap();
}

// contract: ENF-023 (R60: the probe slot decides probe agents only; never the active bundle for them)
#[tokio::test]
async fn tru_probe_slot_isolated() {
    let w = World::new().await;
    let probe = freeze_reads(&renamed_ir("fort-probe", "probe", 9), 9);
    let h = probe.bundle_hash;
    probe_slot(&w, PROBE_PROJECT_ID, probe, Arc::new(NoTap)).await;
    let list = call("list_deployments", "{}");
    assert_eq!(w.eval(post(1, &list)).await, "allow");
    assert_eq!(w.eval(probe_post(h, &list)).await, "arc_deny_reads_frozen");
    // A slot of another project is not the probe agent's: unknown, never the active bundle.
    let other = freeze_reads(&renamed_ir("fort-probe", "probe", 9), 9);
    probe_slot(&w, SRE_PROJECT, other, Arc::new(NoTap)).await;
    let unknown = codes::DENY_SANDBOX_UNKNOWN;
    let unknown = unknown.as_str();
    assert_eq!(w.eval(probe_post(h, &list)).await, unknown);
    assert_eq!(w.eval(post(1, &list)).await, "allow");
}

// contract: ENF-023 (R74: a probe agent is decided with no active bundle; every other agent is not)
#[tokio::test]
async fn tru_probe_runs_without_active_bundle() {
    let w = World::bare(Vec::new(), |_| {}).await;
    let probe = renamed_ir("fort-probe", "probe", 9);
    let h = probe.bundle_hash;
    probe_slot(&w, PROBE_PROJECT_ID, probe, Arc::new(NoTap)).await;
    let list = call("list_deployments", "{}");
    assert_eq!(w.eval(probe_post(h, &list)).await, "allow");
    w.gate
        .stage_deployment(&sre(), generation(1), hash(), None)
        .await
        .unwrap();
    let unloaded = codes::FAIL_POLICY_UNLOADED;
    let unloaded = unloaded.as_str();
    assert_eq!(w.eval(post(1, &list)).await, unloaded);
}

/// A batch of `items` (JSON texts).
fn batch(items: &[&str]) -> String {
    format!("[{}]", items.join(","))
}

#[tokio::test]
async fn pipeline_combines_items() {
    let w = World::new().await;
    let list = call("list_deployments", "{}");
    let restart = call(
        "restart_deployment",
        r#"{"name":"api","namespace":"checkout"}"#,
    );
    let delete = call("delete_pod", r#"{"name":"api-1","namespace":"checkout"}"#);
    let resources = r#"{"jsonrpc":"2.0","id":2,"method":"resources/list"}"#;
    let note = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let response = r#"{"jsonrpc":"2.0","id":7,"result":{}}"#;
    // Each item alone.
    assert_eq!(w.eval(post(1, &list)).await, "allow");
    assert_eq!(w.eval(post(1, &restart)).await, "ask");
    assert_eq!(w.eval(post(1, &delete)).await, "arc_deny_delete_forbidden");
    let not_allowed = codes::DENY_METHOD_NOT_ALLOWED;
    let not_allowed = not_allowed.as_str();
    assert_eq!(w.eval(post(1, resources)).await, not_allowed);
    assert_eq!(w.eval(post(1, note)).await, "allow");
    assert_eq!(w.eval(post(1, response)).await, "allow");
    let get = request(sandbox(1), "", HttpMethod::Get);
    assert_eq!(w.eval(get).await, "allow");
    // Combined: the first deny in item order, else ask, else allow.
    let all = batch(&[&list, &restart, &delete, resources]);
    assert_eq!(w.eval(post(1, &all)).await, "arc_deny_delete_forbidden");
    let swapped = batch(&[resources, &restart, &delete]);
    assert_eq!(w.eval(post(1, &swapped)).await, not_allowed);
    let asks = batch(&[&list, note, &restart]);
    assert_eq!(w.eval(post(1, &asks)).await, "ask");
    let allows = batch(&[&list, note, response]);
    assert_eq!(w.eval(post(1, &allows)).await, "allow");
    // The entry must govern MCP.
    let mut model = post(1, &list);
    model.entry = EntryConfig {
        kind: EntryKind::Model,
        ..entry(1, hash())
    };
    let entry_config = codes::DENY_ENTRY_CONFIG;
    let entry_config = entry_config.as_str();
    assert_eq!(w.eval(model).await, entry_config);
    // Routing: another target or an unbound server.
    let mut elsewhere = post(1, &list);
    elsewhere.target.port = 8080;
    let target = codes::DENY_TARGET_UNKNOWN;
    let target = target.as_str();
    assert_eq!(w.eval(elsewhere).await, target);
    let mut unbound = post(1, &list);
    unbound.target.path = "/tools/billing/mcp".into();
    let server = codes::DENY_SERVER_UNKNOWN;
    let server = server.as_str();
    assert_eq!(w.eval(unbound).await, server);
}
