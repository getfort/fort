use std::collections::BTreeSet;

use super::*;
use crate::eval::examples_tests::{example_a, example_b};
use crate::eval::fixture_tests::{agent, n, project, server};

fn names(set: &BTreeSet<ToolName>) -> Vec<&str> {
    set.iter().map(ToolName::as_str).collect()
}

#[test]
fn example_a_intent_has_prefilter_sets_and_injected_env() {
    let ir = example_a();
    let intents = runtime_intents(&ir);
    assert_eq!(intents.len(), 1);
    let (key, intent) = &intents[0];
    assert_eq!(key.to_string(), "sre/sre-agent");
    assert_eq!(intent.env["FORT_AGENT"], "sre/sre-agent");
    assert_eq!(
        intent.env["FORT_TOOL_OPS_URL"],
        "http://host.openshell.internal:7450/tools/ops/mcp"
    );
    assert_eq!(intent.env["LOG_LEVEL"], "info");
    let [ops] = intent.tool_endpoints.as_slice() else {
        panic!()
    };
    assert_eq!(ops.relay_path, "/tools/ops/mcp");
    assert_eq!(ops.max_body_bytes, 1_048_576);
    assert_eq!(ops.allowed_methods.len(), 5);
    assert_eq!(
        names(&ops.prefilter_tools),
        [
            "describe_deployment",
            "get_logs",
            "list_deployments",
            "query_metrics",
            "restart_deployment",
            "rollback_deployment",
            "scale_deployment"
        ]
    );
    assert_eq!(
        names(&ops.denied_tools),
        ["delete_deployment", "delete_pod"]
    );
}

#[test]
fn deny_rules_with_predicates_are_not_prefilter_denials() {
    let ir = example_b();
    let intent = &ir.projects["support"].agents["support-triage"].runtime;
    let [tickets] = intent.tool_endpoints.as_slice() else {
        panic!()
    };
    assert_eq!(
        names(&tickets.denied_tools),
        ["close_ticket", "delete_ticket"]
    );
    assert!(!tickets.prefilter_tools.contains("close_ticket"));
    assert_eq!(
        intent.env["FORT_TOOL_TICKETS_URL"],
        "http://host.openshell.internal:7450/tools/tickets/mcp"
    );
}

#[test]
fn server_names_with_dashes_map_to_env_names() {
    let a = agent("p", "a", '2', &[], vec![("my-tools", vec![])]);
    let p = project(
        "p",
        vec![server("p", "my-tools", '1', &["t"])],
        vec![a.clone()],
    );
    let intent = derive_runtime(&p, &a).unwrap();
    assert_eq!(
        intent.env["FORT_TOOL_MY_TOOLS_URL"],
        "http://host.openshell.internal:7450/tools/my-tools/mcp"
    );
    assert!(intent.tool_endpoints[0].prefilter_tools.is_empty());
}

#[test]
fn derivation_refuses_broken_input() {
    let p = project("p", vec![], vec![]);
    let reserved = {
        let mut a = agent("p", "a", '2', &[], vec![]);
        a.runtime.env.insert(n("FORT_AGENT"), "spoofed".into());
        a
    };
    let no_binaries = {
        let mut a = agent("p", "a", '2', &[], vec![]);
        a.runtime.binaries.clear();
        a
    };
    let no_argv = {
        let mut a = agent("p", "a", '2', &[], vec![]);
        a.runtime.argv.clear();
        a
    };
    let unknown_server = agent("p", "a", '2', &[], vec![("ghost", vec![])]);
    for a in [reserved, no_binaries, no_argv, unknown_server] {
        assert!(derive_runtime(&p, &a).is_err());
    }
}
