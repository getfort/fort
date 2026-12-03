use std::collections::BTreeSet;

use fort_core::gate::{HttpMethod, Scheme, Target};
use fort_core::policy_ir::McpMethod;
use fort_core::reason::codes;

use super::*;
use crate::methods::{TransportOp, method_verdict, transport_verdict};
use crate::state::{LoadedBundle, McpTransportRules, ServerBinding};
use crate::test_support::{agent, default_methods, example_ir, gate, ids_of, sre};

fn target(host: &str, port: u16, scheme: Scheme, query: &str) -> Target {
    Target {
        scheme,
        host: host.into(),
        port,
        method: HttpMethod::Post,
        path: "/tools/ops/mcp".into(),
        query: query.into(),
    }
}

fn bundle() -> LoadedBundle {
    let ir = example_ir();
    let engine = fort_warden_policy::ReferenceEngine;
    LoadedBundle::build(&engine, ir.bundle_hash, None, ir, &ids_of(&sre())).unwrap()
}

fn code(r: Result<impl Sized, ReasonCode>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(c) if c == codes::DENY_TARGET_UNKNOWN => "target_unknown",
        Err(c) if c == codes::DENY_MCP_QUERY => "mcp_query",
        Err(c) if c == codes::DENY_SERVER_UNKNOWN => "server_unknown",
        Err(c) if c == codes::DENY_A2A_NOT_ENABLED => "a2a_not_enabled",
        Err(_) => "other",
    }
}

#[test]
fn route_target_vectors() {
    let g = gate();
    let cfg = &g.deps().config;
    for (host, port, scheme, query, want) in [
        ("host.openshell.internal", 7450, Scheme::Http, "", "ok"),
        ("Host.OpenShell.Internal", 7450, Scheme::Http, "", "ok"),
        ("evil.example", 7450, Scheme::Http, "", "target_unknown"),
        (
            "host.openshell.internal",
            7451,
            Scheme::Http,
            "",
            "target_unknown",
        ),
        (
            "host.openshell.internal",
            7450,
            Scheme::Https,
            "",
            "target_unknown",
        ),
        (
            "host.openshell.internal",
            7450,
            Scheme::Http,
            "a=1",
            "mcp_query",
        ),
    ] {
        let got = code(check_target(cfg, &target(host, port, scheme, query)));
        assert_eq!(got, want, "{host}:{port} {scheme:?} {query:?}");
    }
}

#[test]
fn route_path_vectors() {
    let b = bundle();
    let a = agent();
    for (path, want) in [
        ("/tools/ops/mcp", "ok"),
        ("/tools/other/mcp", "server_unknown"),
        ("/tools/Ops/mcp", "server_unknown"),
        ("/tools/ops/mcp/", "server_unknown"),
        ("/tools/ops", "server_unknown"),
        ("/tools//mcp", "server_unknown"),
        ("/tools/-ops/mcp", "server_unknown"),
        ("/tools/a/b/mcp", "server_unknown"),
        ("/agents/01JB8Z5Q3W4X6Y7Z8A9BCDEFGH/mcp", "a2a_not_enabled"),
        ("/agents/01jb8z5q3w4x6y7z8a9bcdefgh/mcp", "server_unknown"),
        ("/agents/81JB8Z5Q3W4X6Y7Z8A9BCDEFGH/mcp", "server_unknown"),
        ("/agents/01JB8Z5Q3W4X6Y7Z8A9BCDEFGI/mcp", "server_unknown"),
        ("/", "server_unknown"),
    ] {
        assert_eq!(code(server(&b, a, path)), want, "{path}");
    }
    let other_agent = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGK".parse().unwrap();
    assert_eq!(
        code(server(&b, other_agent, "/tools/ops/mcp")),
        "server_unknown"
    );
    assert_eq!(
        route(&format!("/tools/{}/mcp", "a".repeat(63))),
        Route::Tool
    );
    assert_eq!(
        route(&format!("/tools/{}/mcp", "a".repeat(64))),
        Route::Unknown
    );
}

// contract: ENF-006 (the five defaults pass; another method passes only if the server lists it;
// tools/call is never a method verdict; transport operations follow the server's rules)
#[test]
fn enf_006_methods() {
    let b = bundle();
    let ops = server(&b, agent(), "/tools/ops/mcp").unwrap();
    let listed: BTreeSet<&str> = ops.methods.iter().map(McpMethod::as_str).collect();
    assert_eq!(listed, default_methods());
    for m in default_methods() {
        assert_eq!(method_verdict(ops, m), Ok(()), "{m}");
    }
    for m in [
        "resources/read",
        "prompts/get",
        "logging/setLevel",
        "tasks/get",
        "x/ext",
    ] {
        assert_eq!(
            method_verdict(ops, m),
            Err(codes::DENY_METHOD_NOT_ALLOWED),
            "{m}"
        );
    }
    assert_eq!(method_verdict(ops, "tools/call"), Err(codes::FAIL_INTERNAL));
    let mut with_resources = ops.clone();
    with_resources
        .methods
        .insert("resources/read".parse().unwrap());
    assert_eq!(method_verdict(&with_resources, "resources/read"), Ok(()));
    let ops_ops = [
        TransportOp::ReceiveStream,
        TransportOp::SessionDelete,
        TransportOp::ClientResponse,
    ];
    for op in ops_ops {
        assert_eq!(transport_verdict(ops, op), Ok(()), "{op:?}");
    }
    let closed = ServerBinding {
        transport: McpTransportRules {
            allow_receive_stream: false,
            allow_session_delete: false,
            allow_client_responses: false,
        },
        ..ops.clone()
    };
    for op in ops_ops {
        let got = transport_verdict(&closed, op);
        assert_eq!(got, Err(codes::DENY_TRANSPORT_NOT_ALLOWED), "{op:?}");
    }
}
