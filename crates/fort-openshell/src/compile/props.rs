//! POL-019 over generated intents (SEC-003): whatever the policy compiler produces, the compiled
//! policy never fails open, and every refusal is a `Limit`.

use std::collections::BTreeSet;

use fort_core::policy_ir::{
    AccessPreset, BinaryPattern, EgressIntent, EgressKind, EgressName, EnvName, HostPattern,
    HttpMethodOrAny, McpVersion, PathGlob, RestAccess, RestRule, RestartPolicy,
};
use proptest::prelude::*;

use super::middleware::policy_shape;
use super::tests::{ctx, fail_closed, policy, sre, tool};
use super::{CompileError, compile_runtime_policy};

fn method() -> impl Strategy<Value = HttpMethodOrAny> {
    prop_oneof![
        Just(HttpMethodOrAny::Get),
        Just(HttpMethodOrAny::Post),
        Just(HttpMethodOrAny::Delete),
        Just(HttpMethodOrAny::Any),
    ]
}

fn kind() -> impl Strategy<Value = EgressKind> {
    prop_oneof![
        Just(EgressKind::Tcp),
        prop_oneof![
            Just(AccessPreset::ReadOnly),
            Just(AccessPreset::ReadWrite),
            Just(AccessPreset::Full)
        ]
        .prop_map(|p| EgressKind::Rest(RestAccess::Preset(p))),
        prop::collection::vec((method(), "/[a-z]{1,8}(/\\*\\*)?"), 1..3).prop_map(|rs| {
            let rules = rs
                .into_iter()
                .map(|(m, p)| RestRule {
                    method: m,
                    path: PathGlob::new(p).unwrap(),
                })
                .collect();
            EgressKind::Rest(RestAccess::Rules(rules))
        }),
    ]
}

fn egress() -> impl Strategy<Value = EgressIntent> {
    (
        "[a-z]{1,10}",
        "[a-z]{1,10}\\.example\\.com",
        prop::collection::btree_set(1u16..9000, 1..3),
        kind(),
    )
        .prop_map(|(name, host, ports, kind)| EgressIntent {
            name: EgressName::new(name).unwrap(),
            host: HostPattern::new(host).unwrap(),
            ports,
            allowed_ips: Vec::new(),
            kind,
            binaries: vec![BinaryPattern::new("/usr/bin/agent").unwrap()],
        })
}

fn names() -> impl Strategy<Value = BTreeSet<String>> {
    prop::collection::btree_set("[a-z][a-z_]{0,12}", 0..5)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn sec_003_no_fail_open_in_compiled_policy(
        egress in prop::collection::vec(egress(), 0..4),
        tools in prop::collection::vec(("[a-z]{1,8}", names(), names()), 0..4),
        versions in prop::collection::btree_set(prop_oneof![
            Just(McpVersion::V2025_03_26), Just(McpVersion::V2025_11_25), Just(McpVersion::V2026_07_28)
        ], 1..3),
        env in prop::collection::btree_map("[A-Z][A-Z0-9_]{0,10}", "[ -~]{0,20}", 0..6),
        restart in prop_oneof![Just(RestartPolicy::Never), Just(RestartPolicy::OnFailure), Just(RestartPolicy::Always)],
    ) {
        // contract: POL-019, SEC-003
        let mut intent = sre();
        intent.egress = egress;
        intent.tool_endpoints = tools
            .iter()
            .map(|(server, allow, deny)| {
                let allow: Vec<&str> = allow.iter().map(String::as_str).collect();
                let deny: Vec<&str> = deny.iter().map(String::as_str).collect();
                let mut t = tool(server, &allow, &deny);
                t.mcp_versions = versions.clone();
                t
            })
            .collect();
        intent.env = env.into_iter().map(|(k, v)| (EnvName::new(k).unwrap(), v)).collect();
        intent.restart = restart;
        match compile_runtime_policy(&intent, &ctx()) {
            Ok(out) => {
                let p = policy(&out);
                prop_assert_eq!(fail_closed(p), Ok(()));
                let shape = policy_shape(p, "fort-mcp");
                prop_assert_eq!(
                    (shape.fort_middleware_entries, shape.other_middleware_entries, shape.fort_entry_fail_open),
                    (1, 0, false)
                );
            }
            Err(e) => prop_assert!(matches!(e, CompileError::Limit { .. }), "{e:?}"),
        }
    }
}
