//! Egress containment edge cases (D122 / D123).

use fort_core::policy_ir::{EgressIntent, IpNet};
use serde_json::json;

use super::egress::{host_within, net_within, widens};
use crate::eval::fixture_tests::n;

#[test]
fn pol_017_host_containment_is_strict() {
    // contract: POL-017
    let within = |new: &str, old: &str| host_within(&n(new), &n(old));
    assert!(within("api.example.com", "api.example.com"));
    assert!(within("a.example.com", "*.example.com"));
    for (new, old) in [
        ("a.b.example.com", "*.example.com"),
        ("**.example.com", "*.example.com"),
        ("*.a.example.com", "*.example.com"),
        ("*.example.com", "a.example.com"),
        ("example.com", "*.example.com"),
        ("aexample.com", "*.example.com"),
        ("b.example.com", "a.example.com"),
    ] {
        assert!(!within(new, old), "{new} inside {old}");
    }
}

#[test]
fn pol_017_net_containment() {
    // contract: POL-017
    let net = |s: &str| -> IpNet { s.parse().unwrap() };
    assert!(net_within(&net("10.1.0.0/16"), &net("10.0.0.0/8")));
    assert!(net_within(&net("10.0.0.0/8"), &net("10.0.0.0/8")));
    assert!(!net_within(&net("10.0.0.0/8"), &net("10.1.0.0/16")));
    assert!(!net_within(&net("11.0.0.0/16"), &net("10.0.0.0/8")));
    assert!(
        !net_within(&net("10.0.0.0/8"), &net("::/0")),
        "families never mix"
    );
    assert!(net_within(&net("fd00:1::/32"), &net("fd00::/16")));
    assert!(net_within(&net("0.0.0.0/0"), &net("0.0.0.0/0")));
}

#[test]
fn pol_017_rest_rules_and_presets() {
    // contract: POL-017
    let entry = |kind: serde_json::Value| -> EgressIntent {
        serde_json::from_value(json!({
            "name": "e", "host": "api.example.com", "ports": [443], "allowed_ips": [],
            "kind": kind, "binaries": ["/usr/bin/x"],
        }))
        .unwrap()
    };
    let rules = |r: serde_json::Value| entry(json!({ "rest": { "rules": r } }));
    let get = rules(json!([{ "method": "GET", "path": "/a/**" }]));
    let any = rules(json!([{ "method": "*", "path": "/a/**" }]));
    let preset = entry(json!({ "rest": { "preset": "read-only" } }));
    assert!(!widens(&any, &get), "GET is covered by * on the same path");
    assert!(widens(&get, &any));
    assert!(widens(
        &get,
        &rules(json!([{ "method": "GET", "path": "/b" }]))
    ));
    assert!(widens(&preset, &get), "preset to rules");
    assert!(widens(&get, &preset), "rules to preset");
    assert!(widens(&preset, &entry(json!("tcp"))), "rest to tcp");
    assert!(!widens(&entry(json!("tcp")), &preset), "tcp to rest");
}
