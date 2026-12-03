use super::check_forced;
use super::tests::rendered;

/// `text` with the one line `old` (after trimming) replaced by `new`.
fn mutate(text: &str, old: &str, new: &str) -> String {
    let mut hits = 0;
    let out: Vec<String> = text
        .lines()
        .map(|l| {
            if l.trim() == old {
                hits += 1;
                new.to_owned()
            } else {
                l.to_owned()
            }
        })
        .collect();
    assert!(hits > 0, "{old}");
    out.join("\n")
}

#[test]
fn sec_008_gateway_toml_forced_values() {
    // contract: SEC-008
    let good = rendered();
    assert_eq!(check_forced(&good), Vec::<&str>::new());
    // Each forced value flipped on its own is caught, by its own key.
    let cases = [
        (
            "policy_validation_failure_mode    = \"fail_closed\"",
            "policy_validation_failure_mode = \"retain_last_valid\"",
            "openshell.gateway.policy_validation_failure_mode",
        ),
        (
            "enable_loopback_service_http      = false",
            "enable_loopback_service_http = true",
            "openshell.gateway.enable_loopback_service_http",
        ),
        (
            "enable_websocket_tunnel           = false",
            "enable_websocket_tunnel = true",
            "openshell.gateway.enable_websocket_tunnel",
        ),
        (
            "disable_tls                       = false",
            "disable_tls = true",
            "openshell.gateway.disable_tls",
        ),
        (
            "allow_unauthenticated_users = false",
            "allow_unauthenticated_users = true",
            "openshell.gateway.auth.allow_unauthenticated_users",
        ),
        (
            "enabled          = false",
            "enabled = true",
            "openshell.gateway.mtls_auth.enabled",
        ),
        (
            "operator_enabled = true",
            "operator_enabled = false",
            "openshell.gateway.mtls_auth.operator_enabled",
        ),
        (
            "ttl_secs         = 3600",
            "ttl_secs = 0",
            "openshell.gateway.gateway_jwt.ttl_secs",
        ),
        (
            "enable_bind_mounts      = false",
            "enable_bind_mounts = true",
            "openshell.drivers.docker.enable_bind_mounts",
        ),
        (
            "allow_driver_config     = false",
            "allow_driver_config = true",
            "openshell.drivers.docker.allow_driver_config",
        ),
    ];
    for (old, new, key) in cases {
        let bad = mutate(&good, old, new);
        assert_eq!(check_forced(&bad), [key], "{old}");
    }
}

#[test]
fn sec_008_insecure_transport_is_flagged() {
    // contract: SEC-008
    let good = rendered();
    let line = "allow_insecure_transport = false";
    // The middleware's is the last one; the interceptors' come first.
    let pos = good.rfind(line).unwrap();
    let bad = format!(
        "{}allow_insecure_transport = true{}",
        &good[..pos],
        &good[pos + line.len()..]
    );
    assert_eq!(
        check_forced(&bad),
        ["openshell.supervisor.middleware.allow_insecure_transport"]
    );
    let pos = good.find(line).unwrap();
    let bad = format!(
        "{}allow_insecure_transport = true{}",
        &good[..pos],
        &good[pos + line.len()..]
    );
    assert_eq!(
        check_forced(&bad),
        ["openshell.gateway.interceptors.allow_insecure_transport"]
    );
}

#[test]
fn middleware_bindings_must_be_exact() {
    let good = rendered();
    let line = r#"bindings                 = ["http_request_pre_credentials"]"#;
    let wider = r#"bindings = ["http_request_pre_credentials", "http_response_pre_return"]"#;
    let bad = mutate(&good, line, wider);
    assert_eq!(
        check_forced(&bad),
        ["openshell.supervisor.middleware.binding_policy"]
    );
    // The middleware's `binding_policy` is the last one; the interceptors' come first.
    let policy = r#"binding_policy           = "exact""#;
    let pos = good.rfind(policy).unwrap();
    let bad = format!(
        "{}binding_policy = \"dynamic\"{}",
        &good[..pos],
        &good[pos + policy.len()..]
    );
    assert_eq!(
        check_forced(&bad),
        ["openshell.supervisor.middleware.binding_policy"]
    );
}

#[test]
fn sec_008_validate_binding_fail_open_is_flagged() {
    // contract: SEC-008
    let good = rendered();
    // The first validate binding's failure policy, then the fort registration's own.
    let line = "  failure_policy = \"fail_closed\"";
    let pos = good.find(line).unwrap();
    let bad = format!(
        "{}  failure_policy = \"fail_open\"{}",
        &good[..pos],
        &good[pos + line.len()..]
    );
    assert_eq!(
        check_forced(&bad),
        ["openshell.gateway.interceptors.fort.bindings"]
    );
    let bad = good.replacen(
        "  phases = [\"validate\"]",
        "  phases = [\"validate\", \"post_commit\"]",
        1,
    );
    assert_eq!(
        check_forced(&bad),
        ["openshell.gateway.interceptors.fort.bindings"]
    );
    let bad = mutate(
        &good,
        "failure_policy           = \"fail_closed\"",
        "failure_policy = \"fail_open\"",
    );
    assert_eq!(
        check_forced(&bad),
        ["openshell.gateway.interceptors.fort.failure_policy"]
    );
}

#[test]
fn sec_008_missing_keys_are_flagged() {
    // contract: SEC-008
    let good = rendered();
    let kept: Vec<&str> = good
        .lines()
        .filter(|l| !l.starts_with("ttl_secs") && !l.starts_with("policy_validation_failure_mode"))
        .collect();
    let bad = kept.join("\n");
    assert_eq!(
        check_forced(&bad),
        [
            "openshell.gateway.policy_validation_failure_mode",
            "openshell.gateway.gateway_jwt.ttl_secs",
        ]
    );
}

#[test]
fn sec_008_unparsable_is_flagged() {
    // contract: SEC-008
    assert_eq!(check_forced("[openshell\n"), ["<unparsable>"]);
    assert!(check_forced("").len() > 5);
}
