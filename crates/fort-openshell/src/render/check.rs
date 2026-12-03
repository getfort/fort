//! Re-reads a `gateway.toml` and names every SEC-008 forced value that is missing or different,
//! so `fort up` (before writing) and `doctor` (drift) refuse a file that could fail open.

use toml::{Table, Value};

/// `[openshell.gateway]` switches that must be `false`, with their dotted keys.
const GATEWAY_FALSE: [(&str, &str); 3] = [
    (
        "enable_loopback_service_http",
        "openshell.gateway.enable_loopback_service_http",
    ),
    (
        "enable_websocket_tunnel",
        "openshell.gateway.enable_websocket_tunnel",
    ),
    ("disable_tls", "openshell.gateway.disable_tls"),
];

/// The dotted keys of every forced value that is missing or wrong in `text`; empty when all hold.
/// A file that is not TOML yields `["<unparsable>"]`, never an empty list (fail closed).
pub fn check_forced(text: &str) -> Vec<&'static str> {
    let Ok(root) = text.parse::<Table>() else {
        return vec!["<unparsable>"];
    };
    let mut bad = Vec::new();
    gateway(&root, &mut bad);
    docker(&root, &mut bad);
    extensions(&root, &mut bad);
    bad
}

fn is(v: Option<&Value>, s: &str) -> bool {
    v.and_then(Value::as_str) == Some(s)
}

fn flag(v: Option<&Value>, b: bool) -> bool {
    v.and_then(Value::as_bool) == Some(b)
}

fn want(bad: &mut Vec<&'static str>, key: &'static str, ok: bool) {
    if !ok {
        bad.push(key);
    }
}

fn get<'a>(root: &'a Table, path: &[&str]) -> Option<&'a Value> {
    let (first, rest) = path.split_first()?;
    rest.iter().try_fold(root.get(*first)?, |v, k| v.get(*k))
}

fn gw<'a>(root: &'a Table, path: &[&str]) -> Option<&'a Value> {
    get(root, &[&["openshell", "gateway"], path].concat())
}

/// `[openshell.gateway]`, its auth, mTLS and JWT tables.
fn gateway(root: &Table, bad: &mut Vec<&'static str>) {
    let mode = gw(root, &["policy_validation_failure_mode"]);
    want(
        bad,
        "openshell.gateway.policy_validation_failure_mode",
        is(mode, "fail_closed"),
    );
    for (key, dotted) in GATEWAY_FALSE {
        want(bad, dotted, flag(gw(root, &[key]), false));
    }
    let unauth = gw(root, &["auth", "allow_unauthenticated_users"]);
    want(
        bad,
        "openshell.gateway.auth.allow_unauthenticated_users",
        flag(unauth, false),
    );
    let mtls = |k: &str| gw(root, &["mtls_auth", k]);
    want(
        bad,
        "openshell.gateway.mtls_auth.enabled",
        flag(mtls("enabled"), false),
    );
    want(
        bad,
        "openshell.gateway.mtls_auth.operator_enabled",
        flag(mtls("operator_enabled"), true),
    );
    let ttl = gw(root, &["gateway_jwt", "ttl_secs"]).and_then(Value::as_integer);
    want(
        bad,
        "openshell.gateway.gateway_jwt.ttl_secs",
        ttl.is_some_and(|t| t > 0),
    );
}

/// `[openshell.drivers.docker]`.
fn docker(root: &Table, bad: &mut Vec<&'static str>) {
    let docker = |k: &str| get(root, &["openshell", "drivers", "docker", k]);
    want(
        bad,
        "openshell.drivers.docker.enable_bind_mounts",
        flag(docker("enable_bind_mounts"), false),
    );
    want(
        bad,
        "openshell.drivers.docker.allow_driver_config",
        flag(docker("allow_driver_config"), false),
    );
}

/// The interceptor registrations and the supervisor middleware.
fn extensions(root: &Table, bad: &mut Vec<&'static str>) {
    let secure = |t: &Value| flag(t.get("allow_insecure_transport"), false);
    let all_secure =
        |a: Option<&Vec<Value>>| a.is_some_and(|a| !a.is_empty() && a.iter().all(secure));
    let interceptors = gw(root, &["interceptors"]).and_then(Value::as_array);
    want(
        bad,
        "openshell.gateway.interceptors.allow_insecure_transport",
        all_secure(interceptors),
    );
    let middleware = get(root, &["openshell", "supervisor", "middleware"]);
    want(
        bad,
        "openshell.supervisor.middleware.allow_insecure_transport",
        all_secure(middleware.and_then(Value::as_array)),
    );
    // The one binding Fort's `Describe` advertises, required and alone (v0.1.6 #4678).
    let exact = |t: &Value| {
        let bindings = t.get("bindings").and_then(Value::as_array);
        is(t.get("binding_policy"), "exact")
            && bindings
                .is_some_and(|b| b.len() == 1 && is(b.first(), "http_request_pre_credentials"))
    };
    want(
        bad,
        "openshell.supervisor.middleware.binding_policy",
        middleware
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty() && a.iter().all(exact)),
    );
    let fort = interceptors.and_then(|a| a.iter().find(|t| is(t.get("name"), "fort")));
    want(
        bad,
        "openshell.gateway.interceptors.fort.failure_policy",
        fort.is_some_and(|t| is(t.get("failure_policy"), "fail_closed")),
    );
    want(
        bad,
        "openshell.gateway.interceptors.fort.bindings",
        fort.is_some_and(validate_bindings_closed),
    );
}

/// The `fort` registration's bindings: at least one, each `fail_closed` with phases exactly
/// `["validate"]`.
fn validate_bindings_closed(fort: &Value) -> bool {
    let Some(bindings) = fort.get("bindings").and_then(Value::as_array) else {
        return false;
    };
    let validate_only = |b: &Value| {
        let phases = b.get("phases").and_then(Value::as_array);
        let only = |p: &Vec<Value>| p.len() == 1 && is(p.first(), "validate");
        phases.is_some_and(only)
    };
    let closed = |b: &Value| is(b.get("failure_policy"), "fail_closed");
    !bindings.is_empty() && bindings.iter().all(|b| validate_only(b) && closed(b))
}
