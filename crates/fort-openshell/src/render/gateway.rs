//! `/etc/openshell/gateway.toml` (design/11 §3.8.1): every key Fort sets, in a fixed order.
//! Paths are design/11 §3.3's (R37); the forced security values are SEC-008's.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use super::bindings::{AUDIT_RPCS, VALIDATE_RPCS, route_of};
use super::{GatewayInputs, RenderError};

/// The gateway's largest middleware payload equals `[gate].max_payload_bytes`, whose range this is.
const MAX_PAYLOAD: std::ops::RangeInclusive<u64> = 1..=4_194_304;

/// One `[[openshell.gateway.interceptors]]` registration (design/07 §2.4).
struct Registration {
    name: &'static str,
    socket: &'static str,
    order: u32,
    failure_policy: &'static str,
    phase: &'static str,
    rpcs: &'static [&'static str],
}

const REGISTRATIONS: [Registration; 2] = [
    Registration {
        name: "fort",
        socket: "/run/fort/icp/validate.sock",
        order: 0,
        failure_policy: "fail_closed",
        phase: "validate",
        rpcs: &VALIDATE_RPCS,
    },
    Registration {
        name: "fort-audit",
        socket: "/run/fort/icp/audit.sock",
        order: 10,
        failure_policy: "fail_open",
        phase: "post_commit",
        rpcs: &AUDIT_RPCS,
    },
];

/// A TOML basic string: Fort's own values only, so a control character is a bug upstream.
fn quote(key: &'static str, value: &str) -> Result<String, RenderError> {
    if value.chars().any(char::is_control) {
        return Err(RenderError::Invalid {
            key,
            reason: "contains a control character".into(),
        });
    }
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

fn host_gateway_ip(ip: Ipv4Addr) -> Result<Ipv4Addr, RenderError> {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_broadcast() || ip.is_multicast() {
        return Err(RenderError::Invalid {
            key: "host_gateway_ip",
            reason: "must be docker0's unicast IPv4 address".into(),
        });
    }
    Ok(ip)
}

pub(super) fn render(i: &GatewayInputs) -> Result<String, RenderError> {
    if !MAX_PAYLOAD.contains(&i.max_payload_bytes) {
        return Err(RenderError::Invalid {
            key: "max_payload_bytes",
            reason: "must be 1..=4194304, the [gate] range".into(),
        });
    }
    let docker0 = host_gateway_ip(i.docker0_ip)?;
    let mut s = String::from(HEAD);
    for r in &REGISTRATIONS {
        registration(&mut s, r);
    }
    let _ = write!(
        s,
        "{MIDDLEWARE_HEAD}max_payload_bytes        = {}\ntimeout                  = \"500ms\"\n",
        i.max_payload_bytes
    );
    let default_image = quote("default_image", &i.default_image.to_string())?;
    let runtime = quote(
        "sandbox_runtime_image",
        &i.sandbox_runtime_image.to_string(),
    )?;
    let supervisor = quote("supervisor_image", &i.supervisor_image.to_string())?;
    let _ = write!(
        s,
        "{DOCKER_HEAD}host_gateway_ip         = \"{docker0}\"\n\
         sandbox_label           = \"fort\"\n\
         default_image           = {default_image}\n\
         image_pull_policy       = \"if_not_present\"\n\
         sandbox_runtime_image   = {runtime}\n\
         supervisor_image        = {supervisor}\n\
         allow_driver_config     = false\n\
         enable_bind_mounts      = false\n\
         sandbox_pids_limit      = 2048\n"
    );
    Ok(s)
}

fn registration(s: &mut String, r: &Registration) {
    let _ = write!(
        s,
        "\n[[openshell.gateway.interceptors]]\n\
         name                     = \"{name}\"\n\
         grpc_endpoint            = \"unix://{socket}\"\n\
         audience                 = \"urn:openshell:extension:interceptor:{name}\"\n\
         order                    = {order}\n\
         failure_policy           = \"{policy}\"\n\
         binding_policy           = \"exact\"\n\
         timeout                  = \"500ms\"\n\
         max_response_bytes       = 1048576\n\
         max_patches              = 0\n\
         allow_insecure_transport = false\n",
        name = r.name,
        socket = r.socket,
        order = r.order,
        policy = r.failure_policy,
    );
    for rpc in r.rpcs {
        let _ = write!(
            s,
            "\n  [[openshell.gateway.interceptors.bindings]]\n  \
             rpc = \"{route}\"\n  \
             phases = [\"{phase}\"]\n  \
             failure_policy = \"{policy}\"\n",
            route = route_of(rpc),
            phase = r.phase,
            policy = r.failure_policy,
        );
    }
}

const HEAD: &str = r#"# Managed by `fort up` — edits are detected as drift (OPS-007). Change via fort, not by hand.
[openshell]
version = 2

[openshell.gateway]
name                              = "fort"
bind_address                      = "127.0.0.1:17670"
health_bind_address               = "127.0.0.1:17671"
metrics_bind_address              = "127.0.0.1:17672"
log_level                         = "info"
compute_driver                    = "docker"
image_preparation_timeout_seconds = 1800
policy_validation_failure_mode    = "fail_closed"
enable_loopback_service_http      = false
enable_websocket_tunnel           = false
disable_tls                       = false
guest_tls_ca                      = "/etc/openshell/tls/ca.pem"
provider_profile_sources          = [ { type = "interceptor", name = "fort" } ]

[openshell.gateway.tls]
cert_path      = "/etc/openshell/tls/server.pem"
key_path       = "/etc/openshell/tls/server.key"
client_ca_path = "/etc/openshell/tls/ca.pem"

[openshell.gateway.auth]
allow_unauthenticated_users = false

[openshell.gateway.mtls_auth]
enabled          = false
operator_enabled = true

[openshell.gateway.gateway_jwt]
signing_key_path = "/etc/openshell/jwt/signing.pem"
public_key_path  = "/etc/openshell/jwt/public.pem"
kid_path         = "/etc/openshell/jwt/kid"
gateway_id       = "fort"
ttl_secs         = 3600

[openshell.gateway.credential_storage]
key_encryption_key_path = "/var/lib/openshell/gateway/credentials/key-encryption-key.bin"

[openshell.gateway.otlp]
service_name = "openshell-gateway"

[openshell.gateway.otlp.ocsf]
enabled  = true
endpoint = "http://127.0.0.1:7417"
"#;

const MIDDLEWARE_HEAD: &str = r#"
[[openshell.supervisor.middleware]]
name                     = "fort-mcp"
grpc_endpoint            = "https://127.0.0.1:7444"
tls_ca_cert_path         = "/etc/fort/ca.pem"
audience                 = "urn:openshell:extension:middleware:fort-mcp"
allow_insecure_transport = false
binding_policy           = "exact"
bindings                 = ["http_request_pre_credentials"]
"#;

const DOCKER_HEAD: &str = r#"
[openshell.drivers.docker]
socket_path             = "/var/run/docker.sock"
grpc_endpoint           = "https://127.0.0.1:17670"
supervisor_network_mode = "host"
"#;
