//! The env names no agent, tool server or provider may set (design/01 §2.4.3, E0605): names
//! OpenShell or the platform owns. `fort-warden-policy`'s E0605 check keeps its own copy of these
//! lists; `fort-api`'s `reserved_env_equals_policy_compiler_list` keeps the two exactly equal
//! (SPA-346).

/// Reserved prefixes.
pub const RESERVED_PREFIXES: &[&str] = &["OPENSHELL_", "FORT_"];

/// The proxy variables OpenShell sets, matched in any case.
pub const PROXY_NAMES: &[&str] = &["HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"];

/// The trust-store and loader names.
pub const RESERVED_NAMES: &[&str] = &[
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
];

/// Why `name` is reserved, if it is.
pub fn reserved_env(name: &str) -> Option<&'static str> {
    if RESERVED_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return Some("uses a reserved prefix (OPENSHELL_, FORT_)");
    }
    if PROXY_NAMES.iter().any(|p| p.eq_ignore_ascii_case(name)) {
        return Some("is a proxy variable OpenShell sets");
    }
    RESERVED_NAMES
        .contains(&name)
        .then_some("is a trust-store or loader variable")
}

#[cfg(test)]
#[path = "env_tests.rs"]
mod tests;
