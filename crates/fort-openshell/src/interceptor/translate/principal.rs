//! The gateway's principal map → [`RuntimePrincipal`] (design/07 §3.5).

use std::collections::HashMap;

use fort_core::control_plane::RuntimePrincipal;

/// Who called the gateway. An operator that did not authenticate with mTLS, or has no
/// fingerprint, is `Unknown`; so is any kind this build does not know.
pub(crate) fn principal(p: &HashMap<String, String>) -> RuntimePrincipal {
    let get = |k: &str| p.get(k).map(String::as_str).unwrap_or_default();
    match get("kind") {
        "operator" if get("provider") == "mtls" && !get("certificate_sha256").is_empty() => {
            RuntimePrincipal::Operator {
                subject: get("subject").to_owned(),
                certificate_sha256: get("certificate_sha256").to_owned(),
            }
        }
        "sandbox" if !get("sandbox_id").is_empty() => RuntimePrincipal::Sandbox {
            sandbox_id: get("sandbox_id").to_owned(),
        },
        "user" => RuntimePrincipal::User {
            subject: get("subject").to_owned(),
            provider: get("provider").to_owned(),
        },
        "peer" => RuntimePrincipal::Peer {
            replica_id: get("replica_id").to_owned(),
        },
        "anonymous" => RuntimePrincipal::Anonymous,
        _ => RuntimePrincipal::Unknown,
    }
}

/// The caller's kind, for logs (never its subject or fingerprint).
pub(crate) const fn kind(p: &RuntimePrincipal) -> &'static str {
    match p {
        RuntimePrincipal::Operator { .. } => "operator",
        RuntimePrincipal::Sandbox { .. } => "sandbox",
        RuntimePrincipal::User { .. } => "user",
        RuntimePrincipal::Peer { .. } => "peer",
        RuntimePrincipal::Anonymous => "anonymous",
        RuntimePrincipal::Unknown => "unknown",
    }
}
