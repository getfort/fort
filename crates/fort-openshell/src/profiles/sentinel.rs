//! The fixed, credential-less profile Fort always serves, so the catalog is never empty (design/08
//! §2.5, §9 #11; an empty snapshot fails every `CreateSandbox`). It passes M10a's lint as
//! `openai-compatible`, whose host rule only needs a non-empty host (M10c C6, E3).

use fort_core::provider::RenderedProfile;
use sha2::{Digest, Sha256};

/// The sentinel's profile id; registration refuses any provider that renders it (C6).
pub const SENTINEL_ID: &str = "arc-fort-probe-sentinel";

/// `category: other`: the proto's `ProviderProfileCategory` has `OTHER` for a profile that is
/// not an inference provider. `.invalid` never resolves (RFC 6761), and a profile endpoint
/// grants no egress (only compiled agent rules do, PRV-003).
const YAML: &str = r#"id: "arc-fort-probe-sentinel"
display_name: "Fort placeholder"
description: "Keeps the Fort provider catalog non-empty; no credentials (Fort-managed)"
category: other
inference_capable: false
annotations: { fort.io/template: "sentinel@1" }
endpoints:
  - { host: "sentinel.invalid", port: 443, path: "/**", protocol: rest, access: read-only, enforcement: enforce }
binaries: []
"#;

/// The sentinel profile, hashed as rendered profiles are.
pub fn sentinel() -> RenderedProfile {
    RenderedProfile {
        id: SENTINEL_ID.to_owned(),
        yaml: YAML.to_owned(),
        sha256: Sha256::digest(YAML.as_bytes()).into(),
    }
}

#[cfg(test)]
mod tests {
    use fort_core::provider::ProviderKind;

    use super::*;
    use crate::profiles::lint;

    #[test]
    fn prv_sentinel_passes_local_lint() {
        let p = sentinel();
        assert_eq!(lint(&p, ProviderKind::OpenaiCompatible), Ok(()));
        assert_eq!(p.id, SENTINEL_ID);
        let digest: [u8; 32] = Sha256::digest(p.yaml.as_bytes()).into();
        assert_eq!(p.sha256, digest);
        assert!(!p.yaml.contains("\ncredentials:"));
    }
}
